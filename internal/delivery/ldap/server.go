package ldap

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/redantworks/identityhub/internal/domain"
	usecaseauth "github.com/redantworks/identityhub/internal/usecase/auth"
)

// Config wires one LDAP listener (TECH_SPEC §6.4).
type Config struct {
	// Mode is ldap (plaintext), ldaps (TLS-wrapped listener) or
	// starttls (plaintext port with the StartTLS extended operation).
	Mode string
	// Addr is the TCP listen address, e.g. ":1389".
	Addr string
	// AllowedCIDRs is the IP whitelist, enforced in Accept before any
	// LDAP bytes are parsed. Plaintext mode requires it; empty means
	// no restriction in TLS modes.
	AllowedCIDRs []*net.IPNet
	// TLSCertFile/TLSKeyFile hold the managed certificate pair for
	// ldaps/starttls modes.
	TLSCertFile string
	TLSKeyFile  string
	// TLSConfig overrides the file pair (tests inject an in-memory
	// certificate). The minimum version is still raised to TLS 1.2.
	TLSConfig *tls.Config
	// CacheTTL bounds whole-tree snapshots (LDAP_CACHE_TTL). Snapshots
	// also refresh when the directory version moves; <=0 disables the
	// tree cache (every search reads fresh).
	CacheTTL time.Duration
	// BindCacheTTL bounds remembered local binds (LDAP_BIND_CACHE_TTL).
	// <=0, or a nil Version store, disables the bind cache.
	BindCacheTTL time.Duration
	// BaseDN overrides the served naming context
	// (LDAP_SERVE_BASE_DN). Empty serves the default dc=identityhub
	// tree; ou=users/ou=groups stay fixed either way.
	BaseDN string
}

// Deps wires the server to the shared usecases.
type Deps struct {
	Auth   *usecaseauth.Service
	Users  domain.UserStore
	Groups domain.GroupStore
	// Attrs serves custom attributes; nil omits them (tests that
	// predate the schema).
	Attrs domain.UserAttrStore
	// Version reads the directory generation for cache invalidation;
	// nil runs the tree cache TTL-only and disables the bind cache
	// (tests that predate the schema).
	Version domain.DirectoryVersioner
	Log     *slog.Logger
}

// Server is one in-process LDAP listener. It is single-use: call Serve
// once, then Stop.
type Server struct {
	mode string
	addr string
	dn   DNTree

	auth    *usecaseauth.Service
	users   domain.UserStore
	groups  domain.GroupStore
	attrs   domain.UserAttrStore
	version domain.DirectoryVersioner
	log     *slog.Logger

	tlsConfig *tls.Config

	mu      sync.Mutex
	ln      net.Listener
	stopped bool
	ready   chan struct{}
	allow   []*net.IPNet
	// conns tracks live connections so Stop closes them; wg waits
	// for connection loops and handlers so none is cut mid-flight.
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup

	stopOnce sync.Once
	// tree and binds cache whole-directory snapshots and verified
	// local binds; version gates the bind cache (never TTL-only).
	tree      *treeCache
	bindCache *bindCache
}

// trackedConn wraps one accepted connection so the bind state lives
// exactly as long as the connection itself (RFC 4511: a bind
// authorizes the connection until unbind, re-bind or close — never a
// timer). Pooling clients such as Stalwart only bind when they open a
// connection; expiring that bind mid-connection makes the pool fail
// every operation without ever reconnecting, until the client
// restarts. Short-lived binders (Harbor, Sonar) never notice because
// they bind per operation. When the connection closes the wrapper is
// garbage-collected with it, so no sweeper or expiry map is needed.
type trackedConn struct {
	net.Conn
	mu    sync.Mutex
	bound bool
	// receiving is set while a message is arriving, when the read
	// deadline must stay even if a bind completes meanwhile.
	receiving bool
}

// awaitMessage sets the deadline for the next message to start: none
// once bound, so pooled connections keep their bind while idle.
func (c *trackedConn) awaitMessage(idle time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receiving = false
	var deadline time.Time
	if !c.bound {
		deadline = time.Now().Add(idle)
	}
	_ = c.SetReadDeadline(deadline)
}

// receiveMessage bounds the time a started message has to complete.
func (c *trackedConn) receiveMessage(limit time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receiving = true
	_ = c.SetReadDeadline(time.Now().Add(limit))
}

func (c *trackedConn) markBound() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bound = true
	// Binds finish on their own goroutine, usually after the read
	// loop has started waiting: lift the idle deadline it set.
	if !c.receiving && c.Conn != nil {
		_ = c.SetReadDeadline(time.Time{})
	}
}

func (c *trackedConn) isBound() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bound
}

// GetConn exposes the wrapper itself so bound-state helpers accept the
// connection directly as well as through test doubles.
func (c *trackedConn) GetConn() net.Conn { return c }

// trackingListener wraps every accepted connection in a trackedConn.
type trackingListener struct {
	net.Listener
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &trackedConn{Conn: c}, nil
}

// New validates cfg, loads TLS material for the TLS modes, and builds
// the server.
func New(cfg Config, d Deps) (*Server, error) {
	switch cfg.Mode {
	case ModePlain, ModeLDAPS, ModeStartTLS:
	default:
		return nil, fmt.Errorf("ldap: mode must be ldap, ldaps or starttls, got %q", cfg.Mode)
	}
	if cfg.Addr == "" {
		return nil, errors.New("ldap: addr is required")
	}
	if cfg.Mode == ModePlain && len(cfg.AllowedCIDRs) == 0 {
		return nil, errors.New("ldap: plaintext mode requires a non-empty IP whitelist")
	}
	if d.Auth == nil || d.Users == nil || d.Groups == nil {
		return nil, errors.New("ldap: Auth, Users and Groups are required")
	}
	base := cfg.BaseDN
	if base == "" {
		base = BaseDN
	}
	tree, err := NewDNTree(base)
	if err != nil {
		return nil, err
	}
	log := d.Log
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		mode: cfg.Mode, addr: cfg.Addr, dn: tree,
		auth: d.Auth, users: d.Users, groups: d.Groups, attrs: d.Attrs, log: log,
		ready:   make(chan struct{}),
		version: d.Version,
		allow:   cfg.AllowedCIDRs,
		conns:   map[net.Conn]struct{}{},
	}
	s.tree = newTreeCache(d.Version, cfg.CacheTTL, log)
	bindTTL := cfg.BindCacheTTL
	if d.Version == nil {
		// A bind cache without version invalidation would honor
		// changed passwords until the TTL lapses; TTL-only is fine
		// for the visible tree, never for credentials.
		bindTTL = 0
	}
	s.bindCache = newBindCache(bindTTL)
	if cfg.Mode == ModeLDAPS || cfg.Mode == ModeStartTLS {
		tlsCfg, err := loadTLSConfig(cfg)
		if err != nil {
			return nil, err
		}
		s.tlsConfig = tlsCfg
	}
	return s, nil
}

// loadTLSConfig builds the server TLS config (TECH_SPEC §8: TLS 1.2
// minimum, managed certificates).
func loadTLSConfig(cfg Config) (*tls.Config, error) {
	if cfg.TLSConfig != nil {
		out := cfg.TLSConfig.Clone()
		if out.MinVersion < tls.VersionTLS12 {
			out.MinVersion = tls.VersionTLS12
		}
		return out, nil
	}
	if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
		return nil, fmt.Errorf("ldap: TLS certificate and key files are required for mode %s", cfg.Mode)
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("ldap: load TLS certificate: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

// Serve blocks serving LDAP until Stop is called, then returns nil. A
// bind failure returns immediately instead.
func (s *Server) Serve() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return errors.New("ldap: server stopped")
	}
	s.mu.Unlock()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	if s.mode == ModeLDAPS {
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	s.mu.Lock()
	if s.stopped {
		// Stop slipped in between the check above and the listen:
		// never publish a listener nobody will close.
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("ldap: server stopped")
	}
	s.ln = &trackingListener{Listener: ln}
	close(s.ready)
	s.mu.Unlock()
	var backoff time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			stopped := s.stopped
			s.mu.Unlock()
			if stopped {
				return nil
			}
			// A persistent accept failure (e.g. FD exhaustion)
			// must not spin the loop: back off exponentially.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff < time.Second {
				backoff *= 2
			}
			s.log.Warn("ldap accept failed, backing off", "error", err, "backoff", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		if !allowed(s.allow, c) {
			s.log.Warn("ldap connection rejected by whitelist", "ip", peerAddr(c))
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		if s.stopped {
			// Stop snapshotted before this accept: never publish
			// a connection nobody will close or wait for.
			s.mu.Unlock()
			_ = c.Close()
			continue
		}
		s.conns[c] = struct{}{}
		// Add under the same lock as Stop's snapshot, so every
		// registered connection is either seen (and closed) by
		// Stop or refused above — Wait can never miss one.
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer s.unregister(c)
			s.serveConn(c)
		}()
	}
}

// unregister forgets a connection that reached its own close.
func (s *Server) unregister(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

// Ready closes once the listener accepts connections; Addr is valid
// after that.
func (s *Server) Ready() <-chan struct{} { return s.ready }

// Addr returns the bound listener address (valid after Ready, nil
// before Serve).
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Stop shuts the listener down, closes every live connection, and
// waits for connection loops and handlers to finish, so nothing is
// cut mid-flight when the process exits. It is idempotent and safe
// to call before Serve.
func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopped = true
		if s.ln != nil {
			_ = s.ln.Close()
		}
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		s.wg.Wait()
	})
}

// handlePanic reports a recovered per-connection panic with the
// offender's address, then the connection drops.
func (s *Server) handlePanic(peer string, v any) {
	s.log.Warn("ldap recovered client panic", "ip", peer, "panic", v)
}

// allowed reports whether c passes the IP whitelist, enforced at
// accept time before any LDAP bytes are parsed (TECH_SPEC §6.4). An
// empty whitelist restricts nothing (TLS modes without one).
func allowed(nets []*net.IPNet, c net.Conn) bool {
	if c == nil || c.RemoteAddr() == nil {
		return false
	}
	if len(nets) == 0 {
		return true
	}
	ip := net.ParseIP(hostOf(c))
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// hostOf returns the peer IP without the port.
func hostOf(c net.Conn) string {
	addr := c.RemoteAddr().String()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
