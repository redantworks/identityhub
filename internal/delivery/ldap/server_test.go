package ldap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	"github.com/redantworks/identityhub/internal/domain"
	usecaseauth "github.com/redantworks/identityhub/internal/usecase/auth"
)

// testTLSMaterial generates a self-signed loopback certificate (in
// memory — no fixture keys on disk). Shared by unit and integration
// tests.
func testTLSMaterial(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "identityhub-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pemCert(t, der), pemKey(t, key))
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func pemCert(t *testing.T, der []byte) []byte {
	t.Helper()
	return pemEncode(t, "CERTIFICATE", der)
}

func pemKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemEncode(t, "EC PRIVATE KEY", der)
}

func pemEncode(t *testing.T, blockType string, der []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type stubUsers struct{ domain.UserStore }

type stubGroups struct{ domain.GroupStore }

func testDeps() Deps {
	return Deps{Auth: &usecaseauth.Service{}, Users: stubUsers{}, Groups: stubGroups{}, Log: testLogger()}
}

func TestNewValidation(t *testing.T) {
	allow := []*net.IPNet{mustCIDR(t, "127.0.0.0/8")}

	cases := []struct {
		name string
		cfg  Config
		deps Deps
	}{
		{"bogus mode", Config{Mode: "ldapi", Addr: "127.0.0.1:0", AllowedCIDRs: allow}, testDeps()},
		{"empty addr", Config{Mode: ModePlain, AllowedCIDRs: allow}, testDeps()},
		{"plaintext without whitelist", Config{Mode: ModePlain, Addr: "127.0.0.1:0"}, testDeps()},
		{"ldaps without cert", Config{Mode: ModeLDAPS, Addr: "127.0.0.1:0"}, testDeps()},
		{"starttls without cert", Config{Mode: ModeStartTLS, Addr: "127.0.0.1:0"}, testDeps()},
		{"ldaps with missing files", Config{Mode: ModeLDAPS, Addr: "127.0.0.1:0", TLSCertFile: "/nonexistent/c.pem", TLSKeyFile: "/nonexistent/k.pem"}, testDeps()},
		{"missing auth", Config{Mode: ModePlain, Addr: "127.0.0.1:0", AllowedCIDRs: allow}, Deps{Users: stubUsers{}, Groups: stubGroups{}}},
		{"missing users", Config{Mode: ModePlain, Addr: "127.0.0.1:0", AllowedCIDRs: allow}, Deps{Auth: &usecaseauth.Service{}, Groups: stubGroups{}}},
		{"missing groups", Config{Mode: ModePlain, Addr: "127.0.0.1:0", AllowedCIDRs: allow}, Deps{Auth: &usecaseauth.Service{}, Users: stubUsers{}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg, tc.deps); err == nil {
				t.Error("New = nil, want error")
			}
		})
	}
}

func TestNewPlainOK(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	if s.Addr() != nil {
		t.Errorf("Addr before Serve = %v, want nil", s.Addr())
	}
	s.Stop() // safe before Serve and idempotent
	s.Stop()
}

// fakeConn is a net.Pipe-backed conn with a spoofed remote address for
// the whitelist hook (the hook closes rejected connections, so the
// conn must be real).
type fakeConn struct {
	net.Conn
	peer   net.Conn
	remote string
}

func newFakeConn(t *testing.T, remote string) *fakeConn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return &fakeConn{Conn: a, peer: b, remote: remote}
}

func (f *fakeConn) RemoteAddr() net.Addr {
	addr, _ := net.ResolveTCPAddr("tcp", f.remote)
	return addr
}

// closedByHook reports whether the hook side was closed: the peer read
// hits EOF (a read timeout means the connection is still open).
func (f *fakeConn) closedByHook(t *testing.T) bool {
	t.Helper()
	_ = f.peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var one [1]byte
	_, err := f.peer.Read(one[:])
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

// TestAllowedPredicate is the production-path whitelist test: Serve
// enforces allowed() at accept time, before any LDAP bytes are
// parsed, so the predicate is tested directly (not through a hook
// the server no longer calls).
func TestAllowedPredicate(t *testing.T) {
	nets := []*net.IPNet{mustCIDR(t, "10.0.0.0/8"), mustCIDR(t, "192.168.1.50/32")}
	if !allowed(nets, newFakeConn(t, "10.1.2.3:3890")) {
		t.Error("whitelisted 10.1.2.3 rejected, want allowed")
	}
	if !allowed(nets, newFakeConn(t, "192.168.1.50:9999")) {
		t.Error("whitelisted bare-IP 192.168.1.50 rejected, want allowed")
	}
	if allowed(nets, newFakeConn(t, "11.0.0.1:3890")) {
		t.Error("outside 11.0.0.1 allowed, want rejected")
	}
	if allowed(nets, nil) {
		t.Error("nil conn allowed, want rejected")
	}
}

// TestWhitelistRejectsAtAccept is the production-path proof: a real
// listener with a non-loopback whitelist drops the connection before
// any LDAP exchange, with no usecase behind it.
func TestWhitelistRejectsAtAccept(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve() }()
	t.Cleanup(s.Stop)
	select {
	case <-s.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("server never became ready")
	}
	c, err := net.DialTimeout("tcp", s.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err := c.Read(one[:]); err == nil {
		t.Error("rejected connection stayed open, want EOF")
	}
}

func TestAllowedEmptyMeansUnrestricted(t *testing.T) {
	if !allowed(nil, newFakeConn(t, "203.0.113.7:3890")) {
		t.Error("empty-whitelist connection rejected, want allowed")
	}
}

func TestParseGroupDN(t *testing.T) {
	got, err := parseGroupDN("cn=eng,ou=groups,dc=identityhub")
	if err != nil || got != "eng" {
		t.Errorf("parseGroupDN = %q, %v", got, err)
	}
	for _, dn := range []string{"", "cn=eng", "cn=,ou=groups,dc=identityhub", "cn=eng,ou=users,dc=identityhub", "uid=x,ou=users,dc=identityhub"} {
		if _, err := parseGroupDN(dn); err == nil {
			t.Errorf("parseGroupDN(%q) = nil, want error", dn)
		}
	}
}

func TestUnescapeDNValue(t *testing.T) {
	if got := unescapeDNValue(`ara\,x`); got != "ara,x" {
		t.Errorf("unescape = %q", got)
	}
	if got := unescapeDNValue(`trailing\`); got != `trailing\` {
		t.Errorf("unescape trailing = %q", got)
	}
}

// TestMalformedFirstByteDropsOnlyItsConnection replays the 21 Nov
// 2026 incident byte-for-byte: a client sent 0x0a where the BER
// sequence tag 0x30 belongs. The server must drop only that
// connection while it keeps answering everyone else (proven by an
// anonymous root DSE search on a fresh connection — no DB needed).
func TestMalformedFirstByteDropsOnlyItsConnection(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve() }()
	t.Cleanup(s.Stop)
	select {
	case <-s.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("server never became ready")
	}
	addr := s.Addr().String()

	// The offending connection: one LF, then it must be dropped.
	bad, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial offender = %v", err)
	}
	if _, err := bad.Write([]byte("\n")); err != nil {
		t.Fatalf("write garbage = %v", err)
	}
	_ = bad.SetReadDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err := bad.Read(one[:]); err == nil {
		t.Error("offending connection stayed open and answered, want dropped")
	}
	_ = bad.Close()

	// Everyone else is unaffected: root DSE on a fresh connection.
	var lastErr error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		lastErr = nil
		func() {
			c, err := goldap.DialURL("ldap://" + addr)
			if err != nil {
				lastErr = err
				return
			}
			defer c.Close()
			res, err := c.Search(goldap.NewSearchRequest("", goldap.ScopeBaseObject,
				goldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil))
			if err != nil {
				lastErr = err
				return
			}
			if len(res.Entries) != 1 {
				lastErr = errors.New("root DSE returned no entry")
			}
		}()
		if lastErr == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("server stopped answering after malformed input: %v", lastErr)
}

// TestHandlePanicLogsPeerIP proves a recovered per-connection panic is
// reported to slog with the offender's address (the 21 Nov 2026
// incident panic carried no client IP at all).
func TestHandlePanicLogsPeerIP(t *testing.T) {
	var buf bytes.Buffer
	deps := testDeps()
	deps.Log = slog.New(slog.NewTextHandler(&buf, nil))
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, deps)
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	s.handlePanic("10.9.9.9", "boom")
	out := buf.String()
	if !strings.Contains(out, "10.9.9.9") || !strings.Contains(out, "boom") {
		t.Errorf("panic log = %q, want peer IP and value", out)
	}
}

func TestInvertMembers(t *testing.T) {
	alice := domain.User{ID: uuid.New(), Username: "alice"}
	bob := domain.User{ID: uuid.New(), Username: "bob"}
	eng := domain.Group{ID: uuid.New(), Name: "eng"}
	ops := domain.Group{ID: uuid.New(), Name: "ops"}
	members := map[string][]string{
		eng.ID.String(): {UserDN("alice"), UserDN("ghost")},
		ops.ID.String(): {UserDN("alice"), UserDN("bob")},
	}
	got := defaultTree.invertMembers([]domain.User{alice, bob}, []domain.Group{eng, ops}, members)
	if len(got[alice.ID.String()]) != 2 {
		t.Errorf("alice groups = %v, want 2", got[alice.ID.String()])
	}
	if len(got[bob.ID.String()]) != 1 || got[bob.ID.String()][0] != GroupDN("ops") {
		t.Errorf("bob groups = %v, want [ops]", got[bob.ID.String()])
	}
}
