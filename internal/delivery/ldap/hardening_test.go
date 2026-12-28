package ldap

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// liveTestServer builds a serving Server whose auth backend is nil:
// any credentialed bind panics inside LoginLegacy, which is exactly
// the fault the spawn guard must contain.
func liveTestServer(t *testing.T) *Server {
	t.Helper()
	tree, err := NewDNTree(BaseDN)
	if err != nil {
		t.Fatal(err)
	}
	s := leafTestServer()
	s.mode = ModePlain
	s.addr = "127.0.0.1:0"
	s.dn = tree
	s.log = testLogger()
	s.ready = make(chan struct{})
	s.allow = []*net.IPNet{mustCIDR(t, "127.0.0.0/8")}
	s.conns = map[net.Conn]struct{}{}
	s.auth = nil
	return s
}

func serveTestServer(t *testing.T, s *Server) {
	t.Helper()
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve() }()
	t.Cleanup(s.Stop)
	select {
	case err := <-serveErr:
		t.Fatalf("Serve exited early: %v", err)
	case <-s.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("server never became ready")
	}
}

// TestSpawnRecoversPanicAndClosesConn proves the spawn guard: the
// panicking handler is reported with the peer address, its connection
// is closed, and the test process obviously survives.
func TestSpawnRecoversPanicAndClosesConn(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{log: slog.New(slog.NewTextHandler(&buf, nil))}
	a, b := net.Pipe()
	defer b.Close()
	w := &connWriter{conn: a}
	s.spawn("10.9.9.9", w, func() { panic("boom") })
	s.wg.Wait()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err := b.Read(one[:]); err == nil {
		t.Error("panicking connection stayed open, want closed")
	}
	out := buf.String()
	if !strings.Contains(out, "10.9.9.9") || !strings.Contains(out, "boom") {
		t.Errorf("panic log = %q, want peer IP and value", out)
	}
}

// TestBindPanicDropsOnlyItsConnection replays the reported crash: a
// bind that panics the handler must drop only its connection while
// the server keeps answering everyone else.
func TestBindPanicDropsOnlyItsConnection(t *testing.T) {
	s := liveTestServer(t)
	serveTestServer(t, s)
	addr := s.Addr().String()

	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	defer c.Close()
	if err := c.Bind(UserDN("sundoko"), "whatever"); err == nil {
		t.Fatal("panicking bind succeeded, want connection close")
	}

	// Everyone else is unaffected: root DSE on a fresh connection.
	c2, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial after panic = %v (server died with the handler)", err)
	}
	defer c2.Close()
	res, err := c2.Search(goldap.NewSearchRequest("",
		goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", nil, nil))
	if err != nil {
		t.Fatalf("root DSE after panic = %v", err)
	}
	if len(res.Entries) != 1 {
		t.Errorf("root DSE entries = %d, want 1", len(res.Entries))
	}
}

// TestOversizedPacketDroppedFast proves the size bound: a message
// header lying about a 1 GiB body is dropped after the 1 MiB budget
// is consumed, without waiting for the rest.
func TestOversizedPacketDroppedFast(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)

	c, err := net.DialTimeout("tcp", s.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	defer c.Close()
	// LDAPMessage SEQUENCE header declaring a 1 GiB body, then only
	// 1.5 MiB of it: the budget must trip long before the "rest". The
	// server drops the connection mid-body, so later writes may fail
	// with reset — that is the bound working, not a test failure.
	if _, err := c.Write([]byte{0x30, 0x84, 0x40, 0x00, 0x00, 0x00}); err != nil {
		t.Fatalf("write header = %v", err)
	}
	chunk := make([]byte, 256<<10)
	for written := 0; written < 1536<<10; written += len(chunk) {
		if _, err := c.Write(chunk); err != nil {
			break
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var one [1]byte
	if _, err := c.Read(one[:]); err == nil {
		t.Error("oversized connection stayed open, want drop after budget")
	}
}

// TestStopRaceNeverLeaksListener hammers the Stop-during-Serve race:
// Stop may land before, during, or after the listen. Serve must
// always return (never serve forever on a leaked listener) and the
// port must be closed afterwards.
func TestStopRaceNeverLeaksListener(t *testing.T) {
	for i := 0; i < 50; i++ {
		s, err := New(Config{
			Mode: ModePlain, Addr: "127.0.0.1:0",
			AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
		}, testDeps())
		if err != nil {
			t.Fatalf("iter %d: New = %v", i, err)
		}
		serveErr := make(chan error, 1)
		go func() { serveErr <- s.Serve() }()
		s.Stop()
		select {
		case <-serveErr:
		case <-time.After(10 * time.Second):
			t.Fatalf("iter %d: Serve never returned after Stop (leaked listener)", i)
		}
		if addr := s.Addr(); addr != nil {
			if c, err := net.DialTimeout("tcp", addr.String(), time.Second); err == nil {
				_ = c.Close()
				t.Fatalf("iter %d: listener still accepts after Stop", i)
			}
		}
	}
}

// TestStopClosesConnections proves Stop terminates live client
// connections and Serve reports a clean stop while they are open.
// rawClient speaks bare LDAPMessage packets so every dispatch branch
// is reachable without credentials or a database.
type rawClient struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func dialRaw(t *testing.T, addr string) *rawClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &rawClient{t: t, conn: c, br: bufio.NewReader(c)}
}

func (r *rawClient) send(msgID int64, op *ber.Packet) {
	r.t.Helper()
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, ""))
	env.AppendChild(op)
	_ = r.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.conn.Write(env.Bytes()); err != nil {
		r.t.Fatalf("write = %v", err)
	}
}

// recv reads one response operation; ok is false on EOF (dropped conn).
func (r *rawClient) recv() (*ber.Packet, bool) {
	r.t.Helper()
	_ = r.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	pkt, err := ber.ReadPacket(r.br)
	if err != nil {
		return nil, false
	}
	return pkt.Children[1], true
}

func resultCodeOf(op *ber.Packet) int64 {
	code, _ := berInt(op.Children[0])
	return code
}

func searchOpRaw(base string, filter *ber.Packet) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationSearchRequest), nil, "")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, base, ""))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
	op.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, ""))
	op.AppendChild(filter)
	return op
}

func TestRawDispatchWithoutCredentials(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c := dialRaw(t, s.Addr().String())

	// SASL bind is rejected with its own code.
	sasl := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationBindRequest), nil, "")
	sasl.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, ""))
	sasl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=x,ou=users,dc=identityhub", ""))
	sasl.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(3), "mech", ""))
	c.send(1, sasl)
	op, ok := c.recv()
	if !ok || op.Tag != ber.Tag(goldap.ApplicationBindResponse) || resultCodeOf(op) != resultAuthMethodNotSupported {
		t.Errorf("sasl bind = tag %v ok %v", op.Tag, ok)
	}

	// Truncated bind is a protocol error.
	short := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationBindRequest), nil, "")
	c.send(2, short)
	if op, ok := c.recv(); !ok || resultCodeOf(op) != resultProtocolError {
		t.Error("truncated bind: want protocol error")
	}

	// Undecodable filter (not a choice the grammar knows) is a
	// protocol error.
	badFilter := ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "???", "")
	c.send(3, searchOpRaw(UsersDN, badFilter))
	if op, ok := c.recv(); !ok || op.Tag != ber.Tag(goldap.ApplicationSearchResultDone) || resultCodeOf(op) != resultProtocolError {
		t.Error("bad filter: want search protocol error")
	}

	// Unsupported extended operation answers in kind, with its name.
	whoami := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
	whoami.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(0), "1.3.6.1.4.1.4203.1.11.3", ""))
	c.send(4, whoami)
	if op, ok := c.recv(); !ok || resultCodeOf(op) != resultUnwillingToPerform {
		t.Error("whoami: want unwilling")
	}

	// A modify on the read-only tree is refused, not hung.
	mod := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationModifyRequest), nil, "")
	c.send(5, mod)
	if op, ok := c.recv(); !ok || op.Tag != ber.Tag(goldap.ApplicationModifyResponse) || resultCodeOf(op) != resultUnwillingToPerform {
		t.Error("modify: want unwilling modify response")
	}

	// Abandon gets no answer; the connection stays usable.
	abandon := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationAbandonRequest), nil, "")
	abandon.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 99, ""))
	c.send(6, abandon)
	rootFilter, _ := goldap.CompileFilter("(objectClass=*)")
	c.send(7, searchOpRaw("", rootFilter))
	entries := 0
	for {
		op, ok := c.recv()
		if !ok {
			t.Fatal("conn dropped after abandon, want it alive")
		}
		if op.Tag == ber.Tag(goldap.ApplicationSearchResultDone) {
			break
		}
		entries++
	}
	if entries != 1 {
		t.Errorf("root DSE entries = %d, want 1", entries)
	}

	// Unbind closes the connection without an answer.
	unbind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationUnbindRequest), nil, "")
	c.send(8, unbind)
	if _, ok := c.recv(); ok {
		t.Error("unbind: want connection close")
	}
}

func TestRawUnknownOpDropsConnection(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c := dialRaw(t, s.Addr().String())
	unknown := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(99), nil, "")
	c.send(1, unknown)
	if _, ok := c.recv(); ok {
		t.Error("unknown op: want connection drop")
	}
	// The server itself survives the drop.
	c2, err := goldap.DialURL("ldap://" + s.Addr().String())
	if err != nil {
		t.Fatalf("dial after drop = %v (server died)", err)
	}
	defer c2.Close()
}

func TestRawTruncatedEnvelopeDropsConnection(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c := dialRaw(t, s.Addr().String())
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.conn.Write(env.Bytes()); err != nil {
		t.Fatalf("write = %v", err)
	}
	if _, ok := c.recv(); ok {
		t.Error("truncated envelope: want connection drop")
	}
}

// TestStartTLSRefusalKeepsConnection proves a refused StartTLS answers
// unwilling-to-perform and leaves the client connected (item 5).
func TestStartTLSRefusalKeepsConnection(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c := dialRaw(t, s.Addr().String())
	starttls := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
	starttls.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(0), startTLSOID, ""))
	c.send(1, starttls)
	op, ok := c.recv()
	if !ok || op.Tag != ber.Tag(goldap.ApplicationExtendedResponse) || resultCodeOf(op) != resultUnwillingToPerform {
		t.Fatal("starttls refusal: want unwilling extended response")
	}
	// Still connected: root DSE answers on the same connection.
	rootFilter, _ := goldap.CompileFilter("(objectClass=*)")
	c.send(2, searchOpRaw("", rootFilter))
	entries := 0
	for {
		op, ok := c.recv()
		if !ok {
			t.Fatal("conn dropped after refused StartTLS, want it alive")
		}
		if op.Tag == ber.Tag(goldap.ApplicationSearchResultDone) {
			break
		}
		entries++
	}
	if entries != 1 {
		t.Errorf("root DSE entries = %d, want 1", entries)
	}
}

// TestLDAPSModeServesTLS proves the ldaps listener wraps with TLS:
// an anonymous root DSE read works over the encrypted channel with no
// database behind it.
func TestLDAPSModeServesTLS(t *testing.T) {
	s, err := New(Config{
		Mode: ModeLDAPS, Addr: "127.0.0.1:0", TLSConfig: testTLSMaterial(t),
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c, err := goldap.DialTLS("tcp", s.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial ldaps = %v", err)
	}
	defer c.Close()
	res, err := c.Search(goldap.NewSearchRequest("",
		goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", nil, nil))
	if err != nil {
		t.Fatalf("root DSE over ldaps = %v", err)
	}
	if len(res.Entries) != 1 {
		t.Errorf("entries = %d, want 1", len(res.Entries))
	}
}

// TestStartTLSSuccessUpgrades proves the happy-path upgrade: after
// StartTLS the (unbound) client reads the root DSE over the encrypted
// channel.
func TestStartTLSSuccessUpgrades(t *testing.T) {
	s, err := New(Config{
		Mode: ModeStartTLS, Addr: "127.0.0.1:0", TLSConfig: testTLSMaterial(t),
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c, err := goldap.DialURL("ldap://" + s.Addr().String())
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	defer c.Close()
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true}); err != nil {
		t.Fatalf("starttls = %v", err)
	}
	res, err := c.Search(goldap.NewSearchRequest("",
		goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", nil, nil))
	if err != nil {
		t.Fatalf("root DSE over starttls = %v", err)
	}
	if len(res.Entries) != 1 {
		t.Errorf("entries = %d, want 1", len(res.Entries))
	}
}

// TestStartTLSHandshakeFailureDrops proves a client that vanishes
// mid-handshake only costs its own connection.
func TestStartTLSHandshakeFailureDrops(t *testing.T) {
	s, err := New(Config{
		Mode: ModeStartTLS, Addr: "127.0.0.1:0", TLSConfig: testTLSMaterial(t),
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveTestServer(t, s)
	c := dialRaw(t, s.Addr().String())
	starttls := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
	starttls.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(0), startTLSOID, ""))
	c.send(1, starttls)
	if op, ok := c.recv(); !ok || resultCodeOf(op) != resultSuccess {
		t.Fatal("starttls ack: want success before handshake")
	}
	// Vanish instead of handshaking; the server must drop only us.
	_ = c.conn.Close()
	time.Sleep(500 * time.Millisecond)
	c2, err := goldap.DialURL("ldap://" + s.Addr().String())
	if err != nil {
		t.Fatalf("dial after failed handshake = %v (server died)", err)
	}
	defer c2.Close()
}

func TestStopClosesConnections(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve() }()
	select {
	case <-s.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("server never became ready")
	}
	c1, err := net.DialTimeout("tcp", s.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial 1 = %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", s.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial 2 = %v", err)
	}
	defer c2.Close()
	s.Stop()
	s.Stop() // idempotent
	select {
	case err := <-serveErr:
		if err != nil {
			t.Errorf("Serve = %v, want nil after Stop", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve never returned after Stop")
	}
	for i, c := range []net.Conn{c1, c2} {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var one [1]byte
		if _, err := c.Read(one[:]); err == nil {
			t.Errorf("connection %d stayed open after Stop, want EOF", i+1)
		}
	}
}
