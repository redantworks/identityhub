package ldap

import (
	"net"
	"testing"
	"time"
)

// deadlineConn reports every read deadline the server sets, so tests
// can act at a known point of the read loop instead of sleeping.
type deadlineConn struct {
	net.Conn
	set chan struct{}
}

func (c deadlineConn) SetReadDeadline(t time.Time) error {
	err := c.Conn.SetReadDeadline(t)
	select {
	case c.set <- struct{}{}:
	default:
	}
	return err
}

func (c deadlineConn) waitDeadline(t *testing.T) {
	t.Helper()
	select {
	case <-c.set:
	case <-time.After(5 * time.Second):
		t.Fatal("server never set a read deadline")
	}
}

// idleTestConn serves one connection and returns the client end, the
// server end and the server's deadline signal. The two timeouts differ
// widely so a test can tell which one applied.
func idleTestConn(t *testing.T) (net.Conn, *trackedConn, deadlineConn) {
	t.Helper()
	idle, message := ldapIdleTimeout, ldapMessageTimeout
	ldapIdleTimeout, ldapMessageTimeout = time.Second, 200*time.Millisecond

	s := leafTestServer()
	s.log = testLogger()
	client, raw := net.Pipe()
	conn := deadlineConn{Conn: raw, set: make(chan struct{}, 16)}
	server := &trackedConn{Conn: conn}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveConn(server)
	}()
	t.Cleanup(func() {
		_ = client.Close()
		<-done
		ldapIdleTimeout, ldapMessageTimeout = idle, message
	})
	conn.waitDeadline(t) // the loop is now waiting for a message
	return client, server, conn
}

// dropped reports whether the server closes c within wait.
func dropped(t *testing.T, c net.Conn, wait time.Duration) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(wait))
	_, err := c.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("unexpected data from server")
	}
	nerr, ok := err.(net.Error)
	return !ok || !nerr.Timeout()
}

// sendHalfMessage starts a message and waits until the server has
// switched to the message deadline.
func sendHalfMessage(t *testing.T, client net.Conn, conn deadlineConn) {
	t.Helper()
	if _, err := client.Write([]byte{0x30, 0x20}); err != nil {
		t.Fatalf("write = %v", err)
	}
	conn.waitDeadline(t)
}

// Given an unbound connection, when it stays silent, then it is dropped.
func TestUnboundIdleConnectionIsDropped(t *testing.T) {
	client, _, _ := idleTestConn(t)
	if !dropped(t, client, 3*time.Second) {
		t.Error("unbound idle connection stayed open")
	}
}

// Given a bind completing while the server already waits for the next
// message, when the client stays idle, then the connection survives.
func TestBoundIdleConnectionSurvives(t *testing.T) {
	client, server, _ := idleTestConn(t)
	server.markBound()
	if dropped(t, client, 1500*time.Millisecond) {
		t.Error("bound idle connection was dropped")
	}
}

// Given a bound connection, when a message stalls halfway, then it is
// dropped after the message timeout, not the idle one.
func TestStalledMessageIsDropped(t *testing.T) {
	client, server, conn := idleTestConn(t)
	server.markBound()
	conn.waitDeadline(t) // markBound lifting the idle deadline
	sendHalfMessage(t, client, conn)
	if !dropped(t, client, 700*time.Millisecond) {
		t.Error("stalled message outlived the message timeout")
	}
}

// Given a half-sent message, when a bind completes meanwhile, then the
// message deadline stays in force.
func TestBindKeepsDeadlineOfArrivingMessage(t *testing.T) {
	client, server, conn := idleTestConn(t)
	sendHalfMessage(t, client, conn)
	server.markBound()
	if !dropped(t, client, 700*time.Millisecond) {
		t.Error("bind lifted the deadline of an arriving message")
	}
}
