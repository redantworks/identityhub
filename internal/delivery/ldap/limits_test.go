package ldap

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

type panicReadConn struct {
	net.Conn
	closed bool
}

func (c *panicReadConn) Read([]byte) (int, error) { panic("decode boom") }

func (c *panicReadConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}

// Given a panic while reading or decoding, when the connection is
// served, then only that connection is closed and the panic is logged.
func TestReadLoopPanicIsContained(t *testing.T) {
	var buf bytes.Buffer
	s := &Server{log: slog.New(slog.NewTextHandler(&buf, nil))}
	a, b := net.Pipe()
	defer b.Close()
	conn := &panicReadConn{Conn: a}

	s.serveConn(conn)

	if !conn.closed {
		t.Error("panicking connection stayed open")
	}
	if !strings.Contains(buf.String(), "decode boom") {
		t.Errorf("panic log = %q, want the panic value", buf.String())
	}
}

func rootDSESearch(t *testing.T, addr, filter string) error {
	t.Helper()
	c, err := goldap.DialURL("ldap://" + addr)
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	defer c.Close()
	c.SetTimeout(5 * time.Second)
	_, err = c.Search(goldap.NewSearchRequest("", goldap.ScopeBaseObject,
		goldap.NeverDerefAliases, 0, 0, false, filter, nil, nil))
	return err
}

func nestedFilter(depth int) string {
	return strings.Repeat("(!", depth) + "(objectClass=*)" + strings.Repeat(")", depth)
}

// Given a message nested deeper than any real client sends, when it
// arrives, then it is refused; ordinary nesting keeps working.
func TestNestingDepthIsBounded(t *testing.T) {
	s := liveTestServer(t)
	serveTestServer(t, s)
	addr := s.Addr().String()

	if err := rootDSESearch(t, addr, nestedFilter(10)); err != nil {
		t.Errorf("depth 10 = %v, want success", err)
	}
	if err := rootDSESearch(t, addr, nestedFilter(40)); err == nil {
		t.Error("depth 40 accepted, want refusal")
	}
}

// sizedRequest builds an unsupported extended request whose encoded
// message is exactly total bytes.
func sizedRequest(t *testing.T, total int) []byte {
	t.Helper()
	build := func(n int) []byte {
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, strings.Repeat("1", n), ""))
		return envelopePacket(1, op).Bytes()
	}
	overhead := len(build(total)) - total
	msg := build(total - overhead)
	if len(msg) != total {
		t.Fatalf("built %d bytes, want %d", len(msg), total)
	}
	return msg
}

// Given a message of 128 KiB, when it arrives, then it is answered;
// one byte more and the connection is dropped unanswered.
func TestMessageSizeIsBounded(t *testing.T) {
	s := liveTestServer(t)
	serveTestServer(t, s)

	send := func(size int) error {
		c, err := net.DialTimeout("tcp", s.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial = %v", err)
		}
		defer c.Close()
		// The server may drop mid-write; the read below is the verdict.
		_, _ = c.Write(sizedRequest(t, size))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Read(make([]byte, 1))
		return err
	}

	if err := send(128 << 10); err != nil {
		t.Errorf("128 KiB request = %v, want a response", err)
	}
	err := send(128<<10 + 1)
	var nerr net.Error
	if err == nil || (errors.As(err, &nerr) && nerr.Timeout()) {
		t.Errorf("request over 128 KiB = %v, want the connection dropped", err)
	}
}
