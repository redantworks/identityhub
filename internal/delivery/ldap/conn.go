package ldap

import (
	"bufio"
	"errors"
	"io"
	"net"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// Read deadlines; variables so tests can shorten them. An unbound
// connection may sit idle for ldapIdleTimeout; a message that has
// started to arrive must complete within ldapMessageTimeout.
var (
	ldapIdleTimeout    = 5 * time.Minute
	ldapMessageTimeout = 30 * time.Second
)

// Message size, nesting and write bounds. Requests are small (a bind
// or a search fits in a few kilobytes).
const (
	maxLDAPMessageBytes = 128 << 10
	maxBERDepth         = 32
	ldapWriteTimeout    = 30 * time.Second
)

// The decoder copies every child into each of its parents, so memory
// grows with size times depth and both need a bound. The depth limit
// is only settable package-wide; it therefore also applies to the
// upstream LDAP client, whose responses nest only a few levels.
func init() { ber.MaxNestingDepth = maxBERDepth }

// boundedReader caps the bytes one message may consume from the
// connection, so a fake length prefix cannot make the server buffer
// gigabytes while waiting for bytes that never arrive. The budget
// resets for every message. ber's package-level size limit is
// deliberately unused: it would also cap the LDAP client running in
// this same process.
type boundedReader struct {
	r      io.Reader
	budget int
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.budget <= 0 {
		return 0, errors.New("ldap: message exceeds size limit")
	}
	if len(p) > b.budget {
		p = p[:b.budget]
	}
	n, err := b.r.Read(p)
	b.budget -= n
	return n, err
}

func (b *boundedReader) reset(r io.Reader) {
	b.r = r
	b.budget = maxLDAPMessageBytes
}

// opResponseTag maps a request operation to the APPLICATION tag of its
// LDAPResult-shaped response, so rejected mutations answer in the form
// the client waits for instead of hanging.
func opResponseTag(app uint64) ber.Tag {
	switch app {
	case goldap.ApplicationBindRequest:
		return ber.Tag(goldap.ApplicationBindResponse)
	case goldap.ApplicationSearchRequest:
		return ber.Tag(goldap.ApplicationSearchResultDone)
	case goldap.ApplicationModifyRequest:
		return ber.Tag(goldap.ApplicationModifyResponse)
	case goldap.ApplicationAddRequest:
		return ber.Tag(goldap.ApplicationAddResponse)
	case goldap.ApplicationDelRequest:
		return ber.Tag(goldap.ApplicationDelResponse)
	case goldap.ApplicationCompareRequest:
		return ber.Tag(goldap.ApplicationCompareResponse)
	case goldap.ApplicationExtendedRequest:
		return ber.Tag(goldap.ApplicationExtendedResponse)
	default:
		return ber.Tag(goldap.ApplicationExtendedResponse)
	}
}

// spawn runs fn for one connection. A panic is recovered here, never
// in the read loop: recover does not cross goroutine boundaries, so
// the loop's own recover cannot cover handlers. The panic is reported
// with the offender's address and only its connection is closed — the
// process, and every other connection, survives.
func (s *Server) spawn(peer string, w *connWriter, fn func()) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				s.handlePanic(peer, r)
				w.closeCurrent()
			}
		}()
		fn()
	}()
}

// serveConn runs one accepted connection until it closes, errors, or
// unbinds.
func (s *Server) serveConn(raw net.Conn) {
	peer := peerAddr(raw)
	tc, ok := raw.(*trackedConn)
	if !ok {
		tc = &trackedConn{Conn: raw}
	}
	// Covers reading and decoding; handlers run on their own
	// goroutines and are guarded by spawn.
	defer func() {
		if r := recover(); r != nil {
			s.handlePanic(peer, r)
		}
	}()
	w := &connWriter{conn: tc}
	limited := &boundedReader{}
	limited.reset(tc)
	br := bufio.NewReader(limited)
	// cur always terminates the CURRENT transport: the StartTLS
	// upgrade swaps it, so the deferred close must follow the swap.
	cur := net.Conn(tc)
	defer func() { _ = cur.Close() }()

	for {
		// Bound an unfinished message in both time and size: a
		// stalled or lying client only costs this connection.
		limited.reset(cur)
		tc.awaitMessage(ldapIdleTimeout)
		if _, err := br.Peek(1); err != nil {
			return
		}
		tc.receiveMessage(ldapMessageTimeout)
		pkt, err := ber.ReadPacket(br)
		if err != nil {
			return
		}
		msgID, op, err := parseEnvelope(pkt)
		if err != nil {
			// Without a message ID and operation there is nothing
			// to answer; drop only this connection.
			s.log.Warn("ldap malformed message", "ip", peer, "error", err)
			return
		}
		switch uint64(op.Tag) {
		case goldap.ApplicationBindRequest:
			dn, password, simple, err := parseBindRequest(op)
			if err != nil {
				id, w := msgID, w
				s.spawn(peer, w, func() {
					_ = w.write(resultPacket(id, ber.Tag(goldap.ApplicationBindResponse), resultProtocolError, ""))
				})
				continue
			}
			r := &bindRequest{msgID: msgID, dn: dn, password: password, simple: simple, peer: peer, tc: tc}
			s.spawn(peer, w, func() { s.handleBind(w, r) })
		case goldap.ApplicationUnbindRequest:
			return
		case goldap.ApplicationAbandonRequest:
			// Abandon carries no response by design (RFC 4511 §4.11).
		case goldap.ApplicationSearchRequest:
			sr, err := parseSearchRequest(op)
			if err != nil {
				id, w := msgID, w
				s.spawn(peer, w, func() {
					_ = w.write(resultPacket(id, ber.Tag(goldap.ApplicationSearchResultDone), resultProtocolError, ""))
				})
				continue
			}
			sr.msgID, sr.peer, sr.tc = msgID, peer, tc
			s.spawn(peer, w, func() { s.handleSearch(w, sr) })
		case goldap.ApplicationExtendedRequest:
			name, err := parseExtendedRequest(op)
			if err != nil {
				id, w := msgID, w
				s.spawn(peer, w, func() {
					_ = w.write(extendedResultPacket(id, resultProtocolError, "", ""))
				})
				continue
			}
			if name != startTLSOID {
				id, w := msgID, w
				s.spawn(peer, w, func() { s.handleUnsupportedExtended(w, id, name) })
				continue
			}
			// StartTLS runs synchronously in the read loop so no
			// later request interleaves with the handshake.
			upgraded, err := s.handleStartTLS(w, msgID, peer)
			if err != nil {
				return
			}
			if upgraded == nil {
				// Refused for this mode, but answered: the
				// client stays connected.
				continue
			}
			tc = upgraded
			cur = net.Conn(tc)
			limited.reset(cur)
			br = bufio.NewReader(limited)
		default:
			// Mutations and compares are read-only rejections; an
			// unrecognized operation drops the connection since no
			// response form can be addressed to it.
			if _, known := map[uint64]bool{
				goldap.ApplicationModifyRequest: true, goldap.ApplicationAddRequest: true,
				goldap.ApplicationDelRequest: true, goldap.ApplicationCompareRequest: true,
			}[uint64(op.Tag)]; !known {
				s.log.Warn("ldap unknown operation", "ip", peer, "tag", uint64(op.Tag))
				return
			}
			id, tag, w := msgID, opResponseTag(uint64(op.Tag)), w
			s.spawn(peer, w, func() {
				_ = w.write(resultPacket(id, tag, resultUnwillingToPerform, "operation not supported by this server"))
			})
		}
	}
}

// handleUnsupportedExtended rejects an extended operation that is not
// StartTLS with the operation's own response form.
func (s *Server) handleUnsupportedExtended(w *connWriter, msgID int64, name string) {
	s.log.Warn("ldap unsupported extended operation", "name", name)
	_ = w.write(extendedResultPacket(msgID, resultUnwillingToPerform, "operation not supported by this server", name))
}

// peerAddr returns the peer IP without the port for audit and logs.
func peerAddr(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}
