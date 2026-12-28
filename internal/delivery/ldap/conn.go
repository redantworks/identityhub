package ldap

import (
	"bufio"
	"net"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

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

// serveConn runs one accepted connection until it closes, errors, or
// unbinds. A panic in any single connection is recovered here so only
// the offending connection drops — never the process — and the drop is
// reported with the offender's address.
func (s *Server) serveConn(raw net.Conn) {
	peer := peerAddr(raw)
	tc, ok := raw.(*trackedConn)
	if !ok {
		tc = &trackedConn{Conn: raw}
	}
	defer func() {
		if r := recover(); r != nil {
			s.handlePanic(peer, r)
		}
	}()
	w := &connWriter{conn: tc}
	br := bufio.NewReader(tc)
	// closeConn always terminates the CURRENT transport: the StartTLS
	// upgrade swaps it, so the deferred close must follow the swap.
	cur := net.Conn(tc)
	defer func() { _ = cur.Close() }()

	for {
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
				go func() {
					_ = w.write(resultPacket(id, ber.Tag(goldap.ApplicationBindResponse), resultProtocolError, ""))
				}()
				continue
			}
			r := &bindRequest{msgID: msgID, dn: dn, password: password, simple: simple, peer: peer, tc: tc}
			go s.handleBind(w, r)
		case goldap.ApplicationUnbindRequest:
			return
		case goldap.ApplicationAbandonRequest:
			// Abandon carries no response by design (RFC 4511 §4.11).
		case goldap.ApplicationSearchRequest:
			sr, err := parseSearchRequest(op)
			if err != nil {
				id, w := msgID, w
				go func() {
					_ = w.write(resultPacket(id, ber.Tag(goldap.ApplicationSearchResultDone), resultProtocolError, ""))
				}()
				continue
			}
			sr.msgID, sr.peer, sr.tc = msgID, peer, tc
			go s.handleSearch(w, sr)
		case goldap.ApplicationExtendedRequest:
			name, err := parseExtendedRequest(op)
			if err != nil {
				id, w := msgID, w
				go func() {
					_ = w.write(extendedResultPacket(id, resultProtocolError, "", ""))
				}()
				continue
			}
			if name != startTLSOID {
				id, w := msgID, w
				go s.handleUnsupportedExtended(w, id, name)
				continue
			}
			// StartTLS runs synchronously in the read loop so no
			// later request interleaves with the handshake.
			upgraded, ok := s.handleStartTLS(w, msgID, tc, peer)
			if !ok {
				return
			}
			tc = upgraded
			w.swap(tc)
			cur = net.Conn(tc)
			br = bufio.NewReader(tc)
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
			go func() {
				_ = w.write(resultPacket(id, tag, resultUnwillingToPerform, "operation not supported by this server"))
			}()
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
