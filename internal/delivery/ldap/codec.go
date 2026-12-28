package ldap

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// LDAP result codes (RFC 4511 §4.1.9) used by this provider.
const (
	resultSuccess                  = 0
	resultOperationsError          = 1
	resultProtocolError            = 2
	resultSizeLimitExceeded        = 4
	resultAuthMethodNotSupported   = 7
	resultNoSuchObject             = 32
	resultInvalidCredentials       = 49
	resultInsufficientAccessRights = 50
	resultUnavailable              = 52
	resultUnwillingToPerform       = 53
)

// startTLSOID is the StartTLS extended operation name (RFC 4511 §4.14).
const startTLSOID = "1.3.6.1.4.1.1466.20037"

// Response APPLICATION tags for the operations this provider answers.
var (
	applicationBindResponseTag = ber.Tag(goldap.ApplicationBindResponse)
	applicationSearchDoneTag   = ber.Tag(goldap.ApplicationSearchResultDone)
	applicationSearchEntryTag  = ber.Tag(goldap.ApplicationSearchResultEntry)
	applicationExtendedRespTag = ber.Tag(goldap.ApplicationExtendedResponse)
)

// bindRequest is a decoded simple-bind operation.
type bindRequest struct {
	msgID    int64
	dn       string
	password string
	// simple is false for SASL choices, which this server rejects.
	simple bool
	peer   string
	tc     *trackedConn
}

// searchRequest is a decoded search operation.
type searchRequest struct {
	msgID     int64
	base      string
	scope     int
	sizeLimit int
	typesOnly bool
	filter    string
	attrs     []string
	peer      string
	tc        *trackedConn
}

// parseEnvelope splits one LDAPMessage into its message ID and protocol
// operation. Controls after the operation are ignored: this provider
// implements no controls.
func parseEnvelope(pkt *ber.Packet) (int64, *ber.Packet, error) {
	if pkt == nil || pkt.Tag != ber.TagSequence || len(pkt.Children) < 2 {
		return 0, nil, errors.New("ldap: malformed message envelope")
	}
	msgID, ok := berInt(pkt.Children[0])
	if !ok {
		return 0, nil, errors.New("ldap: malformed message ID")
	}
	op := pkt.Children[1]
	if op.ClassType != ber.ClassApplication {
		return 0, nil, errors.New("ldap: not a protocol operation")
	}
	return msgID, op, nil
}

// parseBindRequest decodes a BindRequest operation (RFC 4511 §4.2.1).
func parseBindRequest(op *ber.Packet) (dn, password string, simple bool, err error) {
	if len(op.Children) < 3 {
		return "", "", false, errors.New("ldap: truncated bind request")
	}
	name, ok := berString(op.Children[1])
	if !ok {
		return "", "", false, errors.New("ldap: malformed bind DN")
	}
	auth := op.Children[2]
	if auth.ClassType != ber.ClassContext {
		return "", "", false, errors.New("ldap: malformed bind credentials")
	}
	switch auth.Tag {
	case 0: // simple
		return name, string(auth.Data.Bytes()), true, nil
	default: // sasl or anything else
		return name, "", false, nil
	}
}

// parseSearchRequest decodes a SearchRequest operation (RFC 4511 §4.5.1).
// Dereference aliases and time limits are accepted and ignored, matching
// the previous behavior.
func parseSearchRequest(op *ber.Packet) (*searchRequest, error) {
	const wantChildren = 7 // through the filter; attributes are optional
	if len(op.Children) < wantChildren {
		return nil, errors.New("ldap: truncated search request")
	}
	base, ok := berString(op.Children[0])
	if !ok {
		return nil, errors.New("ldap: malformed search base")
	}
	scope, ok := berInt(op.Children[1])
	if !ok {
		return nil, errors.New("ldap: malformed search scope")
	}
	sizeLimit, ok := berInt(op.Children[3])
	if !ok {
		return nil, errors.New("ldap: malformed search size limit")
	}
	typesOnly, ok := berBool(op.Children[5])
	if !ok {
		return nil, errors.New("ldap: malformed search typesOnly")
	}
	filter, err := goldap.DecompileFilter(op.Children[6])
	if err != nil {
		return nil, fmt.Errorf("ldap: bad search filter: %w", err)
	}
	r := &searchRequest{base: base, scope: int(scope), sizeLimit: int(sizeLimit), typesOnly: typesOnly, filter: filter}
	if len(op.Children) > 7 {
		attrs := op.Children[7]
		if attrs.Tag != ber.TagSequence || attrs.ClassType != ber.ClassUniversal {
			return nil, errors.New("ldap: malformed search attributes")
		}
		for _, a := range attrs.Children {
			name, ok := berString(a)
			if !ok {
				return nil, errors.New("ldap: malformed search attribute")
			}
			r.attrs = append(r.attrs, name)
		}
	}
	return r, nil
}

// parseExtendedRequest decodes an ExtendedRequest operation name
// (RFC 4511 §4.12). Clients carry the OID as a dotted string in
// context [0] (go-ldap encodes it that way), so no OID conversion
// applies.
func parseExtendedRequest(op *ber.Packet) (string, error) {
	if len(op.Children) < 1 {
		return "", errors.New("ldap: truncated extended request")
	}
	name := op.Children[0]
	if name.ClassType != ber.ClassContext || name.Tag != 0 {
		return "", errors.New("ldap: malformed extended request name")
	}
	s := name.Data.String()
	if s == "" {
		return "", errors.New("ldap: empty extended request name")
	}
	return s, nil
}

// berInt reads an INTEGER/ENUMERATED child as int64.
func berInt(p *ber.Packet) (int64, bool) {
	if p == nil {
		return 0, false
	}
	switch v := p.Value.(type) {
	case int64:
		return v, true
	case int:
		return int64(v), true
	case int32:
		return int64(v), true
	case uint64:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint8:
		return int64(v), true
	}
	// Fall back to the raw big-endian content (small magnitudes only).
	b := p.Data.Bytes()
	if len(b) == 0 || len(b) > 8 {
		return 0, false
	}
	var n int64
	for _, c := range b {
		n = n<<8 | int64(c)
	}
	return n, true
}

// berBool reads a BOOLEAN child.
func berBool(p *ber.Packet) (bool, bool) {
	if p == nil {
		return false, false
	}
	if v, ok := p.Value.(bool); ok {
		return v, true
	}
	b := p.Data.Bytes()
	if len(b) != 1 {
		return false, false
	}
	return b[0] != 0, true
}

// berString reads an OCTET STRING child.
func berString(p *ber.Packet) (string, bool) {
	if p == nil {
		return "", false
	}
	if s, ok := p.Value.(string); ok {
		return s, true
	}
	return p.Data.String(), true
}

// resultPacket builds an LDAPMessage envelope carrying one result
// operation (bind/search-done/extended): result code, empty matched DN
// and the diagnostic message clients surface.
func resultPacket(msgID int64, appTag ber.Tag, code int, diag string) *ber.Packet {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	res := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appTag, nil, "Result")
	res.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "Result Code"))
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "Diagnostic Message"))
	env.AppendChild(res)
	return env
}

// extendedResultPacket is resultPacket plus the extended response name
// (responseName [10], RFC 4511 §4.12), which clients require on
// StartTLS answers. Children must be complete before the parent is
// appended: AppendChild snapshots the child's bytes into the parent,
// so a later mutation would fall outside the encoded length.
func extendedResultPacket(msgID int64, code int, diag, name string) *ber.Packet {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	res := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedResponse), nil, "Result")
	res.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "Result Code"))
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "Diagnostic Message"))
	res.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(10), name, "Response Name"))
	env.AppendChild(res)
	return env
}

// searchEntryPacket builds one SearchResultEntry message (RFC 4511
// §4.5.2): the entry DN plus its selected attributes. Values ride in a
// SET OF, exactly as clients parse them.
func searchEntryPacket(msgID int64, dn string, attrs []namedValues) *ber.Packet {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
	res := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationSearchResultEntry), nil, "Search Result Entry")
	res.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "DN"))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attributes")
	for _, a := range attrs {
		attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a.name, "Type"))
		vals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Values")
		for _, v := range a.values {
			vals.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "Value"))
		}
		attr.AppendChild(vals)
		list.AppendChild(attr)
	}
	res.AppendChild(list)
	env.AppendChild(res)
	return env
}

// namedValues is one attribute with its selected values.
type namedValues struct {
	name   string
	values []string
}

// connWriter serializes response writes on one connection. The
// transport is swapped on StartTLS; the mutex keeps a pre-upgrade
// write from interleaving with the handshake.
type connWriter struct {
	mu   sync.Mutex
	conn net.Conn
}

func (w *connWriter) write(pkt *ber.Packet) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	// A client that never reads must not pin a handler goroutine
	// forever; each write gets its own bounded window.
	if err := w.conn.SetWriteDeadline(time.Now().Add(ldapWriteTimeout)); err != nil {
		return err
	}
	err := writeFull(w.conn, pkt.Bytes())
	_ = w.conn.SetWriteDeadline(time.Time{})
	return err
}

// upgradeToTLS writes pkt and performs the TLS handshake atomically:
// the lock is held across both, so no handler goroutine can slip a
// plaintext write in between. It returns the rewrapped connection.
func (w *connWriter) upgradeToTLS(pkt *ber.Packet, cfg *tls.Config) (*trackedConn, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := writeFull(w.conn, pkt.Bytes()); err != nil {
		return nil, err
	}
	tlsConn := tls.Server(w.conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return nil, err
	}
	upgraded := &trackedConn{Conn: tlsConn}
	w.conn = upgraded
	return upgraded, nil
}

// closeCurrent drops the connection behind the writer, whatever
// transport it currently runs on.
func (w *connWriter) closeCurrent() {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.Close()
}

func writeFull(conn net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := conn.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}
