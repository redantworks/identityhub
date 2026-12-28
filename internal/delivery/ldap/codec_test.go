package ldap

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

func bindOpPacket(dn, password string, sasl bool) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationBindRequest), nil, "Bind")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "Name"))
	if sasl {
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(3), "mech", "SASL"))
	} else {
		op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(0), password, "Simple"))
	}
	return op
}

func envelopePacket(msgID int64, op *ber.Packet) *ber.Packet {
	env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "ID"))
	env.AppendChild(op)
	return env
}

func searchOpPacket() *ber.Packet {
	filter, err := goldap.CompileFilter("(&(uid=alice)(objectClass=*))")
	if err != nil {
		panic(err)
	}
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationSearchRequest), nil, "Search")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ou=users,dc=x", "Base"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 2, "Scope"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "Deref"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 10, "Size"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "Time"))
	op.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, "TypesOnly"))
	op.AppendChild(filter)
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attrs")
	attrs.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid", "Attr"))
	op.AppendChild(attrs)
	return op
}

func TestBerScalars(t *testing.T) {
	i, ok := berInt(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(7), ""))
	if !ok || i != 7 {
		t.Errorf("berInt = %d,%v want 7,true", i, ok)
	}
	s, ok := berString(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=x", ""))
	if !ok || s != "uid=x" {
		t.Errorf("berString = %q,%v", s, ok)
	}
	b, ok := berBool(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, true, ""))
	if !ok || !b {
		t.Errorf("berBool = %v,%v", b, ok)
	}
	if _, ok := berInt(nil); ok {
		t.Error("berInt(nil) = true, want false")
	}
}

type noPortAddr struct{}

func (noPortAddr) Network() string { return "tcp" }
func (noPortAddr) String() string  { return "hostwithoutport" }

type noPortConn struct {
	net.Conn
}

func (noPortConn) RemoteAddr() net.Addr { return noPortAddr{} }

func TestBerScalarTypes(t *testing.T) {
	cases := []struct {
		pkt  *ber.Packet
		want int64
	}{
		{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int(7), ""), 7},
		{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int32(7), ""), 7},
		{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, uint64(7), ""), 7},
		{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, uint32(7), ""), 7},
		{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, uint8(7), ""), 7},
		{ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 2, ""), 2},
	}
	for i, tc := range cases {
		if got, ok := berInt(tc.pkt); !ok || got != tc.want {
			t.Errorf("case %d: berInt = %d,%v want %d,true", i, got, ok, tc.want)
		}
	}
	empty := ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, nil, "")
	if _, ok := berInt(empty); ok {
		t.Error("berInt(empty) = true, want false")
	}
	if _, ok := berString(nil); ok {
		t.Error("berString(nil) = true, want false")
	}
	if _, ok := berBool(nil); ok {
		t.Error("berBool(nil) = true, want false")
	}
	raw := ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, nil, "")
	raw.Data.Write([]byte{0x01})
	if v, ok := berBool(raw); !ok || !v {
		t.Errorf("berBool(raw) = %v,%v", v, ok)
	}
}

func TestPeerAddrEdgeCases(t *testing.T) {
	if got := peerAddr(nil); got != "" {
		t.Errorf("peerAddr(nil) = %q, want empty", got)
	}
	if got := peerAddr(noPortConn{}); got != "hostwithoutport" {
		t.Errorf("peerAddr(no-port) = %q", got)
	}
	if got := hostOf(noPortConn{}); got != "hostwithoutport" {
		t.Errorf("hostOf(no-port) = %q", got)
	}
}

func TestLoadTLSConfigPaths(t *testing.T) {
	in := &tls.Config{MinVersion: tls.VersionTLS10}
	got, err := loadTLSConfig(Config{TLSConfig: in})
	if err != nil || got.MinVersion != tls.VersionTLS12 {
		t.Errorf("min version raised = %v,%v", got.MinVersion, err)
	}
	if in.MinVersion != tls.VersionTLS10 {
		t.Error("input TLS config mutated, want cloned")
	}
	keep, err := loadTLSConfig(Config{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}})
	if err != nil || keep.MinVersion != tls.VersionTLS13 {
		t.Errorf("higher version kept = %v,%v", keep.MinVersion, err)
	}
}

func TestServeAfterStopFails(t *testing.T) {
	s, err := New(Config{
		Mode: ModePlain, Addr: "127.0.0.1:0",
		AllowedCIDRs: []*net.IPNet{mustCIDR(t, "127.0.0.0/8")},
	}, testDeps())
	if err != nil {
		t.Fatalf("New = %v", err)
	}
	s.Stop()
	if err := s.Serve(); err == nil {
		t.Error("Serve after Stop: want error")
	}
}

func TestParseEnvelope(t *testing.T) {
	id, op, err := parseEnvelope(envelopePacket(42, bindOpPacket("uid=a", "p", false)))
	if err != nil {
		t.Fatalf("parseEnvelope = %v", err)
	}
	if id != 42 || op.Tag != ber.Tag(goldap.ApplicationBindRequest) {
		t.Errorf("envelope = (%d,%d)", id, op.Tag)
	}
	truncated := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	if _, _, err := parseEnvelope(truncated); err == nil {
		t.Error("truncated envelope: want error")
	}
	notSeq := ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "x", "")
	if _, _, err := parseEnvelope(notSeq); err == nil {
		t.Error("non-sequence: want error")
	}
	nonApp := envelopePacket(1, ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, ""))
	if _, _, err := parseEnvelope(nonApp); err == nil {
		t.Error("non-application op: want error")
	}
}

func TestParseBindRequest(t *testing.T) {
	dn, pw, simple, err := parseBindRequest(bindOpPacket("uid=alice,ou=users,dc=x", "s3cret", false))
	if err != nil || dn != "uid=alice,ou=users,dc=x" || pw != "s3cret" || !simple {
		t.Errorf("bind = %q,%q,%v,%v", dn, pw, simple, err)
	}
	_, _, simple, err = parseBindRequest(bindOpPacket("uid=alice", "", true))
	if err != nil || simple {
		t.Errorf("sasl bind simple = %v,%v want false,nil", simple, err)
	}
	short := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationBindRequest), nil, "")
	if _, _, _, err := parseBindRequest(short); err == nil {
		t.Error("truncated bind: want error")
	}
}

func TestParseSearchRequest(t *testing.T) {
	r, err := parseSearchRequest(searchOpPacket())
	if err != nil {
		t.Fatalf("parseSearch = %v", err)
	}
	if r.base != "ou=users,dc=x" || r.scope != 2 || r.sizeLimit != 10 || r.typesOnly {
		t.Errorf("search = %+v", r)
	}
	if r.filter != "(&(uid=alice)(objectClass=*))" {
		t.Errorf("filter = %q", r.filter)
	}
	if len(r.attrs) != 1 || r.attrs[0] != "uid" {
		t.Errorf("attrs = %v", r.attrs)
	}
	// No attribute list is valid: the client wants everything.
	op := searchOpPacket()
	op.Children = op.Children[:7]
	r, err = parseSearchRequest(op)
	if err != nil || r.attrs != nil {
		t.Errorf("attr-less search = %+v,%v", r, err)
	}
	bad := searchOpPacket()
	bad.Children[6] = ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "???", "Bad")
	if _, err := parseSearchRequest(bad); err == nil {
		t.Error("bad filter: want error")
	}
	short := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationSearchRequest), nil, "")
	if _, err := parseSearchRequest(short); err == nil {
		t.Error("truncated search: want error")
	}
}

func TestParseExtendedRequest(t *testing.T) {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(0), startTLSOID, "Name"))
	name, err := parseExtendedRequest(op)
	if err != nil || name != startTLSOID {
		t.Errorf("extended = %q,%v", name, err)
	}
	empty := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
	if _, err := parseExtendedRequest(empty); err == nil {
		t.Error("truncated extended: want error")
	}
	blank := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(goldap.ApplicationExtendedRequest), nil, "")
	blank.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.Tag(0), "", "Name"))
	if _, err := parseExtendedRequest(blank); err == nil {
		t.Error("empty name: want error")
	}
}

// decodeResult reads a response packet back into its operation tag,
// result code and diagnostic message.
func decodeResult(t *testing.T, pkt *ber.Packet) (ber.Tag, int64, string) {
	t.Helper()
	back, err := ber.ReadPacket(bytes.NewReader(pkt.Bytes()))
	if err != nil {
		t.Fatalf("re-decode = %v", err)
	}
	op := back.Children[1]
	code, ok := berInt(op.Children[0])
	if !ok {
		t.Fatal("no result code")
	}
	return op.Tag, code, op.Children[2].Data.String()
}

func TestResultPacketRoundTrip(t *testing.T) {
	tag, code, diag := decodeResult(t, resultPacket(9, ber.Tag(goldap.ApplicationBindResponse), resultInvalidCredentials, "nope"))
	if tag != ber.Tag(goldap.ApplicationBindResponse) || code != 49 || diag != "nope" {
		t.Errorf("bind result = (%d,%d,%q)", tag, code, diag)
	}
	tag, code, _ = decodeResult(t, extendedResultPacket(3, resultSuccess, "", startTLSOID))
	if tag != ber.Tag(goldap.ApplicationExtendedResponse) || code != 0 {
		t.Errorf("extended result = (%d,%d)", tag, code)
	}
	back, err := ber.ReadPacket(bytes.NewReader(extendedResultPacket(3, resultSuccess, "", startTLSOID).Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	name := back.Children[1].Children[3]
	if name.ClassType != ber.ClassContext || name.Tag != 10 || name.Data.String() != startTLSOID {
		t.Errorf("response name = class %d tag %d %q", name.ClassType, name.Tag, name.Data.String())
	}
}

func TestSearchEntryPacketRoundTrip(t *testing.T) {
	pkt := searchEntryPacket(5, "uid=a,ou=users,dc=x", []namedValues{
		{name: "uid", values: []string{"a"}},
		{name: "mail", values: nil},
	})
	back, err := ber.ReadPacket(bytes.NewReader(pkt.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	op := back.Children[1]
	if op.Tag != ber.Tag(goldap.ApplicationSearchResultEntry) {
		t.Fatalf("entry tag = %d", op.Tag)
	}
	if dn := op.Children[0].Data.String(); dn != "uid=a,ou=users,dc=x" {
		t.Errorf("entry DN = %q", dn)
	}
	attrs := op.Children[1]
	if len(attrs.Children) != 2 {
		t.Fatalf("attrs = %d, want 2", len(attrs.Children))
	}
	vals := attrs.Children[0].Children[1]
	if vals.Tag != ber.TagSet || len(vals.Children) != 1 {
		t.Errorf("values not a 1-element SET: tag %d n %d", vals.Tag, len(vals.Children))
	}
	if empty := attrs.Children[1].Children[1]; len(empty.Children) != 0 {
		t.Errorf("typesOnly attr has %d values, want 0", len(empty.Children))
	}
}

func TestOpResponseTag(t *testing.T) {
	cases := map[uint64]ber.Tag{
		goldap.ApplicationBindRequest:    ber.Tag(goldap.ApplicationBindResponse),
		goldap.ApplicationSearchRequest:  ber.Tag(goldap.ApplicationSearchResultDone),
		goldap.ApplicationModifyRequest:  ber.Tag(goldap.ApplicationModifyResponse),
		goldap.ApplicationAddRequest:     ber.Tag(goldap.ApplicationAddResponse),
		goldap.ApplicationDelRequest:     ber.Tag(goldap.ApplicationDelResponse),
		goldap.ApplicationCompareRequest: ber.Tag(goldap.ApplicationCompareResponse),
		999:                              ber.Tag(goldap.ApplicationExtendedResponse),
	}
	for in, want := range cases {
		if got := opResponseTag(in); got != want {
			t.Errorf("opResponseTag(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestBoundedReader(t *testing.T) {
	b := &boundedReader{r: bytes.NewReader([]byte("0123456789ABCDEF")), budget: 10}
	buf := make([]byte, 20)
	n, err := b.Read(buf)
	if err != nil || n != 10 || b.budget != 0 {
		t.Fatalf("first read = %d,%v budget %d", n, err, b.budget)
	}
	if _, err := b.Read(buf); err == nil {
		t.Error("over-budget read: want error")
	}
}

func TestConnWriterRoundTrip(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	w := &connWriter{conn: a}
	done := make(chan error, 1)
	go func() { done <- w.write(resultPacket(11, applicationSearchDoneTag, resultSuccess, "")) }()
	back, err := ber.ReadPacket(b)
	if err != nil {
		t.Fatalf("read back = %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write = %v", err)
	}
	op := back.Children[1]
	if code, _ := berInt(op.Children[0]); code != 0 {
		t.Errorf("code = %d, want 0", code)
	}
}
