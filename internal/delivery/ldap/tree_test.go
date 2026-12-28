package ldap

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	"github.com/redantworks/identityhub/internal/domain"
)

// fakeUsers serves a fixed directory without a database.
type fakeUsers struct {
	stubUsers
	all    []domain.User
	byName map[string]domain.User
	byID   map[uuid.UUID]domain.User
}

func (f fakeUsers) AllActive(_ context.Context) ([]domain.User, error) {
	var out []domain.User
	for _, u := range f.all {
		if u.IsActive {
			out = append(out, u)
		}
	}
	return out, nil
}

func (f fakeUsers) ByUsername(_ context.Context, username string) (domain.User, error) {
	if u, ok := f.byName[username]; ok {
		return u, nil
	}
	return domain.User{}, domain.ErrNotFound
}

func (f fakeUsers) ByUsernameFold(_ context.Context, username string) (domain.User, error) {
	for name, u := range f.byName {
		if strings.EqualFold(name, username) {
			return u, nil
		}
	}
	return domain.User{}, domain.ErrNotFound
}

func (f fakeUsers) ByID(_ context.Context, id uuid.UUID) (domain.User, error) {
	if u, ok := f.byID[id]; ok {
		return u, nil
	}
	return domain.User{}, domain.ErrNotFound
}

// fakeGroups serves fixed memberships without a database.
type fakeGroups struct {
	stubGroups
	all       []domain.Group
	byName    map[string]domain.Group
	usernames map[uuid.UUID][]string
	memberIDs map[uuid.UUID][]uuid.UUID
	ofUser    map[uuid.UUID][]domain.Group
	err       error
}

func (f fakeGroups) All(_ context.Context) ([]domain.Group, error) {
	return f.all, f.err
}

func (f fakeGroups) ByName(_ context.Context, n string) (domain.Group, error) {
	if g, ok := f.byName[n]; ok {
		return g, nil
	}
	return domain.Group{}, domain.ErrNotFound
}

func (f fakeGroups) MemberIDs(_ context.Context, id uuid.UUID) ([]uuid.UUID, error) {
	return f.memberIDs[id], nil
}

func (f fakeGroups) MemberUsernamesByGroup(_ context.Context) (map[uuid.UUID][]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.usernames, nil
}

func (f fakeGroups) GroupsOfUser(_ context.Context, id uuid.UUID) ([]domain.Group, error) {
	return f.ofUser[id], nil
}

// fakeAttrs serves fixed custom attributes.
type fakeAttrs struct {
	domain.UserAttrStore
	values map[uuid.UUID]map[string][]string
	err    error
}

func (f fakeAttrs) ValuesOfUser(_ context.Context, id uuid.UUID) (map[string][]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.values[id], nil
}

func (f fakeAttrs) ValuesForUsers(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]map[string][]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := map[uuid.UUID]map[string][]string{}
	for _, id := range ids {
		if v, ok := f.values[id]; ok {
			out[id] = v
		}
	}
	return out, nil
}

type fakeVersion struct {
	v   int64
	err error
}

func (f fakeVersion) Current(_ context.Context) (int64, error) {
	return f.v, f.err
}

// treeTestServer wires a Server over fixed directory data: two active
// users, one inactive user, one group and one custom attribute.
func treeTestServer(t *testing.T) *Server {
	t.Helper()
	alice := domain.User{ID: uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		Username: "alice", DisplayName: "Alice", Email: "alice@example.com",
		UIDNumber: 10001, IsActive: true}
	bob := domain.User{ID: uuid.MustParse("22222222-2222-2222-2222-222222222222"),
		Username: "bob", DisplayName: "Bob", UIDNumber: 10002, IsActive: true}
	carol := domain.User{ID: uuid.MustParse("33333333-3333-3333-3333-333333333333"),
		Username: "carol", DisplayName: "Carol", UIDNumber: 10003, IsActive: false}
	eng := domain.Group{ID: uuid.MustParse("44444444-4444-4444-4444-444444444444"),
		Name: "eng", GIDNumber: 30219, Description: "engineering"}
	ghostID := uuid.MustParse("55555555-5555-5555-5555-555555555555")
	tree, err := NewDNTree(BaseDN)
	if err != nil {
		t.Fatal(err)
	}
	ver := fakeVersion{v: 7}
	log := testLogger()
	return &Server{
		mode: ModePlain, addr: "127.0.0.1:0", dn: tree,
		auth: nil,
		users: fakeUsers{all: []domain.User{alice, bob, carol},
			byName: map[string]domain.User{"alice": alice, "bob": bob, "carol": carol},
			byID:   map[uuid.UUID]domain.User{alice.ID: alice, bob.ID: bob, carol.ID: carol}},
		groups: fakeGroups{all: []domain.Group{eng},
			byName:    map[string]domain.Group{"eng": eng},
			usernames: map[uuid.UUID][]string{eng.ID: {"alice", "bob", "ghost"}},
			memberIDs: map[uuid.UUID][]uuid.UUID{eng.ID: {alice.ID, bob.ID, ghostID}},
			ofUser:    map[uuid.UUID][]domain.Group{alice.ID: {eng}, bob.ID: {eng}}},
		attrs: fakeAttrs{values: map[uuid.UUID]map[string][]string{
			alice.ID: {"dept": {"eng"}},
		}},
		version:   ver,
		log:       log,
		ready:     make(chan struct{}),
		allow:     nil,
		conns:     map[net.Conn]struct{}{},
		tree:      newTreeCache(ver, time.Minute, log),
		bindCache: newBindCache(time.Minute),
	}
}

type decodedEntry struct {
	dn    string
	attrs map[string][]string
}

func decodeEntry(op *ber.Packet) decodedEntry {
	e := decodedEntry{attrs: map[string][]string{}}
	if len(op.Children) < 2 {
		return e
	}
	e.dn = op.Children[0].Data.String()
	for _, a := range op.Children[1].Children {
		if len(a.Children) < 2 {
			continue
		}
		name := a.Children[0].Data.String()
		for _, v := range a.Children[1].Children {
			e.attrs[name] = append(e.attrs[name], v.Data.String())
		}
	}
	return e
}

// runSearch drives handleSearch directly with a pre-bound connection
// and decodes every response packet until SearchResultDone.
func runSearch(t *testing.T, s *Server, base string, scope int, filter string, attrs []string, sizeLimit int, typesOnly bool) ([]decodedEntry, int) {
	t.Helper()
	tc := &trackedConn{}
	tc.markBound()
	a, b := net.Pipe()
	defer b.Close()
	w := &connWriter{conn: a}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer a.Close()
		s.handleSearch(w, &searchRequest{msgID: 1, base: base, scope: scope,
			sizeLimit: sizeLimit, typesOnly: typesOnly, filter: filter,
			attrs: attrs, peer: "test", tc: tc})
	}()
	var out []decodedEntry
	code := -1
	_ = b.SetReadDeadline(time.Now().Add(10 * time.Second))
	for code < 0 {
		pkt, err := ber.ReadPacket(b)
		if err != nil {
			t.Fatalf("search read = %v", err)
		}
		op := pkt.Children[1]
		switch uint64(op.Tag) {
		case goldap.ApplicationSearchResultEntry:
			out = append(out, decodeEntry(op))
		case goldap.ApplicationSearchResultDone:
			c, _ := berInt(op.Children[0])
			code = int(c)
		default:
			t.Fatalf("unexpected search response tag %d", op.Tag)
		}
	}
	<-done
	return out, code
}

// runBind drives handleBind directly and decodes the bind response.
func runBind(t *testing.T, s *Server, dn, password string, simple bool) (int64, string) {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	w := &connWriter{conn: a}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer a.Close()
		s.handleBind(w, &bindRequest{msgID: 1, dn: dn, password: password, simple: simple, peer: "test"})
	}()
	_ = b.SetReadDeadline(time.Now().Add(10 * time.Second))
	pkt, err := ber.ReadPacket(b)
	if err != nil {
		t.Fatalf("bind read = %v", err)
	}
	<-done
	op := pkt.Children[1]
	code, _ := berInt(op.Children[0])
	return code, op.Children[2].Data.String()
}

func TestDirectBindAnonymous(t *testing.T) {
	s := treeTestServer(t)
	code, _ := runBind(t, s, "", "", true)
	if code != resultSuccess {
		t.Errorf("anonymous bind code = %d, want 0", code)
	}
}

func TestDirectBindRejects(t *testing.T) {
	s := treeTestServer(t)
	if code, _ := runBind(t, s, UserDN("alice"), "", true); code != resultInvalidCredentials {
		t.Errorf("empty password code = %d, want 49", code)
	}
	code, diag := runBind(t, s, "cn=alice,"+UsersDN, "x", true)
	if code != resultInvalidCredentials || !strings.Contains(diag, "uid=<username>") {
		t.Errorf("malformed DN = %d %q, want 49 with hint", code, diag)
	}
	if code, _ := runBind(t, s, UserDN("alice"), "x", false); code != resultAuthMethodNotSupported {
		t.Errorf("sasl bind code = %d, want 7", code)
	}
}

func entryDNs(in []decodedEntry) []string {
	var out []string
	for _, e := range in {
		out = append(out, e.dn)
	}
	return out
}

func hasDN(in []decodedEntry, dn string) bool {
	for _, e := range in {
		if e.dn == dn {
			return true
		}
	}
	return false
}

func TestDirectSearchWholeTree(t *testing.T) {
	s := treeTestServer(t)
	got, code := runSearch(t, s, BaseDN, scopeWholeSubtree, "(objectClass=*)", nil, 0, false)
	if code != resultSuccess {
		t.Fatalf("done code = %d, want 0", code)
	}
	// domain + 2 OUs + 2 active users + 1 group; carol is inactive.
	if len(got) != 6 {
		t.Fatalf("entries = %v, want 6", entryDNs(got))
	}
}

func TestDirectSearchUsersAndGroups(t *testing.T) {
	s := treeTestServer(t)
	got, code := runSearch(t, s, UsersDN, scopeWholeSubtree, "(uid=alice)",
		[]string{"uid", "mail", "memberOf", "dept"}, 0, false)
	if code != resultSuccess || len(got) != 1 {
		t.Fatalf("code = %d entries = %v", code, entryDNs(got))
	}
	e := got[0]
	if e.attrs["uid"][0] != "alice" || e.attrs["mail"][0] != "alice@example.com" {
		t.Errorf("attrs = %v", e.attrs)
	}
	if len(e.attrs["memberOf"]) != 1 || len(e.attrs["dept"]) != 1 {
		t.Errorf("memberOf/dept = %v", e.attrs)
	}
	// Inactive users never appear, even by direct lookup.
	got, _ = runSearch(t, s, UsersDN, scopeWholeSubtree, "(uid=carol)", nil, 0, false)
	if len(got) != 0 {
		t.Errorf("inactive user visible: %v", entryDNs(got))
	}
	// Unknown users resolve to nothing, not an error.
	got, code = runSearch(t, s, UsersDN, scopeWholeSubtree, "(uid=ghost)", nil, 0, false)
	if code != resultSuccess || len(got) != 0 {
		t.Errorf("ghost = %d %v", code, entryDNs(got))
	}
}

func TestDirectSearchScopesAndLimits(t *testing.T) {
	s := treeTestServer(t)
	got, code := runSearch(t, s, BaseDN, scopeSingleLevel, "(objectClass=*)", nil, 0, false)
	if code != resultSuccess || len(got) != 2 {
		t.Fatalf("single-level = %d %v", code, entryDNs(got))
	}
	got, code = runSearch(t, s, GroupsDN, scopeSingleLevel, "(objectClass=*)", nil, 0, false)
	if code != resultSuccess || len(got) != 1 {
		t.Fatalf("groups single-level = %d %v", code, entryDNs(got))
	}
	// Unknown base DN.
	_, code = runSearch(t, s, "ou=nowhere,"+BaseDN, scopeWholeSubtree, "(objectClass=*)", nil, 0, false)
	if code != resultNoSuchObject {
		t.Errorf("unknown base code = %d, want 32", code)
	}
	// Size limit truncates with a code.
	_, code = runSearch(t, s, UsersDN, scopeWholeSubtree, "(objectClass=*)", nil, 1, false)
	if code != resultSizeLimitExceeded {
		t.Errorf("size-limit code = %d, want 4", code)
	}
	// Bad filter string is a protocol error.
	_, code = runSearch(t, s, UsersDN, scopeWholeSubtree, "(uid=", nil, 0, false)
	if code != resultProtocolError {
		t.Errorf("bad filter code = %d, want 2", code)
	}
	// Ordering filters warn and match nothing.
	got, code = runSearch(t, s, UsersDN, scopeWholeSubtree, "(uid>=a)", nil, 0, false)
	if code != resultSuccess || len(got) != 0 {
		t.Errorf("ordering = %d %v", code, entryDNs(got))
	}
}

func TestDirectSearchGroupLeaf(t *testing.T) {
	s := treeTestServer(t)
	gdn := GroupDN("eng")
	got, code := runSearch(t, s, gdn, scopeWholeSubtree, "(objectClass=groupOfNames)", []string{"cn", "member"}, 0, false)
	if code != resultSuccess || len(got) != 1 {
		t.Fatalf("group leaf = %d %v", code, entryDNs(got))
	}
	// ghost is not a user, so it never appears in member lists.
	for _, m := range got[0].attrs["member"] {
		if strings.Contains(m, "ghost") {
			t.Errorf("ghost member leaked: %v", got[0].attrs["member"])
		}
	}
	// Base-scope user leaf read-back.
	udn := UserDN("alice")
	got, code = runSearch(t, s, udn, scopeBaseObject, "(objectClass=*)", []string{"uid"}, 0, false)
	if code != resultSuccess || len(got) != 1 || got[0].dn != udn {
		t.Fatalf("user leaf = %d %v", code, entryDNs(got))
	}
	// Single-level on a leaf matches nothing.
	got, code = runSearch(t, s, udn, scopeSingleLevel, "(objectClass=*)", nil, 0, false)
	if code != resultSuccess || len(got) != 0 {
		t.Errorf("leaf single-level = %d %v", code, entryDNs(got))
	}
	// TypesOnly answers carry no values.
	got, code = runSearch(t, s, udn, scopeBaseObject, "(objectClass=*)", []string{"uid"}, 0, true)
	if code != resultSuccess || len(got) != 1 {
		t.Fatalf("typesOnly = %d %v", code, entryDNs(got))
	}
	if len(got[0].attrs) != 0 {
		t.Errorf("typesOnly values = %v, want none", got[0].attrs)
	}
}

func TestDirectSearchStoreError(t *testing.T) {
	s := treeTestServer(t)
	s.groups = fakeGroups{err: errFakeStore}
	_, code := runSearch(t, s, GroupsDN, scopeWholeSubtree, "(objectClass=*)", nil, 0, false)
	if code != resultOperationsError {
		t.Errorf("store error code = %d, want 1", code)
	}
	s2 := treeTestServer(t)
	s2.attrs = fakeAttrs{err: errFakeStore}
	_, code = runSearch(t, s2, UsersDN, scopeWholeSubtree, "(uid=alice)", nil, 0, false)
	if code != resultOperationsError {
		t.Errorf("attr error code = %d, want 1", code)
	}
}

type errFakeStoreErr struct{}

func (errFakeStoreErr) Error() string { return "fake store failure" }

var errFakeStore error = errFakeStoreErr{}
