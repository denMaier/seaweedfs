package weed_server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/webdav"

	"github.com/seaweedfs/seaweedfs/weed/sftpd/user"
)

// countingUserStore counts password checks to observe the credential cache.
type countingUserStore struct {
	*user.FileStore
	checks atomic.Int32
}

func (c *countingUserStore) ValidatePassword(username string, password []byte) bool {
	c.checks.Add(1)
	return c.FileStore.ValidatePassword(username, password)
}

type webDavUserFixture struct {
	t       *testing.T
	root    string // backing directory, stands in for the filer
	users   string // users.json path
	store   *countingUserStore
	handler *webDavUserHandler
	server  *httptest.Server
}

func newWebDavUserFixture(t *testing.T, users []*user.User) *webDavUserFixture {
	t.Helper()
	return newWebDavUserFixtureAt(t, "/", users)
}

// newWebDavUserFixtureAt serves the users with -filer.path set to confine.
func newWebDavUserFixtureAt(t *testing.T, confine string, users []*user.User) *webDavUserFixture {
	t.Helper()
	f := &webDavUserFixture{t: t, root: t.TempDir()}
	f.users = filepath.Join(t.TempDir(), "users.json")
	f.writeUsers(users)
	fileStore, err := user.NewFileStore(f.users)
	if err != nil {
		t.Fatal(err)
	}
	f.store = &countingUserStore{FileStore: fileStore}
	f.handler = newWebDavUserHandler(webdav.Dir(f.root), confine, f.store, newWebDavHandler)
	f.server = httptest.NewServer(f.handler)
	t.Cleanup(f.server.Close)
	return f
}

func (f *webDavUserFixture) writeUsers(users []*user.User) {
	data, err := json.Marshal(users)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.users, data, 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *webDavUserFixture) do(username, password, method, target, body string, header map[string]string) *http.Response {
	f.t.Helper()
	req, err := http.NewRequest(method, f.server.URL+target, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if username != "" {
		req.SetBasicAuth(username, password)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (f *webDavUserFixture) expect(status int, username, password, method, target, body string, header map[string]string) *http.Response {
	f.t.Helper()
	resp := f.do(username, password, method, target, body, header)
	if resp.StatusCode != status {
		b, _ := io.ReadAll(resp.Body)
		f.t.Fatalf("%s %s as %q: status %d, want %d: %s", method, target, username, resp.StatusCode, status, b)
	}
	return resp
}

// all grants everything under home.
func all(home string) map[string][]string {
	return map[string][]string{home: {user.PermAll}}
}

func (f *webDavUserFixture) exists(rel string) bool {
	_, err := os.Stat(filepath.Join(f.root, rel))
	return err == nil
}

func TestWebDavUserAuthentication(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "pw", HomeDir: "/home/alice", Permissions: all("/home/alice")},
		{Username: "plain", Password: "plainpw", HomeDir: "/home/plain", Permissions: all("/home/plain")},
		{Username: "keyonly", PublicKeys: []string{}, HomeDir: "/home/keyonly"},
	})

	resp := f.expect(http.StatusUnauthorized, "", "", "PROPFIND", "/", "", nil)
	if resp.Header.Get("WWW-Authenticate") == "" {
		t.Error("401 without a Basic challenge")
	}
	f.expect(http.StatusUnauthorized, "alice", "wrong", "PROPFIND", "/", "", nil)
	f.expect(http.StatusUnauthorized, "nobody", "pw", "PROPFIND", "/", "", nil)
	f.expect(http.StatusUnauthorized, "keyonly", "", "PROPFIND", "/", "", nil)
	f.expect(http.StatusMultiStatus, "alice", "pw", "PROPFIND", "/", "", map[string]string{"Depth": "0"})
	f.expect(http.StatusMultiStatus, "plain", "plainpw", "PROPFIND", "/", "", map[string]string{"Depth": "0"})
}

func TestWebDavUserHomeConfinement(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "a", HomeDir: "/home/alice", Permissions: all("/home/alice")},
		{Username: "bob", Password: "b", HomeDir: "/home/bob", Permissions: all("/home/bob")},
	})

	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/note.txt", "hi", nil)
	if !f.exists("home/alice/note.txt") {
		t.Fatal("upload did not land in alice's home")
	}

	// bob's view is his own home; dot-dot cannot climb out of it
	f.expect(http.StatusNotFound, "bob", "b", http.MethodGet, "/note.txt", "", nil)
	f.expect(http.StatusNotFound, "bob", "b", http.MethodGet, "/../alice/note.txt", "", nil)
	f.expect(http.StatusNotFound, "bob", "b", http.MethodGet, "/%2e%2e/alice/note.txt", "", nil)

	// a MOVE destination outside the home is confined too
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/bob", "", nil)
	f.expect(http.StatusCreated, "alice", "a", "MOVE", "/note.txt", "",
		map[string]string{"Destination": f.server.URL + "/../bob/stolen.txt"})
	if f.exists("home/bob/stolen.txt") {
		t.Fatal("MOVE escaped alice's home")
	}
	if !f.exists("home/alice/bob/stolen.txt") {
		t.Fatal("confined MOVE destination not inside alice's home")
	}
}

func TestWebDavUserPermissions(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "a", HomeDir: "/home/alice", Uid: 1000, Permissions: map[string][]string{
			"/home/alice":    {user.PermAll},
			"/home/alice/ro": {user.PermRead, user.PermList},
		}},
		{Username: "reader", Password: "r", HomeDir: "/home/alice", Uid: 1001, Permissions: map[string][]string{
			"/home/alice": {user.PermRead, user.PermList},
		}},
		{Username: "lister", Password: "l", HomeDir: "/home/alice", Uid: 1002, Permissions: map[string][]string{
			"/home/alice": {user.PermList},
		}},
		{Username: "dropbox", Password: "d", HomeDir: "/home/alice/inbox", Uid: 1003, Permissions: map[string][]string{
			"/home/alice/inbox": {user.PermWrite},
		}},
		{Username: "nobody", Password: "n", HomeDir: "/home/alice", Uid: 1004},
	})

	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/ro", "", nil)
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/inbox", "", nil)
	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/doc.txt", "content", nil)

	// most specific entry wins: /ro is read-only even for alice
	f.expect(http.StatusForbidden, "alice", "a", http.MethodPut, "/ro/x.txt", "x", nil)
	f.expect(http.StatusForbidden, "alice", "a", "MOVE", "/doc.txt", "",
		map[string]string{"Destination": f.server.URL + "/ro/doc.txt"})
	f.expect(http.StatusForbidden, "alice", "a", "MKCOL", "/ro/sub", "", nil)

	// read-only user
	resp := f.expect(http.StatusOK, "reader", "r", http.MethodGet, "/doc.txt", "", nil)
	if b, _ := io.ReadAll(resp.Body); string(b) != "content" {
		t.Errorf("reader got %q", b)
	}
	f.expect(http.StatusMultiStatus, "reader", "r", "PROPFIND", "/", "", map[string]string{"Depth": "1"})
	f.expect(http.StatusForbidden, "reader", "r", http.MethodPut, "/new.txt", "x", nil)
	f.expect(http.StatusForbidden, "reader", "r", http.MethodDelete, "/doc.txt", "", nil)
	f.expect(http.StatusForbidden, "reader", "r", "MKCOL", "/dir", "", nil)
	f.expect(http.StatusForbidden, "reader", "r", "MOVE", "/doc.txt", "",
		map[string]string{"Destination": f.server.URL + "/moved.txt"})
	if !f.exists("home/alice/doc.txt") {
		t.Fatal("reader managed to remove doc.txt")
	}

	// list grants directory listings but not file contents
	f.expect(http.StatusMultiStatus, "lister", "l", "PROPFIND", "/", "", map[string]string{"Depth": "1"})
	f.expect(http.StatusForbidden, "lister", "l", http.MethodGet, "/doc.txt", "", nil)

	// write-only drop box: uploads work, reading back does not
	f.expect(http.StatusCreated, "dropbox", "d", http.MethodPut, "/upload.txt", "secret", nil)
	if !f.exists("home/alice/inbox/upload.txt") {
		t.Fatal("drop box upload missing")
	}
	f.expect(http.StatusForbidden, "dropbox", "d", http.MethodGet, "/upload.txt", "", nil)

	// a non-superuser without Permissions can do nothing
	f.expect(http.StatusForbidden, "nobody", "n", "PROPFIND", "/", "", map[string]string{"Depth": "0"})
	f.expect(http.StatusForbidden, "nobody", "n", http.MethodPut, "/x.txt", "x", nil)
}

func lockBody() string {
	return `<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>t</D:owner></D:lockinfo>`
}

func TestWebDavUserLocks(t *testing.T) {
	// alice and bob share a home, carol reaches the same file from the parent
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "a", HomeDir: "/shared", Permissions: all("/shared")},
		{Username: "bob", Password: "b", HomeDir: "/shared", Permissions: all("/shared")},
		{Username: "carol", Password: "c", HomeDir: "/", Permissions: all("/")},
	})
	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/f.txt", "v1", nil)

	resp := f.expect(http.StatusOK, "alice", "a", "LOCK", "/f.txt", lockBody(), map[string]string{"Timeout": "Second-600"})
	token := strings.Trim(resp.Header.Get("Lock-Token"), "<>")
	parts := strings.Split(token, "/")
	if len(parts) != 3 || parts[0] != "alice" {
		t.Fatalf("lock token %q not owned by alice", token)
	}
	inner, sig := parts[1], parts[2]

	// the lock is on the absolute path: other users see it from either home
	f.expect(http.StatusLocked, "bob", "b", http.MethodPut, "/f.txt", "bob", nil)
	f.expect(http.StatusLocked, "carol", "c", http.MethodPut, "/shared/f.txt", "carol", nil)

	// alice's token, raw or re-prefixed, is worthless to anyone else
	for _, stolen := range []string{token, inner, "bob/" + inner, "bob/" + inner + "/" + sig} {
		// RFC 4918 10.4.1: a failed If header is 412
		f.expect(http.StatusPreconditionFailed, "bob", "b", http.MethodPut, "/f.txt", "bob", map[string]string{"If": "(<" + stolen + ">)"})
		if resp := f.do("bob", "b", "UNLOCK", "/f.txt", "", map[string]string{"Lock-Token": "<" + stolen + ">"}); resp.StatusCode < 400 {
			t.Fatalf("bob unlocked alice's lock with %q: %d", stolen, resp.StatusCode)
		}
	}

	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/f.txt", "v2", map[string]string{"If": "(<" + token + ">)"})
	f.expect(http.StatusNoContent, "alice", "a", "UNLOCK", "/f.txt", "", map[string]string{"Lock-Token": "<" + token + ">"})
	f.expect(http.StatusCreated, "bob", "b", http.MethodPut, "/f.txt", "v3", nil)
}

func TestWebDavUserCredentialCacheAndReload(t *testing.T) {
	alice := &user.User{Username: "alice", Password: "old", HomeDir: "/home/alice", Permissions: all("/home/alice")}
	f := newWebDavUserFixture(t, []*user.User{alice})
	depth0 := map[string]string{"Depth": "0"}

	f.expect(http.StatusMultiStatus, "alice", "old", "PROPFIND", "/", "", depth0)
	f.expect(http.StatusMultiStatus, "alice", "old", "PROPFIND", "/", "", depth0)
	if n := f.store.checks.Load(); n != 1 {
		t.Fatalf("password checked %d times for two requests, want 1 (cached)", n)
	}
	// failures are not cached
	f.expect(http.StatusUnauthorized, "alice", "bad", "PROPFIND", "/", "", depth0)
	f.expect(http.StatusUnauthorized, "alice", "bad", "PROPFIND", "/", "", depth0)
	if n := f.store.checks.Load(); n != 3 {
		t.Fatalf("password checked %d times, want 3", n)
	}

	// change the password and reload, as SIGHUP does
	alice.Password = "new"
	f.writeUsers([]*user.User{alice})
	f.handler.Reload()
	f.expect(http.StatusUnauthorized, "alice", "old", "PROPFIND", "/", "", depth0)
	f.expect(http.StatusMultiStatus, "alice", "new", "PROPFIND", "/", "", depth0)

	// removing the user locks them out even with a cached credential
	f.writeUsers([]*user.User{})
	if err := f.store.Reload(); err != nil { // store only: the credential stays cached
		t.Fatal(err)
	}
	f.expect(http.StatusUnauthorized, "alice", "new", "PROPFIND", "/", "", depth0)
}

// Only the "root" account bypasses Permissions over WebDAV: users.json
// entries without a Uid decode as Uid 0 and must not become superusers.
func TestWebDavUserUid0IsNotSuperuser(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "guest", Password: "g", HomeDir: "/pub", Permissions: map[string][]string{
			"/pub": {user.PermRead, user.PermList},
		}},
		{Username: "root", Password: "r", HomeDir: "/"},
	})
	f.expect(http.StatusMultiStatus, "guest", "g", "PROPFIND", "/", "", map[string]string{"Depth": "0"}) // creates /pub
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/pub/doc.txt", "x", nil)
	f.expect(http.StatusOK, "guest", "g", http.MethodGet, "/doc.txt", "", nil)
	f.expect(http.StatusForbidden, "guest", "g", http.MethodPut, "/new.txt", "x", nil)
	f.expect(http.StatusForbidden, "guest", "g", http.MethodDelete, "/doc.txt", "", nil)
	f.expect(http.StatusForbidden, "guest", "g", "MOVE", "/doc.txt", "",
		map[string]string{"Destination": f.server.URL + "/moved.txt"})
	if !f.exists("pub/doc.txt") {
		t.Fatal("guest removed doc.txt")
	}
}

// A recursive DELETE, MOVE or COPY covers the whole subtree, so a more
// restrictive Permissions entry below the target must stop it.
func TestWebDavUserRecursivePermissions(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "a", HomeDir: "/home/alice", Uid: 1000, Permissions: map[string][]string{
			"/home/alice":                 {user.PermAll},
			"/home/alice/projects/frozen": {user.PermRead, user.PermList},
			"/home/alice/projects/hidden": {user.PermList},
			"/home/alice/archive/locked":  {user.PermRead, user.PermList},
		}},
	})
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/projects", "", nil)
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/projects/frozen", "", nil)
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/archive", "", nil)
	if err := os.WriteFile(filepath.Join(f.root, "home/alice/projects/frozen/f.txt"), []byte("f"), 0644); err != nil {
		t.Fatal(err)
	}

	f.expect(http.StatusForbidden, "alice", "a", http.MethodDelete, "/projects", "", nil)
	f.expect(http.StatusForbidden, "alice", "a", "MOVE", "/projects", "",
		map[string]string{"Destination": f.server.URL + "/p2"})
	// the destination's subtree is written to as well
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/stuff", "", nil)
	f.expect(http.StatusForbidden, "alice", "a", "MOVE", "/stuff", "",
		map[string]string{"Destination": f.server.URL + "/archive"})
	// hidden is list-only, so its contents cannot be copied out
	f.expect(http.StatusForbidden, "alice", "a", "COPY", "/projects", "",
		map[string]string{"Destination": f.server.URL + "/p3"})
	if !f.exists("home/alice/projects/frozen/f.txt") {
		t.Fatal("recursive operation removed the read-only subtree")
	}

	// the same calls through the file system, below the request check
	u, _ := f.store.GetUser("alice")
	fs := permissionFs{FileSystem: NewWrappedFs(webdav.Dir(f.root), "/home/alice"), user: u, home: "/home/alice"}
	ctx := t.Context()
	if err := fs.RemoveAll(ctx, "/projects"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("RemoveAll: %v", err)
	}
	if err := fs.Rename(ctx, "/projects", "/p2"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("Rename: %v", err)
	}
}

// A file in a listed directory shows up in PROPFIND even without read, but
// its content stays closed.
func TestWebDavUserListOnlySeesFiles(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r", HomeDir: "/"},
		{Username: "lister", Password: "l", HomeDir: "/home/alice", Uid: 1002, Permissions: map[string][]string{
			"/home/alice": {user.PermList},
		}},
	})
	f.expect(http.StatusCreated, "root", "r", "MKCOL", "/home", "", nil)
	f.expect(http.StatusCreated, "root", "r", "MKCOL", "/home/alice", "", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/alice/doc.txt", "content", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/alice/blob", "content", nil)
	f.expect(http.StatusCreated, "root", "r", "MKCOL", "/home/alice/sub", "", nil)

	resp := f.expect(http.StatusMultiStatus, "lister", "l", "PROPFIND", "/", "", map[string]string{"Depth": "1"})
	body, _ := io.ReadAll(resp.Body)
	for _, name := range []string{"doc.txt", "blob", "sub"} {
		if !strings.Contains(string(body), name) {
			t.Errorf("PROPFIND listing lacks %s: %s", name, body)
		}
	}
	f.expect(http.StatusMultiStatus, "lister", "l", "PROPFIND", "/doc.txt", "", map[string]string{"Depth": "0"})
	f.expect(http.StatusForbidden, "lister", "l", http.MethodGet, "/doc.txt", "", nil)
	f.expect(http.StatusForbidden, "lister", "l", "COPY", "/doc.txt", "",
		map[string]string{"Destination": f.server.URL + "/copy.txt"})
}

// A delete-only user can remove entries: x/net stats the target first.
func TestWebDavUserDeleteOnly(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r", HomeDir: "/"},
		{Username: "janitor", Password: "j", HomeDir: "/tmp", Uid: 1005, Permissions: map[string][]string{
			"/tmp": {user.PermDelete},
		}},
	})
	f.expect(http.StatusCreated, "root", "r", "MKCOL", "/tmp", "", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/tmp/junk.txt", "x", nil)
	f.expect(http.StatusNoContent, "janitor", "j", http.MethodDelete, "/junk.txt", "", nil)
	if f.exists("tmp/junk.txt") {
		t.Fatal("junk.txt survived")
	}
}

// A home removed after the first login is created again.
func TestWebDavUserHomeRecreated(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "a", HomeDir: "/home/alice", Uid: 1000, Permissions: map[string][]string{
			"/home/alice": {user.PermAll},
		}},
	})
	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/a.txt", "a", nil)
	defer func(d time.Duration) { homeRecheckInterval = d }(homeRecheckInterval)
	homeRecheckInterval = 0
	if err := os.RemoveAll(filepath.Join(f.root, "home")); err != nil {
		t.Fatal(err)
	}
	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/b.txt", "b", nil)
}

// hookUserStore runs a hook after each password check.
type hookUserStore struct {
	*user.FileStore
	after func()
}

func (s *hookUserStore) ValidatePassword(username string, password []byte) bool {
	ok := s.FileStore.ValidatePassword(username, password)
	if hook := s.after; hook != nil {
		s.after = nil
		hook()
	}
	return ok
}

// A password check that straddles a reload must not cache the old password.
func TestWebDavUserReloadDuringValidation(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{{Username: "alice", Password: "old", HomeDir: "/"}})
	store := &hookUserStore{FileStore: f.store.FileStore}
	h := newWebDavUserHandler(webdav.Dir(f.root), "/", store, nil)
	store.after = func() {
		f.writeUsers([]*user.User{{Username: "alice", Password: "new", HomeDir: "/"}})
		h.Reload()
	}
	if !h.authenticate("alice", "old") {
		t.Fatal("old password refused before the reload")
	}
	if h.authenticate("alice", "old") {
		t.Fatal("old password still accepted after the reload")
	}
}

// HomeDir and Permissions are absolute filer paths, as for SFTP, whatever
// -filer.path is; a home outside -filer.path is refused, and no HomeDir
// means -filer.path itself.
func TestWebDavUserAbsolutePathsUnderFilerPath(t *testing.T) {
	f := newWebDavUserFixtureAt(t, "/srv", []*user.User{
		{Username: "alice", Password: "a", HomeDir: "/srv/alice", Uid: 1000, Permissions: map[string][]string{
			"/srv/alice":    {user.PermAll},
			"/srv/alice/ro": {user.PermRead, user.PermList},
		}},
		{Username: "out", Password: "o", HomeDir: "/elsewhere", Permissions: all("/elsewhere")},
		{Username: "root", Password: "r"},
	})
	f.expect(http.StatusCreated, "alice", "a", http.MethodPut, "/note.txt", "hi", nil)
	if !f.exists("srv/alice/note.txt") {
		t.Fatal("home not resolved as an absolute filer path")
	}
	f.expect(http.StatusCreated, "alice", "a", "MKCOL", "/ro", "", nil)
	f.expect(http.StatusForbidden, "alice", "a", http.MethodPut, "/ro/x.txt", "x", nil)
	f.expect(http.StatusForbidden, "out", "o", "PROPFIND", "/", "", map[string]string{"Depth": "0"})
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/top.txt", "t", nil)
	if !f.exists("srv/top.txt") {
		t.Fatal("a user without HomeDir does not start at -filer.path")
	}
	if f.exists("elsewhere") {
		t.Fatal("home outside -filer.path was created")
	}
}

// noReplaceRecorderFS records no-replace renames reaching the filer.
type noReplaceRecorderFS struct {
	webdav.FileSystem
	calls *[]string
}

func (f noReplaceRecorderFS) renameNoReplace(ctx context.Context, oldName, newName string) error {
	*f.calls = append(*f.calls, oldName+" -> "+newName)
	return f.FileSystem.Rename(ctx, oldName, newName)
}

// The restore after a refused overwrite-MOVE must stay a no-replace rename
// through the per-user wrappers, or it can clobber a concurrent upload.
func TestRenameOverTargetRestoreNoReplaceThroughUserFs(t *testing.T) {
	ctx := t.Context()
	mem := webdav.NewMemFS()
	for _, dir := range []string{"/home", "/home/alice", "/home/alice/src", "/home/alice/dst"} {
		if err := mem.Mkdir(ctx, dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	var calls []string
	inner := noReplaceRecorderFS{FileSystem: failPairRenameFS{mem, "/home/alice/src", "/home/alice/dst"}, calls: &calls}
	u := &user.User{Username: "alice", Uid: 1000, Permissions: all("/home/alice")}
	fs := permissionFs{FileSystem: NewWrappedFs(inner, "/home/alice"), user: u, home: "/home/alice"}

	if err := mem.Mkdir(ctx, "/home/alice/dst/keep", 0755); err != nil {
		t.Fatal(err) // non-empty, so the MOVE parks dst aside
	}
	req := httptest.NewRequest("MOVE", "http://x/src", nil)
	req.Header.Set("Destination", "http://x/dst")
	w := httptest.NewRecorder()
	newWebDavHandler(fs, webdav.NewMemLS()).ServeHTTP(w, req)
	if w.Code < 400 {
		t.Fatalf("MOVE succeeded: %d", w.Code)
	}
	if len(calls) != 1 || !strings.HasSuffix(calls[0], " -> /home/alice/dst") {
		t.Fatalf("restore did not use a no-replace rename: %v", calls)
	}
	if _, err := mem.Stat(ctx, "/home/alice/dst/keep"); err != nil {
		t.Fatalf("destination not restored: %v", err)
	}
}

// A source the user may not even stat is answered 403, not 500.
func TestCopyMoveGuardHandlerPermissionDenied(t *testing.T) {
	mem := webdav.NewMemFS()
	if err := mem.Mkdir(t.Context(), "/secret", 0755); err != nil {
		t.Fatal(err)
	}
	fs := permissionFs{FileSystem: mem, user: &user.User{Username: "u", Uid: 1000}, home: "/"}
	h := copyMoveGuardHandler{fs: fs, next: &webdav.Handler{FileSystem: fs, LockSystem: webdav.NewMemLS()}}
	req := httptest.NewRequest("MOVE", "http://x/secret", nil)
	req.Header.Set("Destination", "http://x/moved")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", w.Code)
	}
}

// An entry for the item itself decides: a listed folder does not reveal an
// item whose own entry grants nothing.
func TestWebDavUserOwnEntryHidesFromListing(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "u", Password: "u", HomeDir: "/home/u", Uid: 1000, Permissions: map[string][]string{
			"/home/u":             {user.PermList},
			"/home/u/salary.xlsx": {},
		}},
	})
	f.expect(http.StatusCreated, "root", "r", "MKCOL", "/home", "", nil)
	f.expect(http.StatusCreated, "root", "r", "MKCOL", "/home/u", "", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/u/salary.xlsx", "x", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/u/menu.txt", "x", nil)
	resp := f.expect(http.StatusMultiStatus, "u", "u", "PROPFIND", "/", "", map[string]string{"Depth": "1"})
	body, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(body), "salary") || !strings.Contains(string(body), "menu.txt") {
		t.Errorf("listing: %s", body)
	}
	f.expect(http.StatusForbidden, "u", "u", "PROPFIND", "/salary.xlsx", "", map[string]string{"Depth": "0"})
}

// A COPY of a folder onto an existing one is refused up front when the
// user cannot create folders there: x/net removes the target first.
func TestWebDavUserCopyFolderNeedsMkdir(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a": {user.PermRead, user.PermWrite, user.PermDelete, user.PermList},
		}},
	})
	for _, dir := range []string{"/home", "/home/a", "/home/a/photos", "/home/a/backup"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/backup/keep.jpg", "x", nil)
	f.expect(http.StatusForbidden, "a", "a", "COPY", "/photos", "",
		map[string]string{"Destination": f.server.URL + "/backup", "Overwrite": "T"})
	if !f.exists("home/a/backup/keep.jpg") {
		t.Fatal("refused COPY removed the destination")
	}
}

// The parked target of an overwriting MOVE lives under a hidden sibling the
// user's entries do not cover; parking, restoring and removing it are part
// of the authorized MOVE.
func TestWebDavUserMoveOntoFolderCleansUp(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":     {user.PermRead, user.PermWrite, user.PermList, user.PermMkdir},
			"/home/a/src": {user.PermAll},
			"/home/a/dst": {user.PermAll},
		}},
	})
	for _, dir := range []string{"/home", "/home/a", "/home/a/src", "/home/a/dst"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/src/s.txt", "s", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/dst/d.txt", "d", nil)
	f.expect(http.StatusNoContent, "a", "a", "MOVE", "/src", "",
		map[string]string{"Destination": f.server.URL + "/dst", "Overwrite": "T"})
	entries, err := os.ReadDir(filepath.Join(f.root, "home/a"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 1 || names[0] != "dst" || !f.exists("home/a/dst/s.txt") {
		t.Fatalf("after MOVE: %v", names)
	}
}

// A destination parent the user may not stat is answered 403, not 500.
func TestWebDavUserMoveParentNotStattable(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":             {user.PermDelete},
			"/home/a/drop":        {user.PermMkdir},
			"/home/a/drop/target": {user.PermWrite},
		}},
	})
	for _, dir := range []string{"/home", "/home/a", "/home/a/drop"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/x.txt", "x", nil)
	f.expect(http.StatusForbidden, "a", "a", "MOVE", "/x.txt", "",
		map[string]string{"Destination": f.server.URL + "/drop/target"})
}

// Replacing an existing MOVE or COPY destination removes it, so it needs
// delete there; the filer's rename would otherwise replace it silently.
func TestWebDavUserOverwriteNeedsDelete(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":         {user.PermRead, user.PermWrite, user.PermList},
			"/home/a/src.txt": {user.PermAll},
		}},
	})
	for _, dir := range []string{"/home", "/home/a"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/src.txt", "src", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/dst.txt", "dst", nil)
	for _, method := range []string{"MOVE", "COPY"} {
		f.expect(http.StatusForbidden, "a", "a", method, "/src.txt", "",
			map[string]string{"Destination": f.server.URL + "/dst.txt"})
	}
	u, _ := f.store.GetUser("a")
	fs := permissionFs{FileSystem: NewWrappedFs(webdav.Dir(f.root), "/home/a"), user: u, home: "/home/a"}
	if err := fs.Rename(t.Context(), "/src.txt", "/dst.txt"); !errors.Is(err, os.ErrPermission) {
		t.Errorf("Rename over dst.txt: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(f.root, "home/a/dst.txt")); string(b) != "dst" {
		t.Fatalf("destination replaced: %q", b)
	}
	// a new destination needs only write
	f.expect(http.StatusCreated, "a", "a", "COPY", "/src.txt", "",
		map[string]string{"Destination": f.server.URL + "/new.txt"})
}

// A MOVE must not carry an entry to where the user's Permissions grant more
// than where it was, as SFTP refuses too.
func TestWebDavUserMoveKeepsAcl(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":       {user.PermList},
			"/home/a/inbox": {user.PermWrite, user.PermDelete},
			"/home/a/pub":   {user.PermRead, user.PermWrite},
		}},
	})
	for _, dir := range []string{"/home", "/home/a", "/home/a/inbox", "/home/a/pub"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/inbox/secret.txt", "s", nil)
	f.expect(http.StatusForbidden, "a", "a", "MOVE", "/inbox/secret.txt", "",
		map[string]string{"Destination": f.server.URL + "/pub/secret.txt"})
	if f.exists("home/a/pub/secret.txt") {
		t.Fatal("secret.txt moved into a readable folder")
	}
}

// flakyStatFS fails the first Stat of one name with a lookup error.
type flakyStatFS struct {
	webdav.FileSystem
	name   string
	failed *atomic.Bool
}

func (f flakyStatFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if name == f.name && f.failed.CompareAndSwap(false, true) {
		return nil, errors.New("filer unavailable")
	}
	return f.FileSystem.Stat(ctx, name)
}

// A lookup error is not proof that a COPY source is a file: the folder
// check fails closed rather than letting x/net remove the destination.
func TestWebDavUserCopyFolderCheckFailsClosed(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a": {user.PermRead, user.PermWrite, user.PermDelete, user.PermList},
		}},
	})
	for _, dir := range []string{"home/a/photos", "home/a/backup"} {
		if err := os.MkdirAll(filepath.Join(f.root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(f.root, "home/a/backup/keep.jpg"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	f.handler.root = flakyStatFS{FileSystem: f.handler.root, name: "/home/a/photos", failed: new(atomic.Bool)}
	if resp := f.do("a", "a", "COPY", "/photos", "", map[string]string{"Destination": f.server.URL + "/backup"}); resp.StatusCode < 400 {
		t.Fatalf("COPY answered %d", resp.StatusCode)
	}
	if !f.exists("home/a/backup/keep.jpg") {
		t.Fatal("COPY removed the destination after a failed lookup")
	}
}

// Without delete on an absent target, the rename must not replace one that
// appears meanwhile; a failed lookup of the target refuses the rename.
func TestPermissionFsRenameWithoutDeleteOnTarget(t *testing.T) {
	ctx := t.Context()
	mem := webdav.NewMemFS()
	for _, dir := range []string{"/src", "/out"} {
		if err := mem.Mkdir(ctx, dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	u := &user.User{Username: "u", Uid: 1000, Permissions: map[string][]string{
		"/src": {user.PermAll},
		"/out": {user.PermWrite},
	}}
	var calls []string
	inner := noReplaceRecorderFS{FileSystem: mem, calls: &calls}
	fs := permissionFs{FileSystem: inner, user: u, home: "/"}
	if err := fs.Rename(ctx, "/src", "/out/src"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 {
		t.Fatalf("rename onto a target without delete was not no-replace: %v", calls)
	}

	if err := mem.Mkdir(ctx, "/src2", 0755); err != nil {
		t.Fatal(err)
	}
	u.Permissions["/src2"] = []string{user.PermAll}
	fs.FileSystem = flakyStatFS{FileSystem: inner, name: "/out/src2", failed: new(atomic.Bool)}
	if err := fs.Rename(ctx, "/src2", "/out/src2"); err == nil {
		t.Fatal("rename went ahead after the target lookup failed")
	}
}

// A depth-infinity LOCK covers the whole subtree, and the lock table is
// shared: it needs write wherever it reaches, or it blocks other users.
func TestWebDavUserDeepLockNeedsSubtreeWrite(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":        {user.PermAll},
			"/home/a/shared": {user.PermRead, user.PermList},
		}},
	})
	for _, dir := range []string{"/home", "/home/a", "/home/a/shared"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	f.expect(http.StatusForbidden, "a", "a", "LOCK", "/", lockBody(), map[string]string{"Depth": "infinity"})
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/home/a/shared/doc.txt", "x", nil)
	resp := f.expect(http.StatusOK, "a", "a", "LOCK", "/", lockBody(), map[string]string{"Depth": "0"})
	f.expect(http.StatusNoContent, "a", "a", "UNLOCK", "/", "", map[string]string{"Lock-Token": resp.Header.Get("Lock-Token")})
}

// Names that are not UTF-8 are refused, as the SFTP server does.
func TestWebDavUserInvalidUTF8(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{{Username: "root", Password: "r"}})
	f.expect(http.StatusBadRequest, "root", "r", http.MethodPut, "/bad%ff.txt", "x", nil)
	f.expect(http.StatusCreated, "root", "r", http.MethodPut, "/ok.txt", "x", nil)
	f.expect(http.StatusBadRequest, "root", "r", "MOVE", "/ok.txt", "",
		map[string]string{"Destination": f.server.URL + "/bad%ff.txt"})
	if !f.exists("ok.txt") {
		t.Fatal("MOVE to an invalid name went ahead")
	}
}

// etagInfo is a FileInfo whose ETag is a content hash.
type etagInfo struct{ os.FileInfo }

func (etagInfo) ETag(context.Context) (string, error) { return `"md5-of-content"`, nil }

// A list-only entry must not expose a content hash as its ETag.
func TestListedInfoHidesContentETag(t *testing.T) {
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if etag, err := (listedInfo{FileInfo: etagInfo{fi}}).ETag(t.Context()); err != webdav.ErrNotImplemented {
		t.Fatalf("listed ETag %q, %v", etag, err)
	}
}

// Refreshing a shallow lock carries no Depth header; it is not a deep lock.
func TestWebDavUserLockRefresh(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "root", Password: "r"},
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":         {user.PermAll},
			"/home/a/docs/ro": {user.PermRead},
		}},
	})
	for _, dir := range []string{"/home", "/home/a", "/home/a/docs"} {
		f.expect(http.StatusCreated, "root", "r", "MKCOL", dir, "", nil)
	}
	resp := f.expect(http.StatusOK, "a", "a", "LOCK", "/docs", lockBody(), map[string]string{"Depth": "0"})
	token := resp.Header.Get("Lock-Token")
	f.expect(http.StatusOK, "a", "a", "LOCK", "/docs", "", map[string]string{"If": "(" + token + ")", "Timeout": "Second-600"})
}

// renameRecorderFS records renames reaching the filer.
type renameRecorderFS struct {
	webdav.FileSystem
	calls *[]string
}

func (f renameRecorderFS) Rename(ctx context.Context, oldName, newName string) error {
	*f.calls = append(*f.calls, oldName+" -> "+newName)
	return f.FileSystem.Rename(ctx, oldName, newName)
}

// An overwriting MOVE that the ACL check refuses is refused before the
// destination is parked aside.
func TestWebDavUserRefusedMoveDoesNotPark(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":      {user.PermAll},
			"/home/a/in/x": {user.PermWrite, user.PermDelete},
		}},
	})
	for _, dir := range []string{"home/a/in/x", "home/a/pub/keep"} {
		if err := os.MkdirAll(filepath.Join(f.root, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	var calls []string
	f.handler.root = renameRecorderFS{FileSystem: f.handler.root, calls: &calls}
	f.expect(http.StatusForbidden, "a", "a", "MOVE", "/in", "",
		map[string]string{"Destination": f.server.URL + "/pub", "Overwrite": "T"})
	if len(calls) != 0 {
		t.Fatalf("refused MOVE renamed: %v", calls)
	}
}

// A lookup error in the read preflight denies; only a missing target is
// left to the handler's 404.
func TestWebDavUserReadCheckFailsClosed(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "l", Password: "l", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a": {user.PermList},
		}},
	})
	if err := os.MkdirAll(filepath.Join(f.root, "home/a"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "home/a/doc.txt"), []byte("secret"), 0644); err != nil {
		t.Fatal(err)
	}
	f.handler.root = flakyStatFS{FileSystem: f.handler.root, name: "/home/a/doc.txt", failed: new(atomic.Bool)}
	f.expect(http.StatusForbidden, "l", "l", http.MethodGet, "/doc.txt", "", nil)
	f.expect(http.StatusNotFound, "l", "l", http.MethodGet, "/missing.txt", "", nil)
}

// A refresh re-checks the lock's own root and depth: a deep lock does not
// outlive the write permission it was taken with.
func TestWebDavUserDeepLockRefreshRechecked(t *testing.T) {
	a := &user.User{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: all("/home/a")}
	f := newWebDavUserFixture(t, []*user.User{a})
	f.expect(http.StatusCreated, "a", "a", "MKCOL", "/docs", "", nil)
	f.expect(http.StatusCreated, "a", "a", "MKCOL", "/docs/ro", "", nil)
	resp := f.expect(http.StatusOK, "a", "a", "LOCK", "/docs", lockBody(), map[string]string{"Depth": "infinity"})
	token := resp.Header.Get("Lock-Token")

	a.Permissions["/home/a/docs/ro"] = []string{user.PermRead}
	f.writeUsers([]*user.User{a})
	f.handler.Reload()
	for _, target := range []string{"/docs", "/"} {
		if resp := f.do("a", "a", "LOCK", target, "", map[string]string{"If": "(" + token + ")", "Timeout": "Second-600"}); resp.StatusCode < 400 {
			t.Fatalf("refresh of a deep lock via %s answered %d", target, resp.StatusCode)
		}
	}
}

// Without read on a target or list on its folder, a missing and an
// existing target look the same.
func TestWebDavUserNoExistenceProbe(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "a", Password: "a", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{
			"/home/a":         {user.PermAll},
			"/home/a/private": {},
		}},
	})
	if err := os.MkdirAll(filepath.Join(f.root, "home/a/private"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "home/a/private/salary.xlsx"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	f.expect(http.StatusForbidden, "a", "a", http.MethodGet, "/private/salary.xlsx", "", nil)
	f.expect(http.StatusForbidden, "a", "a", http.MethodGet, "/private/missing.xlsx", "", nil)
}

// etagFS serves FileInfo with a content-hash ETag, as the filer does.
type etagFS struct{ webdav.FileSystem }

func (f etagFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	fi, err := f.FileSystem.Stat(ctx, name)
	if err != nil || fi.IsDir() {
		return fi, err
	}
	return etagInfo{fi}, nil
}

func (f etagFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	file, err := f.FileSystem.OpenFile(ctx, name, flag, perm)
	if err != nil {
		return nil, err
	}
	return etagFile{file}, nil
}

type etagFile struct{ webdav.File }

func (f etagFile) Stat() (os.FileInfo, error) {
	fi, err := f.File.Stat()
	if err != nil || fi.IsDir() {
		return fi, err
	}
	return etagInfo{fi}, nil
}

// PROPFIND shows a list-only user no content hash; a reader sees it.
func TestWebDavUserListOnlyETagInPropfind(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "l", Password: "l", HomeDir: "/home/a", Uid: 1000, Permissions: map[string][]string{"/home/a": {user.PermList}}},
		{Username: "r", Password: "r", HomeDir: "/home/a", Uid: 1001, Permissions: map[string][]string{"/home/a": {user.PermRead, user.PermList}}},
	})
	if err := os.MkdirAll(filepath.Join(f.root, "home/a"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "home/a/doc.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	f.handler.root = etagFS{f.handler.root}
	for who, want := range map[string]bool{"l": false, "r": true} {
		resp := f.expect(http.StatusMultiStatus, who, who, "PROPFIND", "/", "", map[string]string{"Depth": "1"})
		body, _ := io.ReadAll(resp.Body)
		if got := strings.Contains(string(body), "md5-of-content"); got != want {
			t.Errorf("user %s sees the content ETag: %v, want %v", who, got, want)
		}
	}
}

// The lock system refuses a deep lock past the user's write permission even
// when the request check took it for a refresh (chunked body, If header).
func TestUserLockSystemCreateDeepLock(t *testing.T) {
	u := &user.User{Username: "a", Uid: 1000, Permissions: map[string][]string{
		"/home/a":    {user.PermAll},
		"/home/a/ro": {user.PermRead},
	}}
	ls := userLockSystem{LockSystem: webdav.NewMemLS(), home: "/home/a", owner: "a", key: []byte("k"), user: u}
	if _, err := ls.Create(time.Now(), webdav.LockDetails{Root: "/", Duration: time.Minute}); err == nil {
		t.Fatal("deep lock over a read-only folder created")
	}
	if _, err := ls.Create(time.Now(), webdav.LockDetails{Root: "/", Duration: time.Minute, ZeroDepth: true}); err != nil {
		t.Fatalf("zero-depth lock: %v", err)
	}
}

// Locks are capped in time, so a lock whose owner was removed or lost write
// (and so cannot refresh it) does not block other users for good.
func TestUserLockSystemCapsDuration(t *testing.T) {
	ls := userLockSystem{LockSystem: webdav.NewMemLS(), home: "/", owner: "a", key: []byte("k")}
	now := time.Now()
	token, err := ls.Create(now, webdav.LockDetails{Root: "/f", Duration: -1, ZeroDepth: true}) // Infinite
	if err != nil {
		t.Fatal(err)
	}
	other := webdav.LockDetails{Root: "/f", Duration: time.Minute, ZeroDepth: true}
	if _, err := ls.Create(now.Add(time.Minute), other); err != webdav.ErrLocked {
		t.Fatalf("lock not held within the cap: %v", err)
	}
	if _, err := ls.Create(now.Add(maxLockDuration+time.Second), other); err != nil {
		t.Fatalf("an Infinite lock still holds after the cap: %v", err)
	}
	token, err = ls.Create(now, webdav.LockDetails{Root: "/g", Duration: time.Minute, ZeroDepth: true})
	if err != nil {
		t.Fatal(err)
	}
	if details, err := ls.Refresh(now, token, 24*time.Hour); err != nil || details.Duration != maxLockDuration {
		t.Fatalf("refresh granted %v, %v", details.Duration, err)
	}
}
