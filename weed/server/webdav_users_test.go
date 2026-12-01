package weed_server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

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
	f := &webDavUserFixture{t: t, root: t.TempDir()}
	f.users = filepath.Join(t.TempDir(), "users.json")
	f.writeUsers(users)
	fileStore, err := user.NewFileStore(f.users)
	if err != nil {
		t.Fatal(err)
	}
	f.store = &countingUserStore{FileStore: fileStore}
	build := func(fs webdav.FileSystem, ls webdav.LockSystem) http.Handler {
		return &webdav.Handler{FileSystem: fs, LockSystem: ls}
	}
	f.handler = newWebDavUserHandler(webdav.Dir(f.root), f.store, build)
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

func (f *webDavUserFixture) exists(rel string) bool {
	_, err := os.Stat(filepath.Join(f.root, rel))
	return err == nil
}

func TestWebDavUserAuthentication(t *testing.T) {
	f := newWebDavUserFixture(t, []*user.User{
		{Username: "alice", Password: "pw", HomeDir: "/home/alice", Uid: 0},
		{Username: "plain", Password: "plainpw", HomeDir: "/home/plain", Uid: 0},
		{Username: "keyonly", PublicKeys: []string{}, HomeDir: "/home/keyonly", Uid: 0},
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
		{Username: "alice", Password: "a", HomeDir: "/home/alice", Uid: 0},
		{Username: "bob", Password: "b", HomeDir: "/home/bob", Uid: 0},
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
		{Username: "alice", Password: "a", HomeDir: "/shared", Uid: 0},
		{Username: "bob", Password: "b", HomeDir: "/shared", Uid: 0},
		{Username: "carol", Password: "c", HomeDir: "/", Uid: 0},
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
	alice := &user.User{Username: "alice", Password: "old", HomeDir: "/home/alice", Uid: 0}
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
