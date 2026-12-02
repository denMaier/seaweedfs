package weed_server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/webdav"

	"github.com/seaweedfs/seaweedfs/weed/glog"
	"github.com/seaweedfs/seaweedfs/weed/sftpd/user"
)

// WebDavUserStore is the part of a user store the WebDAV server needs. The
// SFTP server's user.FileStore satisfies it, so one users.json can back both.
type WebDavUserStore interface {
	GetUser(username string) (*user.User, error)
	ValidatePassword(username string, password []byte) bool
}

// credentialCacheTTL bounds how long a verified username/password pair is
// trusted without re-checking the store. WebDAV clients send credentials on
// every request, and a bcrypt comparison costs tens of milliseconds.
const (
	credentialCacheTTL     = time.Minute
	credentialCacheMaxSize = 4096
)

// webDavUserHandler authenticates each request against a user store and
// serves it from a view of the filer confined to the user's HomeDir, with the
// user's Permissions enforced. The underlying file system (and its chunk
// cache and filer client) and the lock system are shared by all users.
//
// HomeDir and Permissions are absolute filer paths, as for SFTP, so one
// users.json means the same to both. root is the whole filer; confine is
// -filer.path, and a user whose home lies outside it is refused.
type webDavUserHandler struct {
	root    webdav.FileSystem
	confine string
	store   WebDavUserStore
	build   func(webdav.FileSystem, webdav.LockSystem) http.Handler
	locks   webdav.LockSystem
	// lockKey signs lock tokens so a user can only present their own
	lockKey []byte

	mu          sync.Mutex
	credentials map[[sha256.Size]byte]time.Time // verified credential -> expiry
	generation  uint64                          // bumped by Reload
	homes       sync.Map                        // home dir -> time it was last ensured
}

func newWebDavUserHandler(root webdav.FileSystem, confine string, store WebDavUserStore, build func(webdav.FileSystem, webdav.LockSystem) http.Handler) *webDavUserHandler {
	lockKey := make([]byte, 32)
	rand.Read(lockKey) // never fails, see crypto/rand
	h := &webDavUserHandler{
		root:        root,
		confine:     path.Clean("/" + confine),
		store:       store,
		build:       build,
		locks:       webdav.NewMemLS(),
		lockKey:     lockKey,
		credentials: make(map[[sha256.Size]byte]time.Time),
	}
	h.checkUsers()
	return h
}

// isWebDavSuperuser reports whether u bypasses Permissions. Only the "root"
// account does: users.json entries without a Uid decode as Uid 0, which the
// SFTP server treats as a superuser, and that must not open up WebDAV.
func isWebDavSuperuser(u *user.User) bool {
	return u.Username == "root"
}

// checkUsers logs, once per load, users SFTP treats as superusers but WebDAV
// does not, and users whose home lies outside -filer.path.
func (h *webDavUserHandler) checkUsers() {
	lister, ok := h.store.(interface{ ListUsers() ([]string, error) })
	if !ok {
		return
	}
	names, err := lister.ListUsers()
	if err != nil {
		return
	}
	var uid0, outside []string
	for _, name := range names {
		u, err := h.store.GetUser(name)
		if err != nil {
			continue
		}
		if u.Uid == 0 && !isWebDavSuperuser(u) {
			uid0 = append(uid0, name)
		}
		if !user.PathWithin(h.confine, h.userHome(u)) {
			outside = append(outside, name)
		}
	}
	if len(uid0) > 0 {
		glog.Warningf("webdav: %d user(s) with Uid 0 (or none set) get their Permissions enforced, though SFTP treats them as superusers: %s",
			len(uid0), strings.Join(uid0, ", "))
	}
	if len(outside) > 0 {
		glog.Warningf("webdav: %d user(s) have a HomeDir outside -filer.path %s and are refused: %s",
			len(outside), h.confine, strings.Join(outside, ", "))
	}
}

// Reload reloads the user store, if it supports reloading, and forgets every
// cached credential so password changes and removals take effect at once.
func (h *webDavUserHandler) Reload() {
	if r, ok := h.store.(interface{ Reload() error }); ok {
		if err := r.Reload(); err != nil {
			glog.Errorf("webdav: reload user store: %v", err)
		} else {
			glog.V(0).Infof("webdav: reloaded user store")
		}
	}
	h.mu.Lock()
	clear(h.credentials)
	h.generation++
	h.mu.Unlock()
	h.homes.Clear()
	h.checkUsers()
}

func (h *webDavUserHandler) authenticate(username, password string) bool {
	if username == "" || password == "" {
		return false
	}
	key := sha256.Sum256([]byte(username + "\x00" + password))
	now := time.Now()

	h.mu.Lock()
	expiry, hit := h.credentials[key]
	generation := h.generation
	h.mu.Unlock()
	if hit && now.Before(expiry) {
		return true
	}

	// failures are never cached, so every wrong guess pays the full cost
	if !h.store.ValidatePassword(username, []byte(password)) {
		return false
	}

	h.mu.Lock()
	// a Reload during the check may have changed the password: do not cache
	if h.generation == generation {
		if len(h.credentials) >= credentialCacheMaxSize {
			clear(h.credentials)
		}
		h.credentials[key] = now.Add(credentialCacheTTL)
	}
	h.mu.Unlock()
	return true
}

func (h *webDavUserHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	username, password, ok := r.BasicAuth()
	if !ok || !h.authenticate(username, password) {
		if ok {
			glog.V(1).Infof("webdav: authentication failed for user %q from %s", username, r.RemoteAddr)
		}
		challenge(w)
		return
	}
	if !validUTF8Paths(r) {
		http.Error(w, "invalid UTF-8 in path", http.StatusBadRequest)
		return
	}
	// look the user up on every request: a removed user loses access at once,
	// and HomeDir or Permissions changes apply without a new login
	u, err := h.store.GetUser(username)
	if err != nil {
		challenge(w)
		return
	}

	home := h.userHome(u)
	if !user.PathWithin(h.confine, home) {
		glog.V(1).Infof("webdav: user %s has home %s outside -filer.path %s", username, home, h.confine)
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}
	if err := h.ensureHome(r.Context(), home); err != nil {
		glog.Errorf("webdav: create home %s for user %s: %v", home, username, err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	if !isWebDavSuperuser(u) && !h.requestPermitted(u, home, r) {
		glog.V(1).Infof("webdav: user %s denied %s %s", username, r.Method, r.URL.Path)
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	fs := h.root
	if home != "/" {
		fs = NewWrappedFs(fs, home)
	}
	if !isWebDavSuperuser(u) {
		fs = permissionFs{FileSystem: fs, user: u, home: home}
	}
	ls := userLockSystem{LockSystem: h.locks, home: home, owner: username, key: h.lockKey}
	if !isWebDavSuperuser(u) {
		ls.user = u
	}

	h.build(fs, ls).ServeHTTP(w, r)
}

// validUTF8Paths reports whether the request path and any Destination are
// UTF-8, as filer names must be.
func validUTF8Paths(r *http.Request) bool {
	if !utf8.ValidString(r.URL.Path) {
		return false
	}
	if d := r.Header.Get("Destination"); d != "" {
		if u, err := url.Parse(d); err == nil && !utf8.ValidString(u.Path) {
			return false
		}
	}
	return true
}

func challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="SeaweedFS WebDAV", charset="UTF-8"`)
	http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
}

// userHome returns the user's cleaned HomeDir, -filer.path when unset.
func (h *webDavUserHandler) userHome(u *user.User) string {
	if u.HomeDir == "" {
		return h.confine
	}
	return path.Clean("/" + u.HomeDir)
}

// homeRecheckInterval is how long an ensured home is trusted to exist.
var homeRecheckInterval = time.Minute

// ensureHome creates the home directory and any missing parents, as the
// SFTP server does on login. It is checked again after homeRecheckInterval,
// so a home removed later is created again.
func (h *webDavUserHandler) ensureHome(ctx context.Context, home string) error {
	if home == "/" {
		return nil
	}
	if at, ok := h.homes.Load(home); ok && time.Since(at.(time.Time)) < homeRecheckInterval {
		return nil
	}
	dir := ""
	for _, part := range strings.Split(strings.TrimPrefix(home, "/"), "/") {
		dir += "/" + part
		if err := h.root.Mkdir(ctx, dir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	h.homes.Store(home, time.Now())
	return nil
}

// absPath maps a name as the client sees it (rooted at the user's home) to
// the path the user's Permissions are written against.
func absPath(home, name string) string {
	return path.Join(home, path.Clean("/"+name))
}

// requestPermitted checks a request's target against the user's Permissions
// up front, so a denial is answered 403 instead of the 404 or 405 that
// x/net/webdav makes of a file system permission error. permissionFs still
// enforces every call, including those on entries below the target.
func (h *webDavUserHandler) requestPermitted(u *user.User, home string, r *http.Request) bool {
	target := absPath(home, r.URL.Path)
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, "PROPFIND":
		if u.HasPermission(target, user.PermRead, false) {
			return true
		}
		// without list on the target or its folder, whether it exists stays hidden
		if !u.HasPermission(target, user.PermRead, true) && !listedByParent(u, target) {
			return false
		}
		// "list" grants read on directories only; a missing target is left
		// to the handler's 404
		fi, err := h.root.Stat(r.Context(), target)
		if err != nil {
			return errors.Is(err, os.ErrNotExist)
		}
		if fi.IsDir() {
			return u.HasPermission(target, user.PermRead, true)
		}
		// a file in a listed directory has properties, not readable content
		return r.Method == "PROPFIND" && listedByParent(u, target)
	case http.MethodPut, "PROPPATCH":
		return u.HasPermission(target, user.PermWrite, false)
	case "LOCK":
		// locks are shared by all users; a deep one covers the subtree. A
		// refresh (If header, no body) keeps the existing lock's depth and
		// is checked by userLockSystem.Refresh against the lock itself.
		refresh := r.ContentLength <= 0 && r.Header.Get("If") != ""
		return u.HasPermission(target, user.PermWrite, false) &&
			(refresh || r.Header.Get("Depth") == "0" || subtreeGrants(u, target, user.PermWrite))
	case http.MethodDelete:
		return u.HasPermission(target, user.PermDelete, false) && subtreeGrants(u, target, user.PermDelete)
	case "MKCOL":
		return u.HasPermission(path.Dir(target), user.PermMkdir, true)
	case "MOVE", "COPY":
		if r.Method == "MOVE" && !(u.HasPermission(target, user.PermDelete, false) && subtreeGrants(u, target, user.PermDelete)) {
			return false
		}
		// a copy reads every file below the source
		if r.Method == "COPY" && !(u.HasPermission(target, user.PermRead, false) && subtreeGrants(u, target, user.PermRead)) {
			return false
		}
		dst, err := url.Parse(r.Header.Get("Destination"))
		if err != nil || dst.Path == "" {
			return true // malformed: let the webdav handler answer 400
		}
		dstPath := absPath(home, dst.Path)
		if !u.HasPermission(dstPath, user.PermWrite, false) || !subtreeGrants(u, dstPath, user.PermWrite) {
			return false
		}
		// replacing an existing destination removes it
		if r.Header.Get("Overwrite") != "F" && !(u.HasPermission(dstPath, user.PermDelete, false) && subtreeGrants(u, dstPath, user.PermDelete)) {
			if _, err := h.root.Stat(r.Context(), dstPath); !errors.Is(err, os.ErrNotExist) {
				return false
			}
		}
		// copying a folder creates folders, and x/net removes an existing
		// destination before it finds out it may not
		if r.Method == "COPY" {
			fi, err := h.root.Stat(r.Context(), target)
			if err != nil {
				return errors.Is(err, os.ErrNotExist) // missing: the handler's 404
			}
			if fi.IsDir() {
				if !u.HasPermission(path.Dir(dstPath), user.PermMkdir, true) {
					return false
				}
				// subfolders are created inside the copy
				return r.Header.Get("Depth") == "0" ||
					u.HasPermission(dstPath, user.PermMkdir, true) && subtreeGrants(u, dstPath, user.PermMkdir)
			}
		}
		return true
	}
	return true
}

// subtreeGrants reports whether every Permissions entry strictly below name
// grants perm. A recursive DELETE, MOVE or COPY acts on the whole subtree,
// where an entry may be more restrictive than the one governing name.
func subtreeGrants(u *user.User, name, perm string) bool {
	for p := range u.Permissions {
		p = path.Clean(p)
		if p != name && user.PathWithin(name, p) && !u.HasPermission(p, perm, false) {
			return false
		}
	}
	return true
}

// listedByParent reports whether name's directory grants list (or read), so
// name itself may be seen in a listing. An entry for name itself decides
// alone, so a stricter one keeps it hidden.
func listedByParent(u *user.User, name string) bool {
	for p := range u.Permissions {
		if path.Clean(p) == name {
			return false
		}
	}
	return u.HasPermission(path.Dir(name), user.PermRead, true)
}

// permissionFs enforces a user's explicit Permissions on every file system
// call. It wraps a file system already confined to the user's home, so names
// are home-relative and are mapped back with absPath for the checks.
type permissionFs struct {
	webdav.FileSystem
	user *user.User
	home string
}

func (p permissionFs) allowed(name, perm string, isDir bool) bool {
	return p.user.HasPermission(absPath(p.home, name), perm, isDir)
}

func denied(op, name string) error {
	return &os.PathError{Op: op, Path: name, Err: os.ErrPermission}
}

// readable reports whether name may be read. "list" grants read on
// directories only, so a directory-only grant needs the entry's type.
func (p permissionFs) readable(ctx context.Context, name string) bool {
	if p.allowed(name, user.PermRead, false) {
		return true
	}
	fi, err := p.FileSystem.Stat(ctx, name)
	return err == nil && fi.IsDir() && p.allowed(name, user.PermRead, true)
}

// Mkdir is authorized against the parent directory, as the SFTP server does
// for paths that do not exist yet: creating a folder is a change to its parent.
func (p permissionFs) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	if !p.allowed(path.Dir(path.Clean("/"+name)), user.PermMkdir, true) {
		return denied("mkdir", name)
	}
	return p.FileSystem.Mkdir(ctx, name, perm)
}

const writeFlags = os.O_WRONLY | os.O_RDWR | os.O_CREATE | os.O_TRUNC | os.O_APPEND

func (p permissionFs) listed(name string) bool {
	return listedByParent(p.user, absPath(p.home, name))
}

func (p permissionFs) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if flag&writeFlags != 0 {
		if !p.allowed(name, user.PermWrite, false) {
			return nil, denied("open", name)
		}
	} else if !p.readable(ctx, name) {
		// PROPFIND opens every entry it lists for its properties
		if !p.listed(name) {
			return nil, denied("open", name)
		}
		f, err := p.FileSystem.OpenFile(ctx, name, flag, perm)
		if err != nil {
			return nil, err
		}
		return listedFile{File: f, name: name}, nil
	}
	return p.FileSystem.OpenFile(ctx, name, flag, perm)
}

func (p permissionFs) RemoveAll(ctx context.Context, name string) error {
	if !p.allowed(name, user.PermDelete, false) || !subtreeGrants(p.user, absPath(p.home, name), user.PermDelete) {
		return denied("remove", name)
	}
	return p.FileSystem.RemoveAll(ctx, name)
}

func (p permissionFs) deletable(name string) bool {
	return p.allowed(name, user.PermDelete, false) && subtreeGrants(p.user, absPath(p.home, name), user.PermDelete)
}

// renameChecks authorizes moving oldName to newName, apart from replacing
// an existing newName.
func (p permissionFs) renameChecks(ctx context.Context, oldName, newName string) error {
	if !p.deletable(oldName) || !p.allowed(newName, user.PermWrite, false) ||
		!subtreeGrants(p.user, absPath(p.home, newName), user.PermWrite) {
		return denied("rename", oldName)
	}
	return p.renameKeepsAcl(ctx, oldName, newName)
}

func (p permissionFs) Rename(ctx context.Context, oldName, newName string) error {
	if err := p.renameChecks(ctx, oldName, newName); err != nil {
		return err
	}
	if p.deletable(newName) {
		return p.FileSystem.Rename(ctx, oldName, newName)
	}
	// the filer's rename replaces an existing target: without delete there,
	// the target must be absent, also when it appears during the rename
	if _, err := p.FileSystem.Stat(ctx, newName); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return denied("rename", newName)
		}
		return err
	}
	return renameNoReplace(ctx, p.FileSystem, oldName, newName)
}

// renameKeepsAcl refuses a rename that moves an entry to where the user's
// Permissions grant more than where it is now, as the SFTP server does: the
// moved entry itself, and every configured entry below the source or the
// destination, is compared in both places.
func (p permissionFs) renameKeepsAcl(ctx context.Context, oldName, newName string) error {
	absOld, absNew := absPath(p.home, oldName), absPath(p.home, newName)
	fi, err := p.FileSystem.Stat(ctx, oldName)
	if err != nil {
		return err
	}
	type move struct {
		src, dst string
		isDir    bool
	}
	moves := []move{{absOld, absNew, fi.IsDir()}}
	seen := map[string]bool{absOld: true}
	for key := range p.user.Permissions {
		key = path.Clean(key)
		var src string
		switch {
		case user.PathWithin(absOld, key):
			src = key
		case user.PathWithin(absNew, key):
			src = path.Join(absOld, strings.TrimPrefix(key, absNew))
		default:
			continue
		}
		if seen[src] {
			continue
		}
		seen[src] = true
		// only an entry that exists moves; a lookup error is not proof of that
		fi, err := p.FileSystem.Stat(ctx, path.Join("/", strings.TrimPrefix(src, p.home)))
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		moves = append(moves, move{src, path.Join(absNew, strings.TrimPrefix(src, absOld)), fi.IsDir()})
	}
	for _, m := range moves {
		// files below a moved directory resolve in the file shape, where
		// list no longer counts as read
		shapes := []bool{m.isDir}
		if m.isDir {
			shapes = append(shapes, false)
		}
		for _, isDir := range shapes {
			for _, perm := range []string{user.PermRead, user.PermList, user.PermWrite, user.PermDelete} {
				if !p.user.HasPermission(m.src, perm, isDir) && p.user.HasPermission(m.dst, perm, isDir) {
					return denied("rename", oldName)
				}
			}
		}
	}
	return nil
}

// parkingFs authorizes renameOverTarget's whole move up front, so a refused
// move never parks the target, and returns the file system to park newName's
// target in under a hidden sibling. The user's entries do not cover that
// name, so parking, restoring and removing it run unchecked.
func (p permissionFs) parkingFs(ctx context.Context, oldName, newName string) (webdav.FileSystem, error) {
	if !p.deletable(newName) {
		return nil, denied("rename", newName)
	}
	if err := p.renameChecks(ctx, oldName, newName); err != nil {
		return nil, err
	}
	return p.FileSystem, nil
}

// Stat is allowed with read (or list, on a directory), write or delete
// permission, or when the parent directory is listed: x/net/webdav stats a
// resource before deleting it and right after writing it, so a delete-only
// or write-only drop box would otherwise fail.
func (p permissionFs) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	fi, err := p.FileSystem.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	if p.allowed(name, user.PermRead, fi.IsDir()) || p.allowed(name, user.PermWrite, false) ||
		p.allowed(name, user.PermDelete, false) || p.listed(name) {
		return fi, nil
	}
	return nil, denied("stat", name)
}

// listedFile is an entry the user may see in a listing but not read: it
// serves properties only.
type listedFile struct {
	webdav.File
	name string
}

func (f listedFile) Read([]byte) (int, error) { return 0, denied("read", f.name) }

func (f listedFile) Readdir(int) ([]os.FileInfo, error) { return nil, denied("readdir", f.name) }

func (f listedFile) Stat() (os.FileInfo, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return listedInfo{FileInfo: fi}, nil
}

// listedInfo names a content type from the extension, so PROPFIND does not
// sniff the content it may not read.
type listedInfo struct{ os.FileInfo }

func (i listedInfo) ContentType(ctx context.Context) (string, error) {
	if c, ok := i.FileInfo.(webdav.ContentTyper); ok {
		if t, err := c.ContentType(ctx); err != webdav.ErrNotImplemented {
			return t, err
		}
	}
	if t := mime.TypeByExtension(path.Ext(i.Name())); t != "" {
		return t, nil
	}
	return "application/octet-stream", nil
}

// ETag hides the stored ETag, which is a hash of the content; x/net then
// derives one from the modification time and size.
func (i listedInfo) ETag(context.Context) (string, error) {
	return "", webdav.ErrNotImplemented
}

// userLockSystem shares one lock table between users, keyed by absolute filer
// path so two users locking the same file through different homes conflict.
// memLS hands out sequential tokens, so the tokens given to clients carry the
// owner and an HMAC over owner and inner token: a user can neither guess
// another user's token nor relabel it as their own.
type userLockSystem struct {
	webdav.LockSystem
	home  string
	owner string
	key   []byte
	user  *user.User // nil for the superuser
}

// permits reports whether the user may hold a lock rooted at the absolute
// path root: a lock blocks other users' writes wherever it reaches.
func (l userLockSystem) permits(root string, zeroDepth bool) bool {
	return l.user == nil || l.user.HasPermission(root, user.PermWrite, false) &&
		(zeroDepth || subtreeGrants(l.user, root, user.PermWrite))
}

// maxLockDuration caps a lock's timeout (including Infinite): a lock is
// re-authorized on refresh, so one its owner may no longer hold expires.
const maxLockDuration = time.Hour

func capLockDuration(d time.Duration) time.Duration {
	if d < 0 || d > maxLockDuration {
		return maxLockDuration
	}
	return d
}

// foreignToken never matches a memLS token (those are decimal numbers).
const foreignToken = "-"

func (l userLockSystem) sign(inner string) string {
	mac := hmac.New(sha256.New, l.key)
	mac.Write([]byte(l.owner + "\x00" + inner))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

func (l userLockSystem) wrap(inner string) string {
	return url.PathEscape(l.owner) + "/" + inner + "/" + l.sign(inner)
}

// own returns the inner token if token was issued to this lock system's owner.
func (l userLockSystem) own(token string) (string, bool) {
	rest, ok := strings.CutPrefix(token, url.PathEscape(l.owner)+"/")
	if !ok {
		return "", false
	}
	inner, sig, ok := strings.Cut(rest, "/")
	if !ok || !hmac.Equal([]byte(sig), []byte(l.sign(inner))) {
		return "", false
	}
	return inner, true
}

func (l userLockSystem) Confirm(now time.Time, name0, name1 string, conditions ...webdav.Condition) (func(), error) {
	if name0 != "" {
		name0 = absPath(l.home, name0)
	}
	if name1 != "" {
		name1 = absPath(l.home, name1)
	}
	mapped := make([]webdav.Condition, len(conditions))
	for i, c := range conditions {
		if c.Token != "" {
			if inner, ok := l.own(c.Token); ok {
				c.Token = inner
			} else {
				c.Token = foreignToken
			}
		}
		mapped[i] = c
	}
	return l.LockSystem.Confirm(now, name0, name1, mapped...)
}

func (l userLockSystem) Create(now time.Time, details webdav.LockDetails) (string, error) {
	details.Root = absPath(l.home, details.Root)
	details.Duration = capLockDuration(details.Duration)
	// x/net also takes temporary zero-depth locks for MKCOL, DELETE and the
	// like, which need no write; a zero-depth LOCK is checked up front
	if !details.ZeroDepth && !l.permits(details.Root, false) {
		return "", os.ErrPermission
	}
	token, err := l.LockSystem.Create(now, details)
	if err != nil {
		return "", err
	}
	return l.wrap(token), nil
}

func (l userLockSystem) Refresh(now time.Time, token string, duration time.Duration) (webdav.LockDetails, error) {
	inner, ok := l.own(token)
	if !ok {
		return webdav.LockDetails{}, webdav.ErrNoSuchLock
	}
	details, err := l.LockSystem.Refresh(now, inner, capLockDuration(duration))
	if err != nil {
		return details, err
	}
	// the lock's reach is checked again, as permissions may have shrunk
	if !l.permits(details.Root, details.ZeroDepth) {
		l.LockSystem.Unlock(now, inner)
		return webdav.LockDetails{}, webdav.ErrNoSuchLock
	}
	details.Root = l.relative(details.Root)
	return details, nil
}

func (l userLockSystem) Unlock(now time.Time, token string) error {
	inner, ok := l.own(token)
	if !ok {
		return webdav.ErrNoSuchLock
	}
	return l.LockSystem.Unlock(now, inner)
}

// relative maps an absolute lock root back to the user's view.
func (l userLockSystem) relative(root string) string {
	if l.home == "/" {
		return root
	}
	if rest, ok := strings.CutPrefix(root, l.home); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
		if rest == "" {
			return "/"
		}
		return rest
	}
	return root
}
