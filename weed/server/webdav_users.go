package weed_server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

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
type webDavUserHandler struct {
	root  webdav.FileSystem
	store WebDavUserStore
	build func(webdav.FileSystem, webdav.LockSystem) http.Handler
	locks webdav.LockSystem
	// lockKey signs lock tokens so a user can only present their own
	lockKey []byte

	mu          sync.Mutex
	credentials map[[sha256.Size]byte]time.Time // verified credential -> expiry
	homes       sync.Map                        // home dirs already ensured
}

func newWebDavUserHandler(root webdav.FileSystem, store WebDavUserStore, build func(webdav.FileSystem, webdav.LockSystem) http.Handler) *webDavUserHandler {
	lockKey := make([]byte, 32)
	rand.Read(lockKey) // never fails, see crypto/rand
	return &webDavUserHandler{
		root:        root,
		store:       store,
		build:       build,
		locks:       webdav.NewMemLS(),
		lockKey:     lockKey,
		credentials: make(map[[sha256.Size]byte]time.Time),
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
	h.mu.Unlock()
	h.homes.Clear()
}

func (h *webDavUserHandler) authenticate(username, password string) bool {
	if username == "" || password == "" {
		return false
	}
	key := sha256.Sum256([]byte(username + "\x00" + password))
	now := time.Now()

	h.mu.Lock()
	expiry, hit := h.credentials[key]
	h.mu.Unlock()
	if hit && now.Before(expiry) {
		return true
	}

	// failures are never cached, so every wrong guess pays the full cost
	if !h.store.ValidatePassword(username, []byte(password)) {
		return false
	}

	h.mu.Lock()
	if len(h.credentials) >= credentialCacheMaxSize {
		clear(h.credentials)
	}
	h.credentials[key] = now.Add(credentialCacheTTL)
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
	// look the user up on every request: a removed user loses access at once,
	// and HomeDir or Permissions changes apply without a new login
	u, err := h.store.GetUser(username)
	if err != nil {
		challenge(w)
		return
	}

	home := userHome(u)
	if err := h.ensureHome(r.Context(), home); err != nil {
		glog.Errorf("webdav: create home %s for user %s: %v", home, username, err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	if !u.IsSuperuser() && !h.requestPermitted(u, home, r) {
		glog.V(1).Infof("webdav: user %s denied %s %s", username, r.Method, r.URL.Path)
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	fs := h.root
	if home != "/" {
		fs = NewWrappedFs(fs, home)
	}
	if !u.IsSuperuser() {
		fs = permissionFs{FileSystem: fs, user: u, home: home}
	}
	ls := userLockSystem{LockSystem: h.locks, home: home, owner: username, key: h.lockKey}

	h.build(fs, ls).ServeHTTP(w, r)
}

func challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="SeaweedFS WebDAV", charset="UTF-8"`)
	http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
}

// userHome returns the user's cleaned HomeDir, "/" when unset.
func userHome(u *user.User) string {
	if u.HomeDir == "" {
		return "/"
	}
	return path.Clean("/" + u.HomeDir)
}

// ensureHome creates the home directory and any missing parents once per
// process, as the SFTP server does on login.
func (h *webDavUserHandler) ensureHome(ctx context.Context, home string) error {
	if home == "/" {
		return nil
	}
	if _, done := h.homes.Load(home); done {
		return nil
	}
	dir := ""
	for _, part := range strings.Split(strings.TrimPrefix(home, "/"), "/") {
		dir += "/" + part
		if err := h.root.Mkdir(ctx, dir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	h.homes.Store(home, struct{}{})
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
		// "list" grants read on directories only; a missing target is left
		// to the handler's 404
		fi, err := h.root.Stat(r.Context(), target)
		if err != nil {
			return true
		}
		return fi.IsDir() && u.HasPermission(target, user.PermRead, true)
	case http.MethodPut, "PROPPATCH", "LOCK":
		return u.HasPermission(target, user.PermWrite, false)
	case http.MethodDelete:
		return u.HasPermission(target, user.PermDelete, false)
	case "MKCOL":
		return u.HasPermission(path.Dir(target), user.PermMkdir, true)
	case "MOVE", "COPY":
		if r.Method == "MOVE" && !u.HasPermission(target, user.PermDelete, false) {
			return false
		}
		dst, err := url.Parse(r.Header.Get("Destination"))
		if err != nil || dst.Path == "" {
			return true // malformed: let the webdav handler answer 400
		}
		return u.HasPermission(absPath(home, dst.Path), user.PermWrite, false)
	}
	return true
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

func (p permissionFs) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if flag&writeFlags != 0 {
		if !p.allowed(name, user.PermWrite, false) {
			return nil, denied("open", name)
		}
	} else if !p.readable(ctx, name) {
		return nil, denied("open", name)
	}
	return p.FileSystem.OpenFile(ctx, name, flag, perm)
}

func (p permissionFs) RemoveAll(ctx context.Context, name string) error {
	if !p.allowed(name, user.PermDelete, false) {
		return denied("remove", name)
	}
	return p.FileSystem.RemoveAll(ctx, name)
}

func (p permissionFs) Rename(ctx context.Context, oldName, newName string) error {
	if !p.allowed(oldName, user.PermDelete, false) || !p.allowed(newName, user.PermWrite, false) {
		return denied("rename", oldName)
	}
	return p.FileSystem.Rename(ctx, oldName, newName)
}

// Stat is allowed with read (or list, on a directory) or write permission:
// x/net/webdav stats a resource right after writing it, so a write-only
// drop box would otherwise fail every upload.
func (p permissionFs) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	fi, err := p.FileSystem.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	if p.allowed(name, user.PermRead, fi.IsDir()) || p.allowed(name, user.PermWrite, false) {
		return fi, nil
	}
	return nil, denied("stat", name)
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
	details, err := l.LockSystem.Refresh(now, inner, duration)
	if err != nil {
		return details, err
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
