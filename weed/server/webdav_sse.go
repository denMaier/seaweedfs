package weed_server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"

	"golang.org/x/net/webdav"

	"github.com/seaweedfs/seaweedfs/weed/glog"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse"
)

// errEncryptedContent refuses the content of an object S3 stored with
// server-side encryption, as the filer would hand out ciphertext. With -sse,
// WebDAV decrypts SSE-S3 objects for GET, HEAD and COPY, and encrypts writes
// into AES256 default-encrypted buckets; SSE-KMS and SSE-C objects stay
// refused. A mount and SFTP refuse unreadable objects too. HEAD is refused
// with GET, as it answers what GET would. PROPFIND, MOVE, DELETE and a PUT
// that replaces an object in a non-default bucket stay allowed.
var errEncryptedContent = errors.New("S3 server-side encrypted object: only S3 can access its content")

// writeEncryptionChecker resolves the server-side encryption required for a
// write to name (relative to the FileSystem's root), failing closed when the
// bucket requires encryption this gateway cannot apply.
type writeEncryptionChecker interface {
	checkWriteEncryption(ctx context.Context, name string) (filer_pb.SSEType, error)
}

// sseTypeOf is how S3 encrypted the file; a directory has no content.
func sseTypeOf(entry *filer_pb.Entry) filer_pb.SSEType {
	if entry.IsDirectory {
		return filer_pb.SSEType_NONE
	}
	return entry.SSEType()
}

// sseReadable reports whether a read may serve a file S3 encrypted with t:
// a plain file, or with sse (-sse) an SSE-S3 one.
func sseReadable(t filer_pb.SSEType, sse bool) bool {
	return t == filer_pb.SSEType_NONE || t == filer_pb.SSEType_SSE_S3 && sse
}

func isUnreadableEncrypted(fi os.FileInfo, sse bool) bool {
	info, ok := fi.(*FileInfo)
	return ok && !sseReadable(info.sseType, sse)
}

// refuseEncryptedRead answers 403 to a GET, HEAD or POST of an encrypted
// file it may not decrypt. webdav.Handler only reads once http.ServeContent
// has sent 200, so a read error there would cut the body instead of failing
// the request. A failed lookup is a 500: the file may be encrypted.
func (h copyMoveGuardHandler) refuseEncryptedRead(w http.ResponseWriter, r *http.Request) bool {
	fi, err := h.fs.Stat(r.Context(), r.URL.Path)
	if os.IsNotExist(err) {
		return false
	}
	if err != nil {
		glog.WarningfCtx(r.Context(), "%s %s: look for encryption: %v", r.Method, r.URL.Path, err)
		w.WriteHeader(http.StatusInternalServerError)
		return true
	}
	if info, ok := fi.(*FileInfo); !ok || sseReadable(info.sseType, h.sse) {
		return false
	}
	http.Error(w, errEncryptedContent.Error(), http.StatusForbidden)
	return true
}

// refuseEncryptedCopy answers 403 (or 500 on lookup error) to a COPY whose
// source holds an unreadable encrypted file at any depth, OR whose destination
// lands in a bucket with default encryption this gateway cannot write.
// webdav.Handler removes an existing destination first and copies earlier
// files before hitting a refusal, so both checks run before COPY begins.
func (h copyMoveGuardHandler) refuseEncryptedCopy(w http.ResponseWriter, r *http.Request, fi os.FileInfo) bool {
	var dst string
	if u, err := url.Parse(r.Header.Get("Destination")); err == nil && u.Path != "" {
		dst = strings.TrimRight(path.Clean("/"+u.Path), "/")
		if dst == "" {
			dst = "/"
		}
	}
	checker, hasChecker := h.fs.(writeEncryptionChecker)

	if !fi.IsDir() {
		if isUnreadableEncrypted(fi, h.sse) {
			http.Error(w, errEncryptedContent.Error(), http.StatusForbidden)
			return true
		}
		if hasChecker && dst != "" {
			if _, err := checker.checkWriteEncryption(r.Context(), dst); err != nil {
				writeCopyEncryptionError(w, r, err)
				return true
			}
		}
		return false
	}

	// Depth: 0 copies only the collection entry itself (no file reads or writes).
	if r.Header.Get("Depth") == "0" {
		return false
	}

	srcRoot := path.Clean("/" + r.URL.Path)
	checkedDirs := make(map[string]bool)
	var forbiddenErr error
	_, err := walkFiles(r.Context(), h.fs, r.URL.Path, 0, func(srcFile string, childFi os.FileInfo) (bool, error) {
		if isUnreadableEncrypted(childFi, h.sse) {
			forbiddenErr = errEncryptedContent
			return true, nil
		}
		if hasChecker && dst != "" {
			rel := strings.TrimPrefix(path.Clean("/"+srcFile), srcRoot)
			dstFile := path.Join(dst, rel)
			dstDir := path.Dir(dstFile)
			if !checkedDirs[dstDir] {
				if _, err := checker.checkWriteEncryption(r.Context(), dstFile); err != nil {
					if errors.Is(err, s3_sse.ErrBucketEncryptionUnsupported) {
						forbiddenErr = err
						return true, nil
					}
					return false, err
				}
				checkedDirs[dstDir] = true
			}
		}
		return false, nil
	})
	if err != nil {
		glog.WarningfCtx(r.Context(), "COPY %s: check encryption: %v", r.URL.Path, err)
		w.WriteHeader(http.StatusInternalServerError)
		return true
	}
	if forbiddenErr != nil {
		http.Error(w, forbiddenErr.Error(), http.StatusForbidden)
		return true
	}
	return false
}

func writeCopyEncryptionError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, s3_sse.ErrBucketEncryptionUnsupported) {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	glog.WarningfCtx(r.Context(), "COPY %s: check destination encryption: %v", r.URL.Path, err)
	w.WriteHeader(http.StatusInternalServerError)
}

// maxCopyWalkDepth is where webdav.Handler's copy gives up as well
const maxCopyWalkDepth = 1000

// walkFiles visits the files of the collection at any depth, as a copy would
// read them, until visit stops it. Entries removed while it walks are
// skipped, as the copy would skip them.
func walkFiles(ctx context.Context, fs webdav.FileSystem, name string, depth int, visit func(name string, fi os.FileInfo) (stop bool, err error)) (bool, error) {
	if depth >= maxCopyWalkDepth {
		return false, nil
	}
	dir, err := fs.OpenFile(ctx, name, os.O_RDONLY, 0)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	// OpenFile answers a failed lookup with a file that is not this
	// collection, which Readdir would list as the root
	fi, err := dir.Stat()
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return visit(name, fi)
	}
	children, err := dir.Readdir(-1)
	if err != nil {
		return false, err
	}
	for _, child := range children {
		childName := path.Join(name, child.Name())
		var stop bool
		if child.IsDir() {
			stop, err = walkFiles(ctx, fs, childName, depth+1, visit)
		} else {
			stop, err = visit(childName, child)
		}
		if stop || err != nil {
			return stop, err
		}
	}
	return false, nil
}

// sseEnabled is WebDavOption.SSE; a file system without options decrypts nothing.
func (fs *WebDavFileSystem) sseEnabled() bool {
	return fs.option != nil && fs.option.SSE
}

func (fs *WebDavFileSystem) bucketsPath() string {
	if fs.option != nil && fs.option.BucketsPath != "" {
		return fs.option.BucketsPath
	}
	return "/buckets"
}

// bucketPathFor returns the filer path of the S3 bucket containing
// fullFilePath, or ("", false) when fullFilePath is not an object inside a
// bucket.
func (fs *WebDavFileSystem) bucketPathFor(fullFilePath string) (string, bool) {
	root := strings.TrimSuffix(path.Clean("/"+fs.bucketsPath()), "/")
	cleaned := path.Clean("/" + fullFilePath)
	rel, inBuckets := strings.CutPrefix(cleaned, root+"/")
	bucket, rest, isObject := strings.Cut(rel, "/")
	if !inBuckets || !isObject || bucket == "" || rest == "" {
		return "", false
	}
	return root + "/" + bucket, true
}

func (fs *WebDavFileSystem) checkWriteEncryption(ctx context.Context, fullFilePath string) (filer_pb.SSEType, error) {
	bucketPath, ok := fs.bucketPathFor(fullFilePath)
	if !ok {
		return filer_pb.SSEType_NONE, nil
	}
	bucketEntry, err := fs.getEntry(ctx, bucketPath)
	if errors.Is(err, os.ErrNotExist) {
		return filer_pb.SSEType_NONE, nil
	}
	if err != nil {
		return filer_pb.SSEType_NONE, fmt.Errorf("read bucket %s: %w", bucketPath, err)
	}
	return s3_sse.BucketWriteEncryption(bucketEntry, fs.sseEnabled())
}

// recordPutError records a PUT open/close encryption error on putOutcome so
// putOutcomeWriter can turn x/net/webdav's generic 404/405 into 403 or 500.
func recordPutError(ctx context.Context, err error) {
	outcome, ok := ctx.Value(putOutcomeKey{}).(*putOutcome)
	if !ok || outcome == nil || outcome.copying {
		return
	}
	if errors.Is(err, s3_sse.ErrBucketEncryptionUnsupported) {
		outcome.errStatus = http.StatusForbidden
		outcome.errBody = err.Error()
	} else {
		outcome.errStatus = http.StatusInternalServerError
		outcome.errBody = http.StatusText(http.StatusInternalServerError)
	}
}
