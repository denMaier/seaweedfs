package weed_server

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/webdav"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse/ssetest"
	"github.com/seaweedfs/seaweedfs/weed/storage/needle"
)

// davWriteFiler backs WebDAV write tests with in-memory entries and a live
// ssetest.Volume for chunk uploads and reads.
type davWriteFiler struct {
	*webDavLockFiler
	vol    *ssetest.Volume
	nextID atomic.Uint64
	rev    atomic.Int64
}

func newDavWriteFiler(t *testing.T, entries map[string]*filer_pb.Entry) (*davWriteFiler, *ssetest.Volume) {
	t.Helper()
	vol := ssetest.NewVolume(t)
	if entries["/"] == nil {
		entries["/"] = &filer_pb.Entry{Name: "", IsDirectory: true, Attributes: &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)}}
	}
	if entries["/buckets"] == nil {
		entries["/buckets"] = &filer_pb.Entry{Name: "buckets", IsDirectory: true, Attributes: &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)}}
	}
	_, fake := newWebDavLockFS(t, entries)
	return &davWriteFiler{webDavLockFiler: fake, vol: vol}, vol
}

func (f *davWriteFiler) AssignVolume(_ context.Context, _ *filer_pb.AssignVolumeRequest) (*filer_pb.AssignVolumeResponse, error) {
	id := f.nextID.Add(1)
	return &filer_pb.AssignVolumeResponse{
		FileId:   needle.NewFileId(3, id, 0x12345678).String(),
		Location: &filer_pb.Location{Url: f.vol.Addr(), PublicUrl: f.vol.Addr()},
		Count:    1,
	}, nil
}

func (f *davWriteFiler) LookupVolume(_ context.Context, req *filer_pb.LookupVolumeRequest) (*filer_pb.LookupVolumeResponse, error) {
	resp := &filer_pb.LookupVolumeResponse{LocationsMap: map[string]*filer_pb.Locations{}}
	for _, vid := range req.VolumeIds {
		resp.LocationsMap[vid] = &filer_pb.Locations{Locations: []*filer_pb.Location{{Url: f.vol.Addr(), PublicUrl: f.vol.Addr()}}}
	}
	return resp, nil
}

func (f *davWriteFiler) CreateEntry(_ context.Context, req *filer_pb.CreateEntryRequest) (*filer_pb.CreateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := path.Join(req.Directory, req.Entry.Name)
	old := f.entries[p]
	if old != nil && req.OExcl {
		return &filer_pb.CreateEntryResponse{Error: "exists", ErrorCode: filer_pb.FilerError_ENTRY_ALREADY_EXISTS}, nil
	}
	if old != nil && old.IsDirectory && !req.Entry.IsDirectory {
		return &filer_pb.CreateEntryResponse{Error: "is dir", ErrorCode: filer_pb.FilerError_EXISTING_IS_DIRECTORY}, nil
	}
	f.creates = append(f.creates, req)
	stored := proto.Clone(req.Entry).(*filer_pb.Entry)
	stored.CommitTsNs = 1<<50 + f.rev.Add(1)
	f.entries[p] = stored
	return &filer_pb.CreateEntryResponse{
		MetadataEvent: &filer_pb.SubscribeMetadataResponse{
			Directory: req.Directory,
			EventNotification: &filer_pb.EventNotification{
				OldEntry: old,
				NewEntry: proto.Clone(stored).(*filer_pb.Entry),
			},
		},
	}, nil
}

func (f *davWriteFiler) UpdateEntry(_ context.Context, req *filer_pb.UpdateEntryRequest) (*filer_pb.UpdateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updates = append(f.updates, req)
	p := path.Join(req.Directory, req.Entry.Name)
	stored := proto.Clone(req.Entry).(*filer_pb.Entry)
	stored.CommitTsNs = 1<<50 + f.rev.Add(1)
	f.entries[p] = stored
	return &filer_pb.UpdateEntryResponse{}, nil
}

func (f *davWriteFiler) DeleteEntry(_ context.Context, req *filer_pb.DeleteEntryRequest) (*filer_pb.DeleteEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes = append(f.deletes, req)
	p := path.Join(req.Directory, req.Name)
	delete(f.entries, p)
	if req.IsRecursive {
		prefix := p + "/"
		for k := range f.entries {
			if strings.HasPrefix(k, prefix) {
				delete(f.entries, k)
			}
		}
	}
	return &filer_pb.DeleteEntryResponse{}, nil
}

func (f *davWriteFiler) entry(p string) *filer_pb.Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.entries[p]; e != nil {
		return proto.Clone(e).(*filer_pb.Entry)
	}
	return nil
}

func (f *davWriteFiler) mutationCounts() (creates, updates, deletes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.creates), len(f.updates), len(f.deletes)
}

// oddChunkReader splits data into repeating odd-sized reads to force
// BufferedWriteCloser flushes at non-16-byte-aligned boundaries.
type oddChunkReader struct {
	data  []byte
	sizes []int
	idx   int
	mu    sync.Mutex
}

func (r *oddChunkReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	want := r.sizes[r.idx%len(r.sizes)]
	r.idx++
	n := min(want, len(p), len(r.data))
	copy(p[:n], r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

func newDavWriteServer(t *testing.T, df *davWriteFiler, opt WebDavOption, chunkSizeBytes int) (http.Handler, *WebDavFileSystem) {
	t.Helper()
	opt.Filer = startFakeWebDavFiler(t, df)
	opt.GrpcDialOption = grpc.WithTransportCredentials(insecure.NewCredentials())
	opt.CacheDir = t.TempDir()
	if opt.MaxMB == 0 {
		opt.MaxMB = 1
	}
	rawFS, err := NewWebDavFileSystem(&opt)
	if err != nil {
		t.Fatal(err)
	}
	davFS := rawFS.(*WebDavFileSystem)
	davFS.chunkSizeBytes = chunkSizeBytes

	var fs = rawFS
	if opt.FilerRootPath != "" && opt.FilerRootPath != "/" {
		fs = NewWrappedFs(fs, path.Clean(opt.FilerRootPath))
	}
	h := listedEntriesHandler{
		next: copyMoveGuardHandler{
			fs:  fs,
			sse: opt.SSE,
			next: &webdav.Handler{
				FileSystem: fs,
				LockSystem: webdav.NewMemLS(),
			},
		},
	}
	return h, davFS
}

func assertEntrySSES3(t *testing.T, vol *ssetest.Volume, e *filer_pb.Entry, plain []byte, expectCipher bool) {
	t.Helper()
	if e == nil {
		t.Fatal("entry is nil")
	}
	if e.SSEType() != filer_pb.SSEType_SSE_S3 {
		t.Fatalf("SSEType = %v, want SSE_S3", e.SSEType())
	}
	if got := string(e.Extended[s3_constants.AmzServerSideEncryption]); got != s3_constants.SSEAlgorithmAES256 {
		t.Fatalf("AmzServerSideEncryption = %q, want AES256", got)
	}
	if len(e.Extended[s3_constants.SeaweedFSSSES3Key]) == 0 {
		t.Fatal("missing SeaweedFSSSES3Key entry metadata")
	}
	if len(e.Content) != 0 {
		t.Fatalf("encrypted object stored %d inline bytes, want 0 (chunks only)", len(e.Content))
	}
	wantMD5 := md5.Sum(plain)
	wantHex := hex.EncodeToString(wantMD5[:])
	if !bytes.Equal(e.Attributes.Md5, wantMD5[:]) {
		t.Fatalf("Attributes.Md5 = %x, want %x", e.Attributes.Md5, wantMD5)
	}
	if got := string(e.Extended[s3_constants.ExtETagKey]); got != wantHex {
		t.Fatalf("ExtETagKey = %q, want %q", got, wantHex)
	}
	if len(plain) > 0 {
		if len(e.Chunks) == 0 {
			t.Fatal("non-empty encrypted entry has no chunks")
		}
		for _, c := range e.Chunks {
			if c.IsChunkManifest {
				continue
			}
			if c.GetSseType() != filer_pb.SSEType_SSE_S3 || len(c.GetSseMetadata()) == 0 {
				t.Fatalf("chunk %s missing per-chunk SSE-S3 metadata", c.GetFileIdString())
			}
			if expectCipher && len(c.CipherKey) == 0 {
				t.Fatalf("chunk %s missing CipherKey with -encryptVolumeData", c.GetFileIdString())
			}
			raw := vol.Stored(c.GetFileIdString())
			if len(raw) >= 16 && bytes.Contains(plain, raw[:16]) {
				t.Fatalf("chunk %s holds plaintext on volume", c.GetFileIdString())
			}
		}
	}
}

func TestWebDavSSES3Writes(t *testing.T) {
	ssetest.UseKEK(t)

	for _, cipher := range []bool{false, true} {
		t.Run(fmt.Sprintf("cipher=%v", cipher), func(t *testing.T) {
			df, vol := newDavWriteFiler(t, map[string]*filer_pb.Entry{
				"/buckets/enc": ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
			})
			h, _ := newDavWriteServer(t, df, WebDavOption{
				SSE:         true,
				Cipher:      cipher,
				BucketsPath: "/buckets",
			}, 100)

			// 1. New 0-byte PUT (Write is never called).
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/buckets/enc/empty-new", bytes.NewReader(nil)))
			if rec.Code != http.StatusCreated {
				t.Fatalf("new 0-byte PUT = %d, want 201", rec.Code)
			}
			assertEntrySSES3(t, vol, df.entry("/buckets/enc/empty-new"), nil, cipher)

			// 2. Non-empty PUT with odd write sizes (17, 100, 1027) forcing non-16-byte-aligned flushes.
			oddPlain := ssetest.Random(t, 2503)
			req := httptest.NewRequest(http.MethodPut, "http://x/buckets/enc/odd.bin", &oddChunkReader{
				data:  oddPlain,
				sizes: []int{17, 100, 1027},
			})
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("odd PUT = %d, want 201", rec.Code)
			}
			entry := df.entry("/buckets/enc/odd.bin")
			if len(entry.Chunks) < 3 {
				t.Fatalf("expected multi-chunk upload, got %d chunks", len(entry.Chunks))
			}
			assertEntrySSES3(t, vol, entry, oddPlain, cipher)
			// Read back whole and range via WebDAV GET.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://x/buckets/enc/odd.bin", nil))
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), oddPlain) {
				t.Fatalf("GET odd.bin = %d (%d bytes), plaintext match=%v", rec.Code, rec.Body.Len(), bytes.Equal(rec.Body.Bytes(), oddPlain))
			}
			rangeReq := httptest.NewRequest(http.MethodGet, "http://x/buckets/enc/odd.bin", nil)
			rangeReq.Header.Set("Range", "bytes=19-1205")
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, rangeReq)
			if rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), oddPlain[19:1206]) {
				t.Fatalf("Range GET odd.bin = %d (%d bytes)", rec.Code, rec.Body.Len())
			}

			// 3. Replacing 0-byte PUT over existing non-empty file.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/buckets/enc/odd.bin", bytes.NewReader(nil)))
			if rec.Code != http.StatusNoContent {
				t.Fatalf("replacing 0-byte PUT = %d, want 204", rec.Code)
			}
			assertEntrySSES3(t, vol, df.entry("/buckets/enc/odd.bin"), nil, cipher)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://x/buckets/enc/odd.bin", nil))
			if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
				t.Fatalf("GET replaced empty = %d (%d bytes)", rec.Code, rec.Body.Len())
			}
		})
	}
}

func TestWebDavSSES3WriteManifestized(t *testing.T) {
	ssetest.UseKEK(t)
	df, vol := newDavWriteFiler(t, map[string]*filer_pb.Entry{
		"/buckets/enc": ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
	})
	// 37-byte chunks with > SmallChunkManifestBatch (256) chunks triggers MaybeManifestize.
	h, _ := newDavWriteServer(t, df, WebDavOption{
		SSE:         true,
		BucketsPath: "/buckets",
	}, 37)

	plain := ssetest.Random(t, 37*270+13)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/buckets/enc/manifest.bin", &oddChunkReader{
		data:  plain,
		sizes: []int{19, 23, 31},
	}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("manifest PUT = %d, want 201", rec.Code)
	}
	entry := df.entry("/buckets/enc/manifest.bin")
	if !filer.HasChunkManifest(entry.GetChunks()) {
		t.Fatalf("expected manifestized chunks, got %d flat chunks", len(entry.GetChunks()))
	}
	assertEntrySSES3(t, vol, entry, plain, false)

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://x/buckets/enc/manifest.bin", nil))
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), plain) {
		t.Fatalf("GET manifest.bin = %d (%d bytes), equal=%v", rec.Code, rec.Body.Len(), bytes.Equal(rec.Body.Bytes(), plain))
	}
}

func TestWebDavSSES3WriteWithFilerRootPath(t *testing.T) {
	ssetest.UseKEK(t)
	df, vol := newDavWriteFiler(t, map[string]*filer_pb.Entry{
		"/buckets/enc": ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
		"/buckets/kms": ssetest.BucketEntry(t, "kms", s3_constants.SSEAlgorithmKMS),
	})

	// FilerRootPath = "/buckets"
	h, _ := newDavWriteServer(t, df, WebDavOption{
		SSE:           true,
		FilerRootPath: "/buckets",
		BucketsPath:   "/buckets",
	}, 100)
	plain := []byte("under filer root path")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/enc/a.txt", bytes.NewReader(plain)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT /enc/a.txt = %d, want 201", rec.Code)
	}
	assertEntrySSES3(t, vol, df.entry("/buckets/enc/a.txt"), plain, false)

	// KMS bucket under FilerRootPath must fail closed with 403 and zero mutations.
	c0, u0, d0 := df.mutationCounts()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/kms/refused.txt", bytes.NewReader(plain)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("PUT /kms/refused.txt = %d, want 403", rec.Code)
	}
	c1, u1, d1 := df.mutationCounts()
	if c1 != c0 || u1 != u0 || d1 != d0 {
		t.Fatalf("refused PUT mutated filer: creates=%d updates=%d deletes=%d", c1-c0, u1-u0, d1-d0)
	}

	// FilerRootPath = "/buckets/enc" (bucket itself is the WebDAV root).
	h2, _ := newDavWriteServer(t, df, WebDavOption{
		SSE:           true,
		FilerRootPath: "/buckets/enc",
		BucketsPath:   "/buckets",
	}, 100)
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/root-file.txt", bytes.NewReader(plain)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT /root-file.txt = %d, want 201", rec.Code)
	}
	assertEntrySSES3(t, vol, df.entry("/buckets/enc/root-file.txt"), plain, false)
}

func TestWebDavSSES3Copy(t *testing.T) {
	ssetest.UseKEK(t)
	df, vol := newDavWriteFiler(t, map[string]*filer_pb.Entry{
		"/buckets/enc1":      ssetest.BucketEntry(t, "enc1", s3_constants.SSEAlgorithmAES256),
		"/buckets/enc2":      ssetest.BucketEntry(t, "enc2", s3_constants.SSEAlgorithmAES256),
		"/buckets/plain":     ssetest.BucketEntry(t, "plain", ""),
		"/buckets/kms":       ssetest.BucketEntry(t, "kms", s3_constants.SSEAlgorithmKMS),
		"/buckets/plain/dir": {Name: "dir", IsDirectory: true, Attributes: &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)}},
		"/buckets/enc1/dir":  {Name: "dir", IsDirectory: true, Attributes: &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)}},
	})
	h, _ := newDavWriteServer(t, df, WebDavOption{
		SSE:         true,
		BucketsPath: "/buckets",
	}, 128)

	serve := func(method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://x"+target, body)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	plainData := ssetest.Random(t, 333)
	encData := ssetest.Random(t, 444)

	// Seed plain and encrypted files (both top-level and inside subdirs).
	if rec := serve(http.MethodPut, "/buckets/plain/p.bin", bytes.NewReader(plainData), nil); rec.Code != http.StatusCreated {
		t.Fatalf("seed plain = %d", rec.Code)
	}
	if rec := serve(http.MethodPut, "/buckets/plain/dir/p.bin", bytes.NewReader(plainData), nil); rec.Code != http.StatusCreated {
		t.Fatalf("seed plain/dir = %d", rec.Code)
	}
	if rec := serve(http.MethodPut, "/buckets/enc1/e.bin", bytes.NewReader(encData), nil); rec.Code != http.StatusCreated {
		t.Fatalf("seed enc1 = %d", rec.Code)
	}
	if rec := serve(http.MethodPut, "/buckets/enc1/dir/e.bin", bytes.NewReader(encData), nil); rec.Code != http.StatusCreated {
		t.Fatalf("seed enc1/dir = %d", rec.Code)
	}

	// 1. encrypted -> encrypted (must re-encrypt with a fresh DEK/IV).
	if rec := serve("COPY", "/buckets/enc1/e.bin", nil, map[string]string{"Destination": "http://x/buckets/enc2/e-copy.bin"}); rec.Code != http.StatusCreated {
		t.Fatalf("COPY enc->enc = %d, want 201", rec.Code)
	}
	srcEntry := df.entry("/buckets/enc1/e.bin")
	dstEntry := df.entry("/buckets/enc2/e-copy.bin")
	assertEntrySSES3(t, vol, dstEntry, encData, false)
	if bytes.Equal(srcEntry.Extended[s3_constants.SeaweedFSSSES3Key], dstEntry.Extended[s3_constants.SeaweedFSSSES3Key]) {
		t.Fatal("COPY enc->enc reused source key metadata instead of re-encrypting")
	}
	if rec := serve(http.MethodGet, "/buckets/enc2/e-copy.bin", nil, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), encData) {
		t.Fatalf("GET copied enc->enc = %d, equal=%v", rec.Code, bytes.Equal(rec.Body.Bytes(), encData))
	}

	// 2. plain -> encrypted.
	if rec := serve("COPY", "/buckets/plain/p.bin", nil, map[string]string{"Destination": "http://x/buckets/enc2/p-enc.bin"}); rec.Code != http.StatusCreated {
		t.Fatalf("COPY plain->enc = %d, want 201", rec.Code)
	}
	assertEntrySSES3(t, vol, df.entry("/buckets/enc2/p-enc.bin"), plainData, false)
	if rec := serve(http.MethodGet, "/buckets/enc2/p-enc.bin", nil, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), plainData) {
		t.Fatalf("GET copied plain->enc = %d, equal=%v", rec.Code, bytes.Equal(rec.Body.Bytes(), plainData))
	}

	// 3. encrypted -> plain.
	if rec := serve("COPY", "/buckets/enc1/e.bin", nil, map[string]string{"Destination": "http://x/buckets/plain/e-plain.bin"}); rec.Code != http.StatusCreated {
		t.Fatalf("COPY enc->plain = %d, want 201", rec.Code)
	}
	if e := df.entry("/buckets/plain/e-plain.bin"); e.SSEType() != filer_pb.SSEType_NONE {
		t.Fatalf("COPY enc->plain unexpectedly encrypted: %v", e.SSEType())
	}
	if rec := serve(http.MethodGet, "/buckets/plain/e-plain.bin", nil, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), encData) {
		t.Fatalf("GET copied enc->plain = %d, equal=%v", rec.Code, bytes.Equal(rec.Body.Bytes(), encData))
	}

	// 4. Collection COPY: encrypted dir -> encrypted bucket, plain dir -> encrypted bucket.
	if rec := serve("COPY", "/buckets/enc1/dir", nil, map[string]string{"Destination": "http://x/buckets/enc2/dir-copy"}); rec.Code != http.StatusCreated {
		t.Fatalf("COPY collection enc->enc = %d, want 201", rec.Code)
	}
	assertEntrySSES3(t, vol, df.entry("/buckets/enc2/dir-copy/e.bin"), encData, false)
	if rec := serve(http.MethodGet, "/buckets/enc2/dir-copy/e.bin", nil, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), encData) {
		t.Fatalf("GET collection copied enc->enc = %d, equal=%v", rec.Code, bytes.Equal(rec.Body.Bytes(), encData))
	}

	if rec := serve("COPY", "/buckets/plain/dir", nil, map[string]string{"Destination": "http://x/buckets/enc2/plain-dir-copy"}); rec.Code != http.StatusCreated {
		t.Fatalf("COPY collection plain->enc = %d, want 201", rec.Code)
	}
	assertEntrySSES3(t, vol, df.entry("/buckets/enc2/plain-dir-copy/p.bin"), plainData, false)

	// 5. COPY into unconfigured (aws:kms) destination: single file AND collection must fail closed with 403 and ZERO mutations.
	df.mu.Lock()
	df.entries["/buckets/kms/keep.txt"] = &filer_pb.Entry{Name: "keep.txt", Content: []byte("KEEP"), Attributes: &filer_pb.FuseAttributes{FileSize: 4, FileMode: 0o644}}
	df.mu.Unlock()
	c0, u0, d0 := df.mutationCounts()
	for _, tc := range []struct{ src, dst string }{
		{"/buckets/enc1/e.bin", "/buckets/kms/e.bin"},
		{"/buckets/enc1/e.bin", "/buckets/kms/keep.txt"},
		{"/buckets/plain/p.bin", "/buckets/kms/p.bin"},
		{"/buckets/enc1/dir", "/buckets/kms/dir-copy"},
		{"/buckets/enc1/dir", "/buckets/kms"},
	} {
		if rec := serve("COPY", tc.src, nil, map[string]string{"Destination": "http://x" + tc.dst}); rec.Code != http.StatusForbidden {
			t.Errorf("COPY %s -> %s = %d, want 403", tc.src, tc.dst, rec.Code)
		}
	}
	c1, u1, d1 := df.mutationCounts()
	if c1 != c0 || u1 != u0 || d1 != d0 {
		t.Fatalf("refused COPY mutated filer: creates=%d updates=%d deletes=%d", c1-c0, u1-u0, d1-d0)
	}
	if keep := df.entry("/buckets/kms/keep.txt"); keep == nil || string(keep.Content) != "KEEP" {
		t.Fatalf("refused COPY modified existing destination: %v", keep)
	}
}

func TestWebDavSSES3WriteFailClosed(t *testing.T) {
	cases := []struct {
		name      string
		sse       bool
		configure bool
		bucket    func(t *testing.T) *filer_pb.Entry
	}{
		{
			name:      "AES256 bucket without -sse",
			sse:       false,
			configure: true,
			bucket: func(t *testing.T) *filer_pb.Entry {
				return ssetest.BucketEntry(t, "target", s3_constants.SSEAlgorithmAES256)
			},
		},
		{
			name:      "AES256 bucket with -sse but no KEK",
			sse:       true,
			configure: false,
			bucket: func(t *testing.T) *filer_pb.Entry {
				return ssetest.BucketEntry(t, "target", s3_constants.SSEAlgorithmAES256)
			},
		},
		{
			name:      "aws:kms bucket with -sse",
			sse:       true,
			configure: true,
			bucket: func(t *testing.T) *filer_pb.Entry {
				return ssetest.BucketEntry(t, "target", s3_constants.SSEAlgorithmKMS)
			},
		},
		{
			name:      "corrupt bucket metadata with -sse",
			sse:       true,
			configure: true,
			bucket: func(t *testing.T) *filer_pb.Entry {
				return &filer_pb.Entry{
					Name:        "target",
					IsDirectory: true,
					Content:     []byte{0xff, 0xff, 0xff},
					Attributes:  &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			km := s3_sse.GetSSES3KeyManager()
			var prev []byte
			if tc.configure {
				prev = km.SetSuperKeyForTest(ssetest.Random(t, 32))
			} else {
				prev = km.SetSuperKeyForTest(nil)
			}
			t.Cleanup(func() { km.SetSuperKeyForTest(prev) })

			existing := &filer_pb.Entry{
				Name:       "existing.txt",
				Content:    []byte("ORIGINAL"),
				Attributes: &filer_pb.FuseAttributes{FileSize: 8, FileMode: 0o644},
			}
			df, _ := newDavWriteFiler(t, map[string]*filer_pb.Entry{
				"/buckets/target":              tc.bucket(t),
				"/buckets/target/existing.txt": existing,
				"/buckets/plain":               ssetest.BucketEntry(t, "plain", ""),
				"/buckets/plain/src.txt":       {Name: "src.txt", Content: []byte("SRC"), Attributes: &filer_pb.FuseAttributes{FileSize: 3, FileMode: 0o644}},
			})
			h, _ := newDavWriteServer(t, df, WebDavOption{
				SSE:         tc.sse,
				BucketsPath: "/buckets",
			}, 128)

			// New PUT must fail closed with 403.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/buckets/target/new.txt", strings.NewReader("hello")))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("new PUT = %d, want 403", rec.Code)
			}
			// Overwriting PUT must fail closed with 403.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/buckets/target/existing.txt", strings.NewReader("overwrite")))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("overwrite PUT = %d, want 403", rec.Code)
			}
			// COPY into target bucket must fail closed with 403.
			copyReq := httptest.NewRequest("COPY", "http://x/buckets/plain/src.txt", nil)
			copyReq.Header.Set("Destination", "http://x/buckets/target/existing.txt")
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, copyReq)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("COPY = %d, want 403", rec.Code)
			}

			// Verify ZERO filer mutations and existing file untouched.
			c, u, d := df.mutationCounts()
			if c != 0 || u != 0 || d != 0 {
				t.Fatalf("refused operations mutated filer: creates=%d updates=%d deletes=%d", c, u, d)
			}
			if df.entry("/buckets/target/new.txt") != nil {
				t.Fatal("refused PUT created new.txt")
			}
			if got := df.entry("/buckets/target/existing.txt"); got == nil || string(got.Content) != "ORIGINAL" {
				t.Fatalf("refused operations modified existing.txt: %v", got)
			}
		})
	}
}
