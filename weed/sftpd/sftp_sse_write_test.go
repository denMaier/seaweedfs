package sftpd

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/pb"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse/ssetest"
	"github.com/seaweedfs/seaweedfs/weed/sftpd/user"
	"github.com/seaweedfs/seaweedfs/weed/storage/needle"
)

type sftpWriteFiler struct {
	*lockTestFiler
	vol     *ssetest.Volume
	nextID  atomic.Uint64
	creates atomic.Int32
}

func (f *sftpWriteFiler) AssignVolume(_ context.Context, _ *filer_pb.AssignVolumeRequest) (*filer_pb.AssignVolumeResponse, error) {
	id := f.nextID.Add(1)
	return &filer_pb.AssignVolumeResponse{
		FileId:   needle.NewFileId(3, id, 0x12345678).String(),
		Location: &filer_pb.Location{Url: f.vol.Addr(), PublicUrl: f.vol.Addr()},
		Count:    1,
	}, nil
}

func (f *sftpWriteFiler) CreateEntry(ctx context.Context, req *filer_pb.CreateEntryRequest) (*filer_pb.CreateEntryResponse, error) {
	f.creates.Add(1)
	return f.lockTestFiler.CreateEntry(ctx, req)
}

func (f *sftpWriteFiler) UpdateEntry(ctx context.Context, req *filer_pb.UpdateEntryRequest) (*filer_pb.UpdateEntryResponse, error) {
	resp, err := f.lockTestFiler.UpdateEntry(ctx, req)
	if err == nil {
		f.mu.Lock()
		f.entries[path.Join(req.Directory, req.Entry.Name)] = proto.Clone(req.Entry).(*filer_pb.Entry)
		f.mu.Unlock()
	}
	return resp, err
}

type sftpSSEWriteHarness struct {
	fs         *SftpServer
	fake       *sftpWriteFiler
	vol        *ssetest.Volume
	client     *sftp.Client
	drop       func()
	httpMu     sync.Mutex
	httpBodies []string
}

func newSftpSSEWriteHarness(t *testing.T, entries map[string]*filer_pb.Entry, sse, cipher bool, chunkSizeBytes int) *sftpSSEWriteHarness {
	t.Helper()
	vol := ssetest.NewVolume(t)
	if _, ok := entries["/etc/seaweedfs/filer.conf"]; !ok {
		entries["/etc/seaweedfs/filer.conf"] = &filer_pb.Entry{Name: "filer.conf", Content: []byte(lockTestFilerConf), Attributes: &filer_pb.FuseAttributes{}}
	}
	for _, entry := range entries {
		if entry.Attributes == nil {
			entry.Attributes = &filer_pb.FuseAttributes{FileMode: 0o644, Uid: 1000}
		}
	}
	fake := &sftpWriteFiler{
		lockTestFiler: &lockTestFiler{entries: entries, volume: vol.Addr()},
		vol:           vol,
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	filer_pb.RegisterSeaweedFilerServer(grpcServer, fake)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)
	_, grpcPort, _ := net.SplitHostPort(lis.Addr().String())

	h := &sftpSSEWriteHarness{fake: fake, vol: vol}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		h.httpMu.Lock()
		h.httpBodies = append(h.httpBodies, string(body))
		h.httpMu.Unlock()
		fake.mu.Lock()
		fake.entries[r.URL.Path] = &filer_pb.Entry{
			Name:       path.Base(r.URL.Path),
			Content:    body,
			Attributes: &filer_pb.FuseAttributes{FileMode: 0o644, FileSize: uint64(len(body))},
		}
		fake.mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(ts.Close)

	filerAddr := pb.ServerAddress(strings.TrimPrefix(ts.URL, "http://") + "." + grpcPort)
	dialOpt := grpc.WithTransportCredentials(insecure.NewCredentials())
	fs := &SftpServer{
		filerAddr:      filerAddr,
		grpcDialOption: dialOpt,
		bucketsDir:     "/buckets",
		sseEnabled:     sse,
		cipher:         cipher,
		chunkSizeBytes: chunkSizeBytes,
		downloads:      newDownloads(&SFTPServiceOptions{Filer: filerAddr, GrpcDialOption: dialOpt}),
		user: &user.User{
			Username:    "alice",
			HomeDir:     "/buckets",
			Uid:         1000,
			Gid:         1000,
			Permissions: map[string][]string{"/buckets": {PermAll}},
		},
	}
	h.fs = fs
	h.client, h.drop = newDroppableTestClient(t, fs)
	return h
}

func (h *sftpSSEWriteHarness) entry(p string) *filer_pb.Entry {
	h.fake.mu.Lock()
	defer h.fake.mu.Unlock()
	if e := h.fake.entries[p]; e != nil {
		return proto.Clone(e).(*filer_pb.Entry)
	}
	return nil
}

func (h *sftpSSEWriteHarness) httpUploads() []string {
	h.httpMu.Lock()
	defer h.httpMu.Unlock()
	return append([]string(nil), h.httpBodies...)
}

func assertSftpEntrySSES3(t *testing.T, vol *ssetest.Volume, e *filer_pb.Entry, plain []byte, expectCipher bool) {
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
		t.Fatal("missing SeaweedFSSSES3Key metadata")
	}
	if len(e.Content) != 0 {
		t.Fatalf("encrypted entry stored %d inline bytes, want 0", len(e.Content))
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
				t.Fatalf("chunk %s missing SSE-S3 metadata", c.GetFileIdString())
			}
			if expectCipher && len(c.CipherKey) == 0 {
				t.Fatalf("chunk %s missing CipherKey", c.GetFileIdString())
			}
			raw := vol.Stored(c.GetFileIdString())
			if len(raw) >= 16 && bytes.Contains(plain, raw[:16]) {
				t.Fatalf("chunk %s holds plaintext on volume", c.GetFileIdString())
			}
		}
	}
}

func TestSftpSSES3Writes(t *testing.T) {
	ssetest.UseKEK(t)

	for _, cipher := range []bool{false, true} {
		t.Run(fmt.Sprintf("cipher=%v", cipher), func(t *testing.T) {
			// Bucket with BOTH AES256 default encryption and default Object Lock retention.
			encBucket := ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256)
			encBucket.Extended = map[string][]byte{
				s3_constants.ExtObjectLockEnabledKey:     []byte(s3_constants.ObjectLockEnabled),
				s3_constants.ExtObjectLockDefaultModeKey: []byte(s3_constants.RetentionModeGovernance),
				s3_constants.ExtObjectLockDefaultDaysKey: []byte("7"),
			}
			h := newSftpSSEWriteHarness(t, map[string]*filer_pb.Entry{
				"/buckets/enc":        encBucket,
				"/buckets/enc-nolock": ssetest.BucketEntry(t, "enc-nolock", s3_constants.SSEAlgorithmAES256),
			}, true, cipher, 127)

			// 1. Multi-chunk write with odd chunk size + default Object Lock retention.
			plain := ssetest.Random(t, 521)
			f, err := h.client.OpenFile("/enc/multi.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			if _, err := f.Write(plain); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := f.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			entry := h.entry("/buckets/enc/multi.bin")
			if len(entry.Chunks) < 4 {
				t.Fatalf("expected multi-chunk upload, got %d chunks", len(entry.Chunks))
			}
			assertSftpEntrySSES3(t, h.vol, entry, plain, cipher)
			if got := string(entry.Extended[s3_constants.ExtObjectLockModeKey]); got != s3_constants.RetentionModeGovernance {
				t.Fatalf("default retention mode = %q, want %s", got, s3_constants.RetentionModeGovernance)
			}
			if until, err := strconv.ParseInt(string(entry.Extended[s3_constants.ExtRetentionUntilDateKey]), 10, 64); err != nil || until <= time.Now().Unix() {
				t.Fatalf("default retention until = %q (%v), want future timestamp", entry.Extended[s3_constants.ExtRetentionUntilDateKey], err)
			}
			if got := h.httpUploads(); len(got) != 0 {
				t.Fatalf("encrypted write used plaintext HTTP PUT (%d uploads)", len(got))
			}

			// Read back via SFTP.
			rf, err := h.client.Open("/enc/multi.bin")
			if err != nil {
				t.Fatalf("reopen: %v", err)
			}
			got, err := io.ReadAll(rf)
			rf.Close()
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("read back = %d bytes (err=%v), equal=%v", len(got), err, bytes.Equal(got, plain))
			}

			// 2. 0-byte new file.
			ef, err := h.client.OpenFile("/enc-nolock/empty.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
			if err != nil {
				t.Fatalf("open empty: %v", err)
			}
			if err := ef.Close(); err != nil {
				t.Fatalf("close empty: %v", err)
			}
			assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc-nolock/empty.bin"), nil, cipher)

			// 3. O_EXCL create stamps valid 0-byte SSE-S3 placeholder immediately at open.
			exf, err := h.client.OpenFile("/enc-nolock/excl.bin", os.O_WRONLY|os.O_CREATE|os.O_EXCL)
			if err != nil {
				t.Fatalf("open O_EXCL: %v", err)
			}
			assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc-nolock/excl.bin"), nil, cipher)
			if _, err := exf.Write([]byte("excl-data")); err != nil {
				t.Fatalf("write O_EXCL: %v", err)
			}
			if err := exf.Close(); err != nil {
				t.Fatalf("close O_EXCL: %v", err)
			}
			assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc-nolock/excl.bin"), []byte("excl-data"), cipher)

			// 4. Overwrite non-empty file with 0 bytes.
			zf, err := h.client.OpenFile("/enc-nolock/excl.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
			if err != nil {
				t.Fatalf("open overwrite 0: %v", err)
			}
			if err := zf.Close(); err != nil {
				t.Fatalf("close overwrite 0: %v", err)
			}
			assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc-nolock/excl.bin"), nil, cipher)
		})
	}
}

func TestSftpSSES3WriteManifestized(t *testing.T) {
	ssetest.UseKEK(t)
	h := newSftpSSEWriteHarness(t, map[string]*filer_pb.Entry{
		"/buckets/enc": ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
	}, true, false, 37)

	plain := ssetest.Random(t, 37*270+11)
	f, err := h.client.OpenFile("/enc/manifest.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	entry := h.entry("/buckets/enc/manifest.bin")
	if !filer.HasChunkManifest(entry.GetChunks()) {
		t.Fatalf("expected manifestized chunks, got %d flat chunks", len(entry.GetChunks()))
	}
	assertSftpEntrySSES3(t, h.vol, entry, plain, false)

	rf, err := h.client.Open("/enc/manifest.bin")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rf)
	rf.Close()
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("read back manifestized = %d bytes (err=%v), equal=%v", len(got), err, bytes.Equal(got, plain))
	}
}

func TestSftpSSES3PartialEdits(t *testing.T) {
	ssetest.UseKEK(t)
	h := newSftpSSEWriteHarness(t, map[string]*filer_pb.Entry{
		"/buckets/enc":   ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
		"/buckets/plain": ssetest.BucketEntry(t, "plain", ""),
	}, true, false, 128)

	// 1. Partial edit (overwrite middle + append) inside an AES256 bucket.
	f, err := h.client.OpenFile("/enc/edit.txt", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("hello world")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	rwf, err := h.client.OpenFile("/enc/edit.txt", os.O_RDWR)
	if err != nil {
		t.Fatalf("open O_RDWR: %v", err)
	}
	if _, err := rwf.WriteAt([]byte("WORLD"), 6); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	if err := rwf.Close(); err != nil {
		t.Fatalf("close O_RDWR: %v", err)
	}
	assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc/edit.txt"), []byte("hello WORLD"), false)

	af, err := h.client.OpenFile("/enc/edit.txt", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatalf("open O_APPEND: %v", err)
	}
	if _, err := af.WriteAt([]byte("!!!"), int64(len("hello WORLD"))); err != nil {
		t.Fatalf("append write: %v", err)
	}
	if err := af.Close(); err != nil {
		t.Fatalf("close O_APPEND: %v", err)
	}
	assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc/edit.txt"), []byte("hello WORLD!!!"), false)

	// 2. Partial edit of an explicitly SSE-S3 encrypted file in a NON-default bucket:
	// MUST stay encrypted (never silently downgraded to plaintext).
	explicit := h.vol.SinglePart(t, []byte("secret-bytes"), 16, false)
	explicit.Name = "explicit.bin"
	h.fake.mu.Lock()
	h.fake.entries["/buckets/plain/explicit.bin"] = explicit
	h.fake.mu.Unlock()
	origKeyMeta := bytes.Clone(explicit.Extended[s3_constants.SeaweedFSSSES3Key])

	pf, err := h.client.OpenFile("/plain/explicit.bin", os.O_RDWR)
	if err != nil {
		t.Fatalf("open explicit SSE-S3 in plain bucket: %v", err)
	}
	if _, err := pf.WriteAt([]byte("BYTES"), 7); err != nil {
		t.Fatalf("WriteAt explicit: %v", err)
	}
	if err := pf.Close(); err != nil {
		t.Fatalf("close explicit: %v", err)
	}
	after := h.entry("/buckets/plain/explicit.bin")
	assertSftpEntrySSES3(t, h.vol, after, []byte("secret-BYTES"), false)
	if bytes.Equal(after.Extended[s3_constants.SeaweedFSSSES3Key], origKeyMeta) {
		t.Fatal("partial edit reused old SSE-S3 key metadata")
	}
	if got := h.httpUploads(); len(got) != 0 {
		t.Fatalf("partial edit of SSE-S3 object fell back to plaintext HTTP PUT: %q", got)
	}
}

func TestSftpSSES3DroppedUploadKeep(t *testing.T) {
	ssetest.UseKEK(t)
	h := newSftpSSEWriteHarness(t, map[string]*filer_pb.Entry{
		"/buckets/enc": ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
	}, true, false, 64)

	f, err := h.client.OpenFile("/enc/dropped.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("partial-prefix-kept-encrypted")
	if _, err := f.Write(prefix); err != nil {
		t.Fatal(err)
	}
	// Drop the connection before Close; server-side TransferError+Close keeps prefix.
	h.drop()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e := h.entry("/buckets/enc/dropped.bin"); e != nil {
			assertSftpEntrySSES3(t, h.vol, e, prefix, false)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("dropped upload did not persist encrypted prefix")
}

func TestSftpSSES3TruncateInEncryptedBucket(t *testing.T) {
	ssetest.UseKEK(t)
	h := newSftpSSEWriteHarness(t, map[string]*filer_pb.Entry{
		"/buckets/enc": ssetest.BucketEntry(t, "enc", s3_constants.SSEAlgorithmAES256),
	}, true, false, 64)

	f, err := h.client.OpenFile("/enc/trunc.bin", os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Non-zero truncate on an SSE-S3 entry stays refused.
	if err := h.client.Truncate("/enc/trunc.bin", 3); !isOpUnsupported(err) {
		t.Fatalf("Truncate(3) = %v, want OP_UNSUPPORTED", err)
	}
	// Truncate to 0 in an AES256 bucket must stamp valid 0-byte SSE-S3 markers
	// (never strip SSE markers to plaintext).
	if err := h.client.Truncate("/enc/trunc.bin", 0); err != nil {
		t.Fatalf("Truncate(0) in AES256 bucket with -sse: %v", err)
	}
	assertSftpEntrySSES3(t, h.vol, h.entry("/buckets/enc/trunc.bin"), nil, false)
	// Metadata-only chmod stays allowed.
	if err := h.client.Chmod("/enc/trunc.bin", 0o600); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if mode := os.FileMode(h.entry("/buckets/enc/trunc.bin").Attributes.FileMode).Perm(); mode != 0o600 {
		t.Fatalf("mode = %o, want 0600", mode)
	}
}

func TestSftpSSES3WriteFailClosed(t *testing.T) {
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

			h := newSftpSSEWriteHarness(t, map[string]*filer_pb.Entry{
				"/buckets/target":              tc.bucket(t),
				"/buckets/target/existing.txt": {Name: "existing.txt", Content: []byte("ORIGINAL"), Attributes: &filer_pb.FuseAttributes{FileSize: 8, FileMode: 0o644}},
			}, tc.sse, false, 64)

			// Create, overwrite, O_EXCL, O_RDWR must all fail closed.
			for _, op := range []struct {
				name  string
				path  string
				flags int
			}{
				{"create", "/target/new.txt", os.O_WRONLY | os.O_CREATE | os.O_TRUNC},
				{"overwrite", "/target/existing.txt", os.O_WRONLY | os.O_CREATE | os.O_TRUNC},
				{"O_EXCL", "/target/excl.txt", os.O_WRONLY | os.O_CREATE | os.O_EXCL},
				{"O_RDWR", "/target/existing.txt", os.O_RDWR},
			} {
				if f, err := h.client.OpenFile(op.path, op.flags); err == nil {
					_ = f.Close()
					t.Errorf("%s succeeded, want refusal", op.name)
				} else if !isOpUnsupported(err) {
					t.Errorf("%s err = %v, want OP_UNSUPPORTED", op.name, err)
				}
			}

			// Setstat size changes (both 0 and non-zero) must fail closed.
			for _, size := range []int64{0, 3, 16} {
				if err := h.client.Truncate("/target/existing.txt", size); !isOpUnsupported(err) {
					t.Errorf("Truncate(%d) = %v, want OP_UNSUPPORTED", size, err)
				}
			}

			// Verify ZERO mutations.
			if got := h.fake.creates.Load(); got != 0 {
				t.Fatalf("refused writes called CreateEntry %d times", got)
			}
			h.fake.mu.Lock()
			updates := h.fake.updates
			h.fake.mu.Unlock()
			if updates != 0 {
				t.Fatalf("refused writes called UpdateEntry %d times", updates)
			}
			if got := h.httpUploads(); len(got) != 0 {
				t.Fatalf("refused writes performed %d HTTP PUT uploads", len(got))
			}
			if h.entry("/buckets/target/new.txt") != nil || h.entry("/buckets/target/excl.txt") != nil {
				t.Fatal("refused writes created entries")
			}
			if existing := h.entry("/buckets/target/existing.txt"); existing == nil || string(existing.Content) != "ORIGINAL" {
				t.Fatalf("refused writes modified existing.txt: %v", existing)
			}
		})
	}
}
