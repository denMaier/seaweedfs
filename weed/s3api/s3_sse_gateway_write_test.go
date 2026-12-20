package s3api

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
	"sync"
	"testing"

	"github.com/gorilla/mux"
	"github.com/pkg/sftp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse/ssetest"
	weed_server "github.com/seaweedfs/seaweedfs/weed/server"
	"github.com/seaweedfs/seaweedfs/weed/sftpd"
	"github.com/seaweedfs/seaweedfs/weed/sftpd/user"
	"github.com/seaweedfs/seaweedfs/weed/util/chunk_cache"
)

// gatewayWriteFiler extends sseS3RoundTripFiler with the filer RPCs WebDAV and
// SFTP writes use, storing every committed entry for S3 GET/HEAD verification.
type gatewayWriteFiler struct {
	*sseS3RoundTripFiler
}

func (f *gatewayWriteFiler) CreateEntry(_ context.Context, req *filer_pb.CreateEntryRequest) (*filer_pb.CreateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	full := path.Join(req.Directory, req.Entry.Name)
	old := f.entries[full]
	if old != nil && req.OExcl {
		return &filer_pb.CreateEntryResponse{Error: "exists", ErrorCode: filer_pb.FilerError_ENTRY_ALREADY_EXISTS}, nil
	}
	stored := proto.Clone(req.Entry).(*filer_pb.Entry)
	f.revision++
	stored.CommitTsNs = 1<<50 + f.revision
	f.entries[full] = stored
	return &filer_pb.CreateEntryResponse{
		LogTsNs: stored.CommitTsNs,
		MetadataEvent: &filer_pb.SubscribeMetadataResponse{
			Directory: req.Directory,
			EventNotification: &filer_pb.EventNotification{
				OldEntry: old,
				NewEntry: proto.Clone(stored).(*filer_pb.Entry),
			},
		},
	}, nil
}

func (f *gatewayWriteFiler) UpdateEntry(_ context.Context, req *filer_pb.UpdateEntryRequest) (*filer_pb.UpdateEntryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	full := path.Join(req.Directory, req.Entry.Name)
	stored := proto.Clone(req.Entry).(*filer_pb.Entry)
	f.revision++
	stored.CommitTsNs = 1<<50 + f.revision
	f.entries[full] = stored
	return &filer_pb.UpdateEntryResponse{}, nil
}

type pipeRWC struct {
	io.Reader
	io.Writer
	closeFn func() error
}

func (p pipeRWC) Close() error { return p.closeFn() }

type oddReader struct {
	data  []byte
	sizes []int
	idx   int
	mu    sync.Mutex
}

func (r *oddReader) Read(p []byte) (int, error) {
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

func assertS3ReadsEncryptedObject(t *testing.T, s3a *S3ApiServer, vol *sseS3RoundTripVolume, fake *gatewayWriteFiler, bucket, object string, want []byte, expectCipher bool) {
	t.Helper()
	entry := fake.entry("/buckets/" + bucket + "/" + object)
	if entry == nil {
		t.Fatalf("missing entry /buckets/%s/%s", bucket, object)
	}
	if entry.SSEType() != filer_pb.SSEType_SSE_S3 {
		t.Fatalf("entry SSEType = %v, want SSE_S3", entry.SSEType())
	}
	if len(entry.Content) != 0 {
		t.Fatalf("entry stored %d inline bytes, want chunks only", len(entry.Content))
	}
	for _, c := range entry.GetChunks() {
		if c.IsChunkManifest {
			continue
		}
		if expectCipher && len(c.CipherKey) == 0 {
			t.Fatalf("chunk %s missing CipherKey", c.GetFileIdString())
		}
		stored := vol.stored(c.GetFileIdString())
		if len(stored) >= 32 && bytes.Contains(want, stored[:32]) {
			t.Fatalf("volume chunk %s holds plaintext", c.GetFileIdString())
		}
	}

	wantSum := md5.Sum(want)
	wantETag := `"` + hex.EncodeToString(wantSum[:]) + `"`

	// S3 ListObjects ETag helper (getObjectETag)
	if got := s3a.getObjectETag(entry); got != wantETag {
		t.Fatalf("S3 getObjectETag = %q, want %q", got, wantETag)
	}

	// S3 HEAD
	headReq := httptest.NewRequest(http.MethodHead, "/"+bucket+"/"+object, nil)
	headReq = mux.SetURLVars(headReq, map[string]string{"bucket": bucket, "object": object})
	headRec := httptest.NewRecorder()
	s3a.HeadObjectHandler(headRec, headReq)
	if headRec.Code != http.StatusOK {
		t.Fatalf("S3 HEAD %s/%s = %d, want 200", bucket, object, headRec.Code)
	}
	if got := headRec.Header().Get(s3_constants.AmzServerSideEncryption); got != s3_constants.SSEAlgorithmAES256 {
		t.Fatalf("S3 HEAD %s = %q, want %q", s3_constants.AmzServerSideEncryption, got, s3_constants.SSEAlgorithmAES256)
	}
	if got := responseETag(headRec.Header()); got != wantETag {
		t.Fatalf("S3 HEAD ETag = %q, want %q", got, wantETag)
	}

	// S3 full GET
	getReq := httptest.NewRequest(http.MethodGet, "/"+bucket+"/"+object, nil)
	getReq = mux.SetURLVars(getReq, map[string]string{"bucket": bucket, "object": object})
	getRec := httptest.NewRecorder()
	s3a.GetObjectHandler(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("S3 GET %s/%s = %d (%s), want 200", bucket, object, getRec.Code, getRec.Body.String())
	}
	if got := getRec.Header().Get(s3_constants.AmzServerSideEncryption); got != s3_constants.SSEAlgorithmAES256 {
		t.Fatalf("S3 GET %s = %q, want %q", s3_constants.AmzServerSideEncryption, got, s3_constants.SSEAlgorithmAES256)
	}
	if got := responseETag(getRec.Header()); got != wantETag {
		t.Fatalf("S3 GET ETag = %q, want %q", got, wantETag)
	}
	if !bytes.Equal(getRec.Body.Bytes(), want) {
		t.Fatalf("S3 GET body len=%d, want len=%d (plaintext mismatch)", getRec.Body.Len(), len(want))
	}

	// S3 Range GETs across chunk & AES-block boundaries
	for _, rg := range [][2]int{{0, 0}, {1, 31}, {(1 << 20) - 19, (1 << 20) + 37}, {len(want) - 17, len(want) - 1}} {
		if rg[0] < 0 || rg[0] > rg[1] || rg[1] >= len(want) {
			continue
		}
		rReq := httptest.NewRequest(http.MethodGet, "/"+bucket+"/"+object, nil)
		rReq = mux.SetURLVars(rReq, map[string]string{"bucket": bucket, "object": object})
		rReq.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", rg[0], rg[1]))
		rRec := httptest.NewRecorder()
		s3a.GetObjectHandler(rRec, rReq)
		if rRec.Code != http.StatusPartialContent || !bytes.Equal(rRec.Body.Bytes(), want[rg[0]:rg[1]+1]) {
			t.Fatalf("S3 Range GET %v = %d (%d bytes), plaintext match=%v", rg, rRec.Code, rRec.Body.Len(), bytes.Equal(rRec.Body.Bytes(), want[rg[0]:rg[1]+1]))
		}
		if got := rRec.Header().Get(s3_constants.AmzServerSideEncryption); got != s3_constants.SSEAlgorithmAES256 {
			t.Fatalf("S3 Range GET SSE header = %q, want AES256", got)
		}
	}
}

// Objects written by WebDAV and SFTP into an AES256 default-encrypted bucket
// must read back through real S3 GET and HEAD with x-amz-server-side-encryption:
// AES256, ETag equal to the plaintext MD5, and ciphertext on the volume server.
func TestGatewaySSES3WritesReadBackThroughS3(t *testing.T) {
	useSSES3KeyManagerForTest(t, testSuperKey(29))

	for _, cipher := range []bool{false, true} {
		t.Run(fmt.Sprintf("cipher=%v", cipher), func(t *testing.T) {
			vol := startPlainVolume(t)
			fake := &gatewayWriteFiler{sseS3RoundTripFiler: newSSES3RoundTripFiler(vol, "")}
			fake.seed("/", &filer_pb.Entry{Name: "", IsDirectory: true, Attributes: &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)}})
			fake.seed("/buckets", &filer_pb.Entry{Name: "buckets", IsDirectory: true, Attributes: &filer_pb.FuseAttributes{FileMode: uint32(os.ModeDir | 0755)}})
			fake.seed("/buckets/b", ssetest.BucketEntry(t, "b", s3_constants.SSEAlgorithmAES256))

			filerAddr := startFakeFiler(t, fake)
			s3a := newPutTestServer(t, filerAddr)
			s3a.option.MaxMB = 1
			s3a.readerCache = filer.NewReaderCache(8, (*chunk_cache.TieredChunkCache)(nil), s3a.filerClient.GetLookupFileIdFunction(), s3a.filerClient)

			dialOpt := grpc.WithTransportCredentials(insecure.NewCredentials())

			// --- WebDAV writes ---
			ws, err := weed_server.NewWebDavServer(&weed_server.WebDavOption{
				Filer:          filerAddr,
				BucketsPath:    "/buckets",
				GrpcDialOption: dialOpt,
				CacheDir:       t.TempDir(),
				MaxMB:          1,
				Cipher:         cipher,
				SSE:            true,
			})
			if err != nil {
				t.Fatal(err)
			}

			for _, tc := range []struct {
				name  string
				size  int
				sizes []int
			}{
				{"dav-empty", 0, []int{17}},
				{"dav-small", 113, []int{17, 100}},
				// > 1 MiB with odd write sizes so BufferedWriteCloser flushes on non-16-byte offsets
				{"dav-multi-odd", (1 << 20) + 54321, []int{1027, 4099, 17333}},
			} {
				plain := make([]byte, tc.size)
				for i := range plain {
					plain[i] = byte(i*13 + i/197 + 1)
				}
				rec := httptest.NewRecorder()
				ws.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://x/buckets/b/"+tc.name, &oddReader{data: plain, sizes: tc.sizes}))
				if rec.Code != http.StatusCreated {
					t.Fatalf("WebDAV PUT %s = %d (%s), want 201", tc.name, rec.Code, rec.Body.String())
				}
				assertS3ReadsEncryptedObject(t, s3a, vol, fake, "b", tc.name, plain, cipher)
			}

			// --- SFTP writes via real ServeStdio + pkg/sftp client ---
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			u := &user.User{
				Username:    "alice",
				HomeDir:     "/buckets",
				Uid:         1000,
				Gid:         1000,
				Permissions: map[string][]string{"/buckets": {sftpd.PermAll}},
			}
			serveDone := make(chan error, 1)
			go func() {
				serveDone <- sftpd.ServeStdio(&sftpd.SFTPServiceOptions{
					Filer:          filerAddr,
					GrpcDialOption: dialOpt,
					BucketsDir:     "/buckets",
					Cipher:         cipher,
					MaxMB:          1,
					SSE:            true,
				}, u, pipeRWC{
					Reader: c2sR,
					Writer: s2cW,
					closeFn: func() error {
						_ = c2sR.Close()
						return s2cW.Close()
					},
				})
			}()
			client, err := sftp.NewClientPipe(s2cR, c2sW)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = client.Close()
				_ = c2sW.Close()
				_ = s2cR.Close()
				<-serveDone
			})

			for _, tc := range []struct {
				name string
				size int
			}{
				{"sftp-empty", 0},
				{"sftp-small", 257},
				{"sftp-multi", (1 << 20) + 65432},
			} {
				plain := make([]byte, tc.size)
				for i := range plain {
					plain[i] = byte(i*17 + i/211 + 3)
				}
				f, err := client.OpenFile("/b/"+tc.name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
				if err != nil {
					t.Fatalf("SFTP open %s: %v", tc.name, err)
				}
				if len(plain) > 0 {
					if _, err := f.Write(plain); err != nil {
						t.Fatalf("SFTP write %s: %v", tc.name, err)
					}
				}
				if err := f.Close(); err != nil {
					t.Fatalf("SFTP close %s: %v", tc.name, err)
				}
				assertS3ReadsEncryptedObject(t, s3a, vol, fake, "b", tc.name, plain, cipher)
			}

			// SFTP non-TRUNC partial edit on an encrypted object -> S3 GET sees updated plaintext + ETag.
			ef, err := client.OpenFile("/b/sftp-small", os.O_RDWR)
			if err != nil {
				t.Fatalf("SFTP open O_RDWR: %v", err)
			}
			patch := []byte("PATCHED-IN-PLACE")
			if _, err := ef.WriteAt(patch, 10); err != nil {
				t.Fatalf("SFTP WriteAt: %v", err)
			}
			if err := ef.Close(); err != nil {
				t.Fatalf("SFTP close O_RDWR: %v", err)
			}
			edited := make([]byte, 257)
			for i := range edited {
				edited[i] = byte(i*17 + i/211 + 3)
			}
			copy(edited[10:], patch)
			assertS3ReadsEncryptedObject(t, s3a, vol, fake, "b", "sftp-small", edited, cipher)
		})
	}
}
