package s3_sse

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/pb/s3_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
)

func bucketWithEncryption(t *testing.T, algorithm string) *filer_pb.Entry {
	t.Helper()
	var content []byte
	if algorithm != "" {
		var err error
		content, err = proto.Marshal(&s3_pb.BucketMetadata{
			Encryption: &s3_pb.EncryptionConfiguration{SseAlgorithm: algorithm},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return &filer_pb.Entry{Name: "b", IsDirectory: true, Content: content}
}

func TestBucketWriteEncryption(t *testing.T) {
	km := GetSSES3KeyManager()
	prev := km.SetSuperKeyForTest(bytes.Repeat([]byte{0x42}, 32))
	t.Cleanup(func() { km.SetSuperKeyForTest(prev) })

	// No default encryption: allowed regardless of -sse.
	for _, sse := range []bool{false, true} {
		got, err := BucketWriteEncryption(bucketWithEncryption(t, ""), sse)
		if err != nil || got != filer_pb.SSEType_NONE {
			t.Fatalf("plain bucket (sse=%v) = (%v, %v), want (NONE, nil)", sse, got, err)
		}
		got, err = BucketWriteEncryption(nil, sse)
		if err != nil || got != filer_pb.SSEType_NONE {
			t.Fatalf("nil bucket (sse=%v) = (%v, %v), want (NONE, nil)", sse, got, err)
		}
	}

	// AES256 with -sse and KEK: encrypt with SSE-S3.
	if got, err := BucketWriteEncryption(bucketWithEncryption(t, s3_constants.SSEAlgorithmAES256), true); err != nil || got != filer_pb.SSEType_SSE_S3 {
		t.Fatalf("AES256 with -sse = (%v, %v), want (SSE_S3, nil)", got, err)
	}

	// AES256 without -sse: fail closed.
	if _, err := BucketWriteEncryption(bucketWithEncryption(t, s3_constants.SSEAlgorithmAES256), false); !errors.Is(err, ErrBucketEncryptionUnsupported) {
		t.Fatalf("AES256 without -sse: err = %v, want ErrBucketEncryptionUnsupported", err)
	}

	// aws:kms: fail closed even with -sse.
	if _, err := BucketWriteEncryption(bucketWithEncryption(t, s3_constants.SSEAlgorithmKMS), true); !errors.Is(err, ErrBucketEncryptionUnsupported) {
		t.Fatalf("aws:kms with -sse: err = %v, want ErrBucketEncryptionUnsupported", err)
	}

	// Corrupt bucket metadata: fail closed even with -sse.
	corrupt := &filer_pb.Entry{Name: "b", IsDirectory: true, Content: []byte{0xff, 0xff, 0xff}}
	if _, err := BucketWriteEncryption(corrupt, true); !errors.Is(err, ErrBucketEncryptionUnsupported) {
		t.Fatalf("corrupt metadata: err = %v, want ErrBucketEncryptionUnsupported", err)
	}

	// AES256 with -sse but no KEK configured: fail closed.
	km.SetSuperKeyForTest(nil)
	if _, err := BucketWriteEncryption(bucketWithEncryption(t, s3_constants.SSEAlgorithmAES256), true); !errors.Is(err, ErrBucketEncryptionUnsupported) {
		t.Fatalf("AES256 without KEK: err = %v, want ErrBucketEncryptionUnsupported", err)
	}
	if _, err := NewSSES3Writer(); !errors.Is(err, ErrBucketEncryptionUnsupported) {
		t.Fatalf("NewSSES3Writer without KEK: err = %v, want ErrBucketEncryptionUnsupported", err)
	}
}

func TestSSES3WriterChunksAndEntry(t *testing.T) {
	km := GetSSES3KeyManager()
	prev := km.SetSuperKeyForTest(bytes.Repeat([]byte{0x7a}, 32))
	t.Cleanup(func() { km.SetSuperKeyForTest(prev) })

	// Non-16-byte aligned chunk sizes simulate BufferedWriteCloser flushes.
	parts := [][]byte{
		bytes.Repeat([]byte("a"), 17),
		bytes.Repeat([]byte("b"), 100),
		bytes.Repeat([]byte("c"), 1027),
	}

	w, err := NewSSES3Writer()
	if err != nil {
		t.Fatal(err)
	}

	var plainBuf, cipherBuf bytes.Buffer
	var chunks []*filer_pb.FileChunk
	var ivs [][]byte
	var offset int64
	for i, part := range parts {
		plainBuf.Write(part)
		enc, ck, err := w.EncryptChunk(bytes.NewReader(part))
		if err != nil {
			t.Fatal(err)
		}
		ct, err := io.ReadAll(enc)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(ct, part) {
			t.Fatalf("chunk %d ciphertext equals plaintext", i)
		}
		chunk := &filer_pb.FileChunk{
			FileId: "1,000" + string(rune('1'+i)),
			Offset: offset,
			Size:   uint64(len(ct)),
		}
		if err := w.StampChunk(chunk, ck); err != nil {
			t.Fatal(err)
		}
		chunks = append(chunks, chunk)
		ivs = append(ivs, ck.IV)
		cipherBuf.Write(ct)
		offset += int64(len(ct))
	}

	// Every chunk must have a distinct IV.
	for i := 0; i < len(ivs); i++ {
		for j := i + 1; j < len(ivs); j++ {
			if bytes.Equal(ivs[i], ivs[j]) {
				t.Fatalf("chunks %d and %d reused the same IV", i, j)
			}
		}
	}

	plain := plainBuf.Bytes()
	sum := md5.Sum(plain)
	entry := &filer_pb.Entry{
		Name:       "obj",
		Chunks:     chunks,
		Attributes: &filer_pb.FuseAttributes{FileSize: uint64(len(plain))},
	}
	if err := w.StampEntry(entry, sum[:]); err != nil {
		t.Fatal(err)
	}

	if got := string(entry.Extended[s3_constants.AmzServerSideEncryption]); got != s3_constants.SSEAlgorithmAES256 {
		t.Fatalf("AmzServerSideEncryption = %q, want %q", got, s3_constants.SSEAlgorithmAES256)
	}
	if got := string(entry.Extended[s3_constants.ExtETagKey]); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("ExtETagKey = %q, want %q", got, hex.EncodeToString(sum[:]))
	}
	if !bytes.Equal(entry.Attributes.Md5, sum[:]) {
		t.Fatalf("Attributes.Md5 mismatch")
	}

	// Entry-level metadata must carry chunk 0's IV for single-chunk fallback readers.
	entryKey, err := DeserializeSSES3Metadata(entry.Extended[s3_constants.SeaweedFSSSES3Key], km)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(entryKey.IV, ivs[0]) {
		t.Fatalf("entry IV = %x, want chunk 0 IV %x", entryKey.IV, ivs[0])
	}

	// ReaderAt must decrypt the whole object back to exact plaintext.
	ra, err := NewReaderAt(entry, chunks, bytes.NewReader(cipherBuf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(plain))
	if n, err := ra.ReadAt(got, 0); n != len(plain) || err != nil && err != io.EOF || !bytes.Equal(got, plain) {
		t.Fatalf("ReaderAt = %d bytes (err=%v), equal=%v", n, err, bytes.Equal(got, plain))
	}
}

func TestSSES3WriterEmptyFile(t *testing.T) {
	km := GetSSES3KeyManager()
	prev := km.SetSuperKeyForTest(bytes.Repeat([]byte{0x99}, 32))
	t.Cleanup(func() { km.SetSuperKeyForTest(prev) })

	w, err := NewSSES3Writer()
	if err != nil {
		t.Fatal(err)
	}
	entry := &filer_pb.Entry{
		Name:       "empty",
		Attributes: &filer_pb.FuseAttributes{FileSize: 0},
	}
	if err := w.StampEntry(entry, nil); err != nil {
		t.Fatal(err)
	}
	emptyMD5 := md5.Sum(nil)
	if !bytes.Equal(entry.Attributes.Md5, emptyMD5[:]) {
		t.Fatalf("Attributes.Md5 = %x, want %x", entry.Attributes.Md5, emptyMD5)
	}
	if got := string(entry.Extended[s3_constants.ExtETagKey]); got != hex.EncodeToString(emptyMD5[:]) {
		t.Fatalf("ExtETagKey = %q, want %q", got, hex.EncodeToString(emptyMD5[:]))
	}
	entryKey, err := DeserializeSSES3Metadata(entry.Extended[s3_constants.SeaweedFSSSES3Key], km)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateIV(entryKey.IV, "empty IV"); err != nil {
		t.Fatalf("empty entry IV invalid: %v", err)
	}
}
