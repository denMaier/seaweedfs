package s3_sse

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
)

// ErrBucketEncryptionUnsupported is returned when a bucket requires default
// server-side encryption that this gateway cannot apply (flag disabled, KEK
// not configured, corrupt bucket metadata, or an unsupported algorithm such
// as aws:kms).
var ErrBucketEncryptionUnsupported = errors.New("bucket default server-side encryption is not supported here")

// BucketWriteEncryption evaluates a bucket entry's default encryption for a
// gateway write. It fails closed whenever bucket metadata cannot be decoded
// or requires encryption the gateway cannot perform.
func BucketWriteEncryption(bucket *filer_pb.Entry, sseEnabled bool) (filer_pb.SSEType, error) {
	cfg, err := BucketDefaultEncryption(bucket)
	if err != nil {
		return filer_pb.SSEType_NONE, fmt.Errorf("%w: %v", ErrBucketEncryptionUnsupported, err)
	}
	if cfg == nil || cfg.SseAlgorithm == "" {
		return filer_pb.SSEType_NONE, nil
	}
	switch cfg.SseAlgorithm {
	case s3_constants.SSEAlgorithmAES256:
		if !sseEnabled {
			return filer_pb.SSEType_NONE, fmt.Errorf("%w: bucket requires %s (-sse is not enabled)", ErrBucketEncryptionUnsupported, cfg.SseAlgorithm)
		}
		if !GetSSES3KeyManager().IsConfigured() {
			return filer_pb.SSEType_NONE, fmt.Errorf("%w: bucket requires %s (SSE-S3 key is not configured)", ErrBucketEncryptionUnsupported, cfg.SseAlgorithm)
		}
		return filer_pb.SSEType_SSE_S3, nil
	default:
		return filer_pb.SSEType_NONE, fmt.Errorf("%w: bucket requires %s", ErrBucketEncryptionUnsupported, cfg.SseAlgorithm)
	}
}

// SSES3Writer encrypts the chunks of one object under a single per-file DEK,
// giving every chunk a fresh random 16-byte IV starting at CTR counter 0.
// Per-chunk random IVs avoid keystream overlap even when a gateway flushes at
// non-16-byte-aligned offsets (such as WebDAV's BufferedWriteCloser) and match
// S3 GET (decryptSSES3ChunkView), repl_util, and ReaderAt.
type SSES3Writer struct {
	key     *SSES3Key
	firstIV []byte
}

// NewSSES3Writer generates a per-file DEK for an SSE-S3 object write. It fails
// closed if the global SSE-S3 key manager has no KEK configured.
func NewSSES3Writer() (*SSES3Writer, error) {
	if !GetSSES3KeyManager().IsConfigured() {
		return nil, fmt.Errorf("%w: SSE-S3 key is not configured", ErrBucketEncryptionUnsupported)
	}
	key, err := GenerateSSES3Key()
	if err != nil {
		return nil, err
	}
	return &SSES3Writer{key: key}, nil
}

// EncryptChunk wraps plain in an AES-256-CTR stream using the file's DEK and a
// fresh random 16-byte IV starting at counter 0. Pass the returned chunkKey to
// StampChunk once the chunk is uploaded.
func (w *SSES3Writer) EncryptChunk(plain io.Reader) (io.Reader, *SSES3Key, error) {
	enc, iv, err := CreateSSES3EncryptedReader(plain, w.key)
	if err != nil {
		return nil, nil, err
	}
	chunkKey := &SSES3Key{
		Key:       w.key.Key,
		KeyID:     w.key.KeyID,
		Algorithm: w.key.Algorithm,
		IV:        iv,
	}
	return enc, chunkKey, nil
}

// StampChunk marks chunk as SSE-S3 encrypted with chunkKey and records the
// first stamped chunk's IV for single-chunk fallback readers.
func (w *SSES3Writer) StampChunk(chunk *filer_pb.FileChunk, chunkKey *SSES3Key) error {
	if err := StampChunkSSES3(chunk, chunkKey); err != nil {
		return err
	}
	if w.firstIV == nil && len(chunkKey.IV) > 0 {
		w.firstIV = append([]byte(nil), chunkKey.IV...)
	}
	return nil
}

// StampEntry writes the entry-level SSE-S3 markers, clears inline Content so
// encrypted bytes are never stored inline, and records plaintextMD5 in both
// Attributes.Md5 and ExtETagKey (using MD5("") for 0-byte objects).
func (w *SSES3Writer) StampEntry(entry *filer_pb.Entry, plaintextMD5 []byte) error {
	iv := w.firstIV
	if len(iv) == 0 {
		iv = make([]byte, aes.BlockSize)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return fmt.Errorf("generate SSE-S3 IV: %w", err)
		}
	}
	entryKey := &SSES3Key{
		Key:       w.key.Key,
		KeyID:     w.key.KeyID,
		Algorithm: w.key.Algorithm,
		IV:        iv,
	}
	meta, err := SerializeSSES3Metadata(entryKey)
	if err != nil {
		return err
	}
	if entry.Attributes == nil {
		entry.Attributes = &filer_pb.FuseAttributes{}
	}
	if entry.Extended == nil {
		entry.Extended = make(map[string][]byte)
	}
	entry.ClearSSE()
	entry.Content = nil
	entry.Extended[s3_constants.AmzServerSideEncryption] = []byte(s3_constants.SSEAlgorithmAES256)
	entry.Extended[s3_constants.SeaweedFSSSES3Key] = meta

	if len(plaintextMD5) == 0 && filer.FileSize(entry) == 0 {
		empty := md5.Sum(nil)
		plaintextMD5 = empty[:]
	}
	if len(plaintextMD5) > 0 {
		entry.Attributes.Md5 = append([]byte(nil), plaintextMD5...)
		entry.Extended[s3_constants.ExtETagKey] = []byte(fmt.Sprintf("%x", plaintextMD5))
	} else {
		entry.Attributes.Md5 = nil
		delete(entry.Extended, s3_constants.ExtETagKey)
	}
	return nil
}
