package sftpd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"github.com/seaweedfs/seaweedfs/weed/filer"
	"github.com/seaweedfs/seaweedfs/weed/glog"
	"github.com/seaweedfs/seaweedfs/weed/operation"
	filer_pb "github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_objectlock"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_sse"
	"github.com/seaweedfs/seaweedfs/weed/sftpd/user"
	"github.com/seaweedfs/seaweedfs/weed/util"
)

const defaultSftpChunkSizeMB = 4

// errBucketEncryptionUnsupported refuses writes into a bucket whose default
// server-side encryption this gateway cannot apply.
var errBucketEncryptionUnsupported = fmt.Errorf("%w: %w", s3_sse.ErrBucketEncryptionUnsupported, sftp.ErrSSHFxOpUnsupported)

func (fs *SftpServer) chunkSize() int {
	if fs.chunkSizeBytes > 0 {
		return fs.chunkSizeBytes
	}
	if fs.maxMB > 0 {
		return fs.maxMB * 1024 * 1024
	}
	return defaultSftpChunkSizeMB * 1024 * 1024
}

// bucketEntry returns the S3 bucket directory entry containing absPath, or
// (nil, nil) when absPath is not an object inside a bucket or bucketsDir is
// unset. Lookup failures other than os.ErrNotExist are returned so callers
// fail closed.
func (fs *SftpServer) bucketEntry(absPath string) (*filer_pb.Entry, error) {
	if fs.bucketsDir == "" {
		return nil, nil
	}
	root := strings.TrimSuffix(path.Clean("/"+fs.bucketsDir), "/")
	rel, inBuckets := strings.CutPrefix(absPath, root+"/")
	bucket, rest, isObject := strings.Cut(rel, "/")
	if !inBuckets || !isObject || bucket == "" || rest == "" {
		return nil, nil
	}
	entry, err := fs.getEntry(root + "/" + bucket)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read bucket %s: %w", bucket, err)
	}
	return entry, nil
}

// checkBucketWriteEncryption looks up absPath's bucket entry once and decides
// how a write must be encrypted, failing closed when the bucket's default
// encryption cannot be satisfied by this gateway. The returned bucketEntry can
// be reused for bucket default Object Lock retention without an extra RPC.
func (fs *SftpServer) checkBucketWriteEncryption(absPath string) (*filer_pb.Entry, filer_pb.SSEType, error) {
	bucket, err := fs.bucketEntry(absPath)
	if err != nil {
		return nil, filer_pb.SSEType_NONE, err
	}
	sseType, err := s3_sse.BucketWriteEncryption(bucket, fs.sseEnabled)
	if err != nil {
		return nil, filer_pb.SSEType_NONE, fmt.Errorf("%w: %w", err, sftp.ErrSSHFxOpUnsupported)
	}
	return bucket, sseType, nil
}

// putEncryptedFile uploads reader as SSE-S3 encrypted chunks directly via
// filer.SaveGatewayDataAsChunk + MaybeManifestize + CreateEntry. Unlike the
// plaintext filer HTTP PUT path, direct chunk uploads keep chunk boundaries
// aligned with each chunk's SSE-S3 IV and key commitment.
func (fs *SftpServer) putEncryptedFile(absPath string, reader io.Reader, u *user.User, mode os.FileMode, stats []fileStat, bucketEntry *filer_pb.Entry) error {
	sseWriter, err := s3_sse.NewSSES3Writer()
	if err != nil {
		return fmt.Errorf("%w: %w", err, sftp.ErrSSHFxOpUnsupported)
	}

	dir, filename := util.FullPath(absPath).DirAndName()
	md5Hash := util.NewMd5()
	countingReader := io.TeeReader(reader, md5Hash)

	chunkLimit := int64(fs.chunkSize())
	var saved []*filer_pb.FileChunk
	var offset int64
	for {
		buf, readErr := io.ReadAll(io.LimitReader(countingReader, chunkLimit))
		if readErr != nil {
			fs.deleteChunks(saved)
			return fmt.Errorf("read %s: %w", absPath, readErr)
		}
		if len(buf) == 0 {
			break
		}
		encReader, chunkKey, encErr := sseWriter.EncryptChunk(bytes.NewReader(buf))
		if encErr != nil {
			fs.deleteChunks(saved)
			return fmt.Errorf("encrypt %s: %w", absPath, encErr)
		}
		chunk, upErr := filer.SaveGatewayDataAsChunk(filer.GatewayChunkUploadRequest{
			FilerClient: fs,
			Reader:      encReader,
			FullPath:    absPath,
			Filename:    filename,
			Offset:      offset,
			TsNs:        time.Now().UnixNano(),
			DataCenter:  fs.dataCenter,
			Cipher:      fs.cipher,
		})
		if chunk != nil {
			saved = append(saved, chunk)
		}
		if upErr != nil {
			fs.deleteChunks(saved)
			return fmt.Errorf("upload encrypted chunk %s: %w", absPath, upErr)
		}
		if stampErr := sseWriter.StampChunk(chunk, chunkKey); stampErr != nil {
			fs.deleteChunks(saved)
			return fmt.Errorf("stamp encrypted chunk %s: %w", absPath, stampErr)
		}
		offset += int64(len(buf))
	}

	entryChunks := saved
	var manifests []*filer_pb.FileChunk
	if len(saved) > 0 {
		saveManifest := func(r io.Reader, _ string, off int64, tsNs int64, _ uint64) (*filer_pb.FileChunk, error) {
			c, saveErr := filer.SaveGatewayDataAsChunk(filer.GatewayChunkUploadRequest{
				FilerClient: fs,
				Reader:      r,
				FullPath:    absPath,
				Filename:    filename,
				Offset:      off,
				TsNs:        tsNs,
				DataCenter:  fs.dataCenter,
				Cipher:      fs.cipher,
			})
			if saveErr == nil {
				manifests = append(manifests, c)
			}
			return c, saveErr
		}
		manifested, manifestErr := filer.MaybeManifestize(saveManifest, fs.deleteChunks, saved)
		if manifestErr != nil {
			glog.V(0).Infof("sftp: %s MaybeManifestize: %v", absPath, manifestErr)
			manifests = nil
		} else {
			entryChunks = manifested
		}
	}

	now := time.Now().Unix()
	entry := &filer_pb.Entry{
		Name:   filename,
		Chunks: entryChunks,
		Attributes: &filer_pb.FuseAttributes{
			Mtime:    now,
			Crtime:   now,
			FileMode: uint32(mode.Perm()),
			FileSize: uint64(offset),
		},
		Extended: make(map[string][]byte),
	}
	if u != nil {
		entry.Attributes.Uid = u.Uid
		entry.Attributes.Gid = u.Gid
	}
	if retentionMode, retainUntil, ok := s3_objectlock.DefaultRetention(bucketEntry, time.Now()); ok {
		entry.Extended[s3_constants.ExtObjectLockModeKey] = []byte(retentionMode)
		entry.Extended[s3_constants.ExtRetentionUntilDateKey] = []byte(strconv.FormatInt(retainUntil.Unix(), 10))
	}
	if err := sseWriter.StampEntry(entry, md5Hash.Sum(nil)); err != nil {
		fs.deleteChunks(append(saved, manifests...))
		return fmt.Errorf("stamp encrypted entry %s: %w", absPath, err)
	}
	for _, st := range stats {
		applyFileStat(entry, st.flags, st.attrs)
	}

	err = fs.callWithClient(false, func(ctx context.Context, client filer_pb.SeaweedFilerClient) error {
		return filer_pb.CreateEntry(ctx, client, &filer_pb.CreateEntryRequest{
			Directory: dir,
			Entry:     entry,
		})
	})
	if err != nil {
		fs.deleteChunks(append(saved, manifests...))
		return fmt.Errorf("create encrypted entry %s: %w", absPath, err)
	}
	return nil
}

// deleteChunks removes chunks uploaded by an aborted or failed encrypted write.
func (fs *SftpServer) deleteChunks(chunks []*filer_pb.FileChunk) {
	var fileIds []string
	for _, chunk := range chunks {
		if fid := chunk.GetFileIdString(); fid != "" {
			fileIds = append(fileIds, fid)
		}
	}
	if len(fileIds) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	lookup := func(vids []string) (map[string]*operation.LookupResult, error) {
		results := make(map[string]*operation.LookupResult)
		err := fs.WithFilerClient(false, func(client filer_pb.SeaweedFilerClient) error {
			resp, err := client.LookupVolume(ctx, &filer_pb.LookupVolumeRequest{VolumeIds: vids})
			if err != nil {
				return err
			}
			for vid, locs := range resp.LocationsMap {
				result := &operation.LookupResult{VolumeOrFileId: vid}
				for _, loc := range locs.Locations {
					result.Locations = append(result.Locations, operation.Location{
						Url:        loc.Url,
						PublicUrl:  loc.PublicUrl,
						DataCenter: loc.DataCenter,
						GrpcPort:   int(loc.GrpcPort),
					})
				}
				results[vid] = result
			}
			return nil
		})
		return results, err
	}
	for _, result := range operation.DeleteFileIdsWithLookupVolumeId(ctx, fs.grpcDialOption, fileIds, false, lookup) {
		if result.Error != "" {
			glog.Warningf("sftp: delete unstored chunk %s: %s", result.FileId, result.Error)
		}
	}
}
