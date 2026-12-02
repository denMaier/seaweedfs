package command

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/seaweedfs/seaweedfs/weed/util/version"

	"github.com/seaweedfs/seaweedfs/weed/glog"
	"github.com/seaweedfs/seaweedfs/weed/pb"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	"github.com/seaweedfs/seaweedfs/weed/security"
	weed_server "github.com/seaweedfs/seaweedfs/weed/server"
	sftpuser "github.com/seaweedfs/seaweedfs/weed/sftpd/user"
	"github.com/seaweedfs/seaweedfs/weed/util"
	"github.com/seaweedfs/seaweedfs/weed/util/grace"
)

var (
	webDavStandaloneOptions WebDavOption
)

type WebDavOption struct {
	filer          *string
	ipBind         *string
	filerRootPath  *string
	port           *int
	collection     *string
	replication    *string
	disk           *string
	tlsPrivateKey  *string
	tlsCertificate *string
	cacheDir       *string
	cacheSizeMB    *int64
	maxMB          *int
	idleTimeout    *int
	userStoreFile  *string
	// shutdownCtx, when non-nil, tells startWebDav to gracefully shut down the
	// HTTP server once the ctx is cancelled. Used by weed mini; nil for
	// standalone weed webdav.
	shutdownCtx context.Context
}

func init() {
	cmdWebDav.Run = runWebDav // break init cycle
	webDavStandaloneOptions.filer = cmdWebDav.Flag.String("filer", "localhost:8888", "filer server address")
	webDavStandaloneOptions.ipBind = cmdWebDav.Flag.String("ip.bind", "", "ip address to bind to. Default listen to all.")
	webDavStandaloneOptions.port = cmdWebDav.Flag.Int("port", 7333, "webdav server http listen port")
	webDavStandaloneOptions.collection = cmdWebDav.Flag.String("collection", "", "collection to create the files")
	webDavStandaloneOptions.replication = cmdWebDav.Flag.String("replication", "", "replication to create the files")
	webDavStandaloneOptions.disk = cmdWebDav.Flag.String("disk", "", "[hdd|ssd|<tag>] hard drive or solid state drive or any tag")
	webDavStandaloneOptions.tlsPrivateKey = cmdWebDav.Flag.String("key.file", "", "path to the TLS private key file")
	webDavStandaloneOptions.tlsCertificate = cmdWebDav.Flag.String("cert.file", "", "path to the TLS certificate file")
	webDavStandaloneOptions.cacheDir = cmdWebDav.Flag.String("cacheDir", os.TempDir(), "local cache directory for file chunks")
	webDavStandaloneOptions.cacheSizeMB = cmdWebDav.Flag.Int64("cacheCapacityMB", 0, "local cache capacity in MB")
	webDavStandaloneOptions.maxMB = cmdWebDav.Flag.Int("maxMB", 4, "split files larger than the limit")
	webDavStandaloneOptions.filerRootPath = cmdWebDav.Flag.String("filer.path", "/", "use this remote path from filer server")
	webDavStandaloneOptions.idleTimeout = cmdWebDav.Flag.Int("idleTimeout", 10, "connection idle seconds")
	webDavStandaloneOptions.userStoreFile = cmdWebDav.Flag.String("userStoreFile", "", webDavUserStoreFileHelp)
}

const webDavUserStoreFileHelp = "path to JSON file of users, home directories and permissions (same format as sftp -userStoreFile; absolute filer paths; only user \"root\" bypasses Permissions); replaces [webdav.basic_auth]; reloaded on SIGHUP"

var cmdWebDav = &Command{
	UsageLine: "webdav -port=7333 -filer=<ip:port>",
	Short:     "start a webdav server that is backed by a filer",
	Long: `start a webdav server that is backed by a filer.

	With -userStoreFile, each user logs in with their own password and sees
	only their HomeDir, with the Permissions from the file enforced. The file
	uses the same format as "weed sftp -userStoreFile", so one file can serve
	both: HomeDir and Permissions are absolute filer paths. With -filer.path,
	a user without HomeDir starts there and one whose HomeDir is outside it
	is refused. Only the user named "root" bypasses Permissions; unlike
	SFTP, Uid 0 alone does not.

`,
}

func runWebDav(cmd *Command, args []string) bool {

	webDavStandaloneOptions.resolvePaths()
	util.LoadSecurityConfiguration()

	listenAddress := fmt.Sprintf("%s:%d", *webDavStandaloneOptions.ipBind, *webDavStandaloneOptions.port)
	glog.V(0).Infof("Starting Seaweed WebDav Server %s at %s", version.Version(), listenAddress)

	return webDavStandaloneOptions.startWebDav()

}

// resolvePaths expands "~" in every user-supplied path flag.
// Idempotent — safe to call from any entry point.
func (wo *WebDavOption) resolvePaths() {
	*wo.cacheDir = util.ResolvePath(*wo.cacheDir)
	*wo.tlsCertificate = util.ResolvePath(*wo.tlsCertificate)
	*wo.tlsPrivateKey = util.ResolvePath(*wo.tlsPrivateKey)
	if wo.userStoreFile != nil {
		*wo.userStoreFile = util.ResolvePath(*wo.userStoreFile)
	}
}

// userStorePath returns the -userStoreFile flag, "" when unset or absent
// (embedded WebDAV servers that do not define the flag).
func (wo *WebDavOption) userStorePath() string {
	if wo.userStoreFile == nil {
		return ""
	}
	return *wo.userStoreFile
}

// hasAuth reports whether this WebDAV server will authenticate clients.
func (wo *WebDavOption) hasAuth() bool {
	return webDavBasicAuth() != nil || wo.userStorePath() != ""
}

func (wo *WebDavOption) startWebDav() bool {

	util.SetOutboundLocalIP(*wo.ipBind)

	basicAuth := webDavBasicAuth()
	var userStore *sftpuser.FileStore
	if storePath := wo.userStorePath(); storePath != "" {
		// NewFileStore would create a missing file; a typo should not start
		// a server nobody can log in to
		if _, err := os.Stat(storePath); err != nil {
			glog.Fatalf("WebDAV user store: %v", err)
		}
		var err error
		if userStore, err = sftpuser.NewFileStore(storePath); err != nil {
			glog.Fatalf("WebDAV user store %s: %v", storePath, err)
		}
		if basicAuth != nil {
			glog.Warningf("WebDAV: -userStoreFile is set, ignoring [webdav.basic_auth]")
		}
		glog.V(0).Infof("WebDAV: per-user authentication from %s", storePath)
	} else if basicAuth == nil && !isLoopbackIp(*wo.ipBind) {
		glog.Warningf("WebDAV has no authentication: anyone who can reach %s:%d can read, write and delete under %s. Set [webdav.basic_auth] in security.toml.", *wo.ipBind, *wo.port, *wo.filerRootPath)
	}

	// detect current user
	uid, gid := uint32(0), uint32(0)
	if u, err := user.Current(); err == nil {
		if parsedId, pe := strconv.ParseUint(u.Uid, 10, 32); pe == nil {
			uid = uint32(parsedId)
		}
		if parsedId, pe := strconv.ParseUint(u.Gid, 10, 32); pe == nil {
			gid = uint32(parsedId)
		}
	}

	// parse filer grpc address
	filerAddress := pb.ServerAddress(*wo.filer)

	grpcDialOption := security.LoadClientTLS(util.GetViper(), "grpc.client")

	var cipher bool
	var digest string
	// connect to filer
	for {
		err := pb.WithGrpcFilerClient(false, 0, filerAddress, grpcDialOption, security.FilerAdminToken, func(client filer_pb.SeaweedFilerClient) error {
			resp, err := client.GetFilerConfiguration(context.Background(), &filer_pb.GetFilerConfigurationRequest{})
			if err != nil {
				return fmt.Errorf("get filer %s configuration: %v", filerAddress, err)
			}
			cipher = resp.Cipher
			digest = resp.Digest
			return nil
		})
		if err != nil {
			glog.V(2).Infof("wait to connect to filer %s grpc address %s", *wo.filer, filerAddress.ToGrpcAddress())
			time.Sleep(time.Second)
		} else {
			glog.V(0).Infof("connected to filer %s grpc address %s", *wo.filer, filerAddress.ToGrpcAddress())
			break
		}
	}
	adoptFilerDigest(*wo.filer, digest)

	ws, webdavServer_err := weed_server.NewWebDavServer(&weed_server.WebDavOption{
		Filer:          filerAddress,
		FilerRootPath:  *wo.filerRootPath,
		GrpcDialOption: grpcDialOption,
		Collection:     *wo.collection,
		Replication:    *wo.replication,
		DiskType:       *wo.disk,
		Uid:            uid,
		Gid:            gid,
		Cipher:         cipher,
		CacheDir:       *wo.cacheDir,
		CacheSizeMB:    *wo.cacheSizeMB,
		MaxMB:          *wo.maxMB,
		BasicAuth:      basicAuth,
		UserStore:      webDavUserStore(userStore),
	})
	if webdavServer_err != nil {
		glog.Fatalf("WebDav Server startup error: %v", webdavServer_err)
	}
	if userStore != nil {
		grace.OnReload(ws.ReloadUsers)
	}

	httpS := newHttpServer(ws.Handler, nil)

	idleTimeout := idleTimeoutSeconds(wo.idleTimeout)

	listenAddress := fmt.Sprintf("%s:%d", *wo.ipBind, *wo.port)
	webDavListener, err := util.NewListener(listenAddress, idleTimeout)
	if err != nil {
		glog.Fatalf("WebDav Server listener on %s error: %v", listenAddress, err)
	}

	if wo.shutdownCtx != nil {
		go func() {
			<-wo.shutdownCtx.Done()
			httpS.Shutdown(context.Background())
		}()
	}

	if *wo.tlsPrivateKey != "" {
		glog.V(0).Infof("Start Seaweed WebDav Server %s at https %s", version.Version(), listenAddress)
		getCert, certProvider, err := security.NewReloadingServerCertificate(*wo.tlsCertificate, *wo.tlsPrivateKey)
		if err != nil {
			glog.Fatalf("WebDav Server failed to load TLS certificate: %v", err)
		}
		defer certProvider.Close()
		httpS.TLSConfig = &tls.Config{GetCertificate: getCert}
		if err = httpS.ServeTLS(webDavListener, "", ""); err != nil && err != http.ErrServerClosed {
			glog.Fatalf("WebDav Server Fail to serve: %v", err)
		}
	} else {
		glog.V(0).Infof("Start Seaweed WebDav Server %s at http %s", version.Version(), listenAddress)
		if err = httpS.Serve(webDavListener); err != nil && err != http.ErrServerClosed {
			glog.Fatalf("WebDav Server Fail to serve: %v", err)
		}
	}

	return true

}

// webDavBasicAuth reads [webdav.basic_auth] from security.toml and the WEED_
// environment; nil means WebDAV is open.
func webDavBasicAuth() *security.BasicAuth {
	v := util.GetViper()
	return security.NewBasicAuth(v.GetString("webdav.basic_auth.user"), v.GetString("webdav.basic_auth.password"))
}

// webDavUserStore avoids handing the server a typed nil pointer, which would
// be a non-nil interface and switch per-user authentication on.
func webDavUserStore(s *sftpuser.FileStore) weed_server.WebDavUserStore {
	if s == nil {
		return nil
	}
	return s
}
