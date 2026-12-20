package command

import "testing"

// Every way to start SFTP or WebDAV has the SSE-S3 read flag, and it is off
// unless asked for: an upgrade must not start serving plaintext that the
// gateway used to refuse.
func TestSSEFlagsDefaultOff(t *testing.T) {
	for _, c := range []struct {
		cmd  *Command
		flag string
	}{
		{cmdSftp, "sse"},
		{cmdWebDav, "sse"},
		{cmdFiler, "sftp.sse"},
		{cmdFiler, "webdav.sse"},
		{cmdServer, "sftp.sse"},
		{cmdServer, "webdav.sse"},
		{cmdMini, "webdav.sse"},
	} {
		f := c.cmd.Flag.Lookup(c.flag)
		if f == nil {
			t.Errorf("weed %s has no -%s", c.cmd.Name(), c.flag)
			continue
		}
		if f.DefValue != "false" {
			t.Errorf("weed %s -%s defaults to %s", c.cmd.Name(), c.flag, f.DefValue)
		}
	}
}
