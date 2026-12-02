package command

import "testing"

// Every command that can start a WebDAV server takes a user store.
func TestWebDavUserStoreFileFlagRegistered(t *testing.T) {
	for _, c := range []struct {
		cmd  *Command
		flag string
	}{
		{cmdWebDav, "userStoreFile"},
		{cmdServer, "webdav.userStoreFile"},
		{cmdFiler, "webdav.userStoreFile"},
		{cmdMini, "webdav.userStoreFile"},
	} {
		if c.cmd.Flag.Lookup(c.flag) == nil {
			t.Errorf("weed %s has no -%s", c.cmd.Name(), c.flag)
		}
	}
}
