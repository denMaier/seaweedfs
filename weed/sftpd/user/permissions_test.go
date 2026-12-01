package user

import "testing"

func TestHasPermissionMostSpecificWins(t *testing.T) {
	u := &User{Permissions: map[string][]string{
		"/home/alice":          {PermAll},
		"/home/alice/readonly": {PermRead, PermList},
	}}
	if !u.HasPermission("/home/alice/doc.txt", PermWrite, false) {
		t.Error("write in home denied")
	}
	if u.HasPermission("/home/alice/readonly/doc.txt", PermWrite, false) {
		t.Error("write in read-only subtree allowed")
	}
	if !u.HasPermission("/home/alice/readonly", PermRead, true) {
		t.Error("list on read-only dir denied")
	}
	if u.HasPermission("/home/alice-other/x", PermRead, false) {
		t.Error("sibling prefix matched")
	}
}
