//go:build unix

package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crypt0rr/tailstate/internal/secret"
)

// nobodyID is the conventional unprivileged uid and gid. Tests that run as
// root use it as the foreign owner that compaction must not hand over.
const nobodyID = 65534

// ownerIDs is the numeric owner and group of a file.
type ownerIDs struct{ uid, gid int }

func ownerOf(t *testing.T, path string) ownerIDs {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, ok := fileOwner(info)
	if !ok {
		t.Fatalf("owner of %s is unavailable", path)
	}
	return ownerIDs{uid: uid, gid: gid}
}

// groupOtherThanEffective returns a supplementary group of this process other
// than its effective group, or the effective group when there is none.
func groupOtherThanEffective() int {
	groups, _ := os.Getgroups()
	for _, group := range groups {
		if group != os.Getegid() {
			return group
		}
	}
	return os.Getegid()
}

// TestCompactKeepsOwnerAndGroup proves that compaction replaces the database
// without changing its owner or group. A root run used to leave the rewritten
// database owned by root, which a systemd DynamicUser service could then not
// open. Run as root, the test first hands the database to another account, so
// the rule is exercised. Run as any other user the owner cannot be changed, so
// the test checks that it stays as it is, and TestCopyOwnerMatchesSourceFile
// covers the mechanism.
func TestCompactKeepsOwnerAndGroup(t *testing.T) {
	path, box := backupTestStore(t)
	if os.Geteuid() == 0 {
		if err := os.Chown(path, nobodyID, nobodyID); err != nil {
			t.Fatal(err)
		}
	}
	before := ownerOf(t, path)
	if _, err := Compact(context.Background(), path, box, CompactOptions{}); err != nil {
		t.Fatalf("compact: %v", err)
	}
	if after := ownerOf(t, path); after != before {
		t.Fatalf("compaction changed the database owner from %+v to %+v", before, after)
	}
}

// TestCopyOwnerMatchesSourceFile tests the helper that compaction uses as root
// directly, so the rule is covered when the suite does not run as root. The
// source is handed to another owner (nobody when running as root) or to a
// group this user belongs to, and the copy must take both the owner and the
// group.
func TestCopyOwnerMatchesSourceFile(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.db")
	target := filepath.Join(dir, "target.db")
	for _, name := range []string{source, target} {
		if err := os.WriteFile(name, []byte("placeholder"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	uid, gid := os.Getuid(), groupOtherThanEffective()
	if os.Geteuid() == 0 {
		uid, gid = nobodyID, nobodyID
	}
	if err := os.Chown(source, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := copyOwner(source, target); err != nil {
		t.Fatalf("copyOwner: %v", err)
	}
	if got, want := ownerOf(t, target), ownerOf(t, source); got != want {
		t.Fatalf("copied owner %+v, want %+v", got, want)
	}
}

// TestRootRunGivesLockFilesTheDatabaseOwner proves that an admin command run as
// root does not stop the service from starting. The service account must be
// able to open both lock files afterwards, whether the command created them,
// found them left as root's by an earlier run, or failed after taking them.
func TestRootRunGivesLockFilesTheDatabaseOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing the owner of a file needs root; TestMatchOwnerFollowsDatabase covers the mechanism")
	}
	ctx := context.Background()
	wrongBox, err := secret.NewBox([]byte(strings.Repeat("w", 32)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, path string, box *secret.Box)
	}{
		{name: "new lock files", run: func(t *testing.T, path string, box *secret.Box) {
			if _, err := Compact(ctx, path, box, CompactOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "lock files left by an earlier root run", run: func(t *testing.T, path string, box *secret.Box) {
			for _, lock := range []string{serviceLockPath(path), maintenanceLockPath(path)} {
				if err := os.WriteFile(lock, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Compact(ctx, path, box, CompactOptions{}); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "command that fails after taking the locks", run: func(t *testing.T, path string, _ *secret.Box) {
			if _, err := Compact(ctx, path, wrongBox, CompactOptions{}); err == nil {
				t.Fatal("compact accepted a wrong master key")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, box := backupTestStore(t)
			if err := os.Chown(path, nobodyID, nobodyID); err != nil {
				t.Fatal(err)
			}
			tc.run(t, path, box)
			for _, file := range []string{path, serviceLockPath(path), maintenanceLockPath(path)} {
				if got, want := ownerOf(t, file), (ownerIDs{uid: nobodyID, gid: nobodyID}); got != want {
					t.Errorf("%s belongs to %+v, want %+v", filepath.Base(file), got, want)
				}
			}
		})
	}
	// A database that an older release left owned by root must not pull a
	// lock file that is still right along with it.
	t.Run("database left owned by root", func(t *testing.T) {
		path, box := backupTestStore(t)
		lock := serviceLockPath(path)
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(lock, nobodyID, nobodyID); err != nil {
			t.Fatal(err)
		}
		if _, err := Compact(ctx, path, box, CompactOptions{}); err != nil {
			t.Fatal(err)
		}
		if got, want := ownerOf(t, lock), (ownerIDs{uid: nobodyID, gid: nobodyID}); got != want {
			t.Fatalf("lock file belongs to %+v, want %+v", got, want)
		}
	})
}

// TestMatchOwnerFollowsDatabase tests the helper that a root run uses on its
// lock files directly, so the rule is covered when the suite does not run as
// root. It also checks the two cases that change nothing: no database yet, and
// a file that has a second name elsewhere.
func TestMatchOwnerFollowsDatabase(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "tailstate.db")
	openLock := func(name string) *os.File {
		file, err := os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}
	lock := openLock("tailstate.db.lock")
	original := ownerOf(t, lock.Name())
	if err := matchOwner(lock, database); err != nil {
		t.Fatalf("no database yet: %v", err)
	}
	if got := ownerOf(t, lock.Name()); got != original {
		t.Fatalf("owner changed to %+v without a database", got)
	}

	if err := os.WriteFile(database, []byte("placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), groupOtherThanEffective()
	if os.Geteuid() == 0 {
		uid, gid = nobodyID, nobodyID
	}
	if err := os.Chown(database, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := matchOwner(lock, database); err != nil {
		t.Fatalf("matchOwner: %v", err)
	}
	if got, want := ownerOf(t, lock.Name()), ownerOf(t, database); got != want {
		t.Fatalf("lock file owner %+v, want %+v", got, want)
	}

	linked := openLock("linked.lock")
	if err := os.Link(linked.Name(), filepath.Join(dir, "other-name")); err != nil {
		t.Fatal(err)
	}
	before := ownerOf(t, linked.Name())
	if err := matchOwner(linked, database); err == nil && before != ownerOf(t, database) {
		t.Fatal("a file with a second name was accepted")
	}
	if got := ownerOf(t, linked.Name()); got != before {
		t.Fatalf("owner of a file with a second name changed to %+v", got)
	}
}
