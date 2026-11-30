package allocator

import (
	"path/filepath"
	"testing"

	"wingsnet.org/federation/internal/head/assign"
	"wingsnet.org/federation/internal/head/registry"
)

func TestReloadPreservesTokensIssuedWhileInStandby(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "allocations.json"))
	if err := store.Save(map[string]*Allocation{"gone": {UserID: "gone", SubToken: "revoked"}}); err != nil {
		t.Fatal(err)
	}
	a, err := Open(registry.New(), &fakePusher{}, testConfig, assign.Options{}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(map[string]*Allocation{"new": {UserID: "new", SubToken: "live", UsedBytes: 123}}); err != nil {
		t.Fatal(err)
	}
	if err := a.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.ByToken("revoked"); ok {
		t.Fatal("revoked subscription was resurrected")
	}
	got, ok := a.ByToken("live")
	if !ok || got.UserID != "new" || got.UsedBytes != 123 {
		t.Fatalf("live subscription lost after promotion: %+v", got)
	}
}
