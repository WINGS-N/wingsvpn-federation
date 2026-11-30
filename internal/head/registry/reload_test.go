package registry

import (
	"path/filepath"
	"testing"
)

func TestReloadReplacesStandbySnapshot(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "nodes.json"))
	if err := store.Save([]*Node{{ID: "gone"}}); err != nil {
		t.Fatal(err)
	}
	r, err := Open(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save([]*Node{{ID: "live", UsedBytes: 123}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get("gone"); err == nil {
		t.Fatal("removed node was resurrected")
	}
	got, err := r.Get("live")
	if err != nil || got.UsedBytes != 123 {
		t.Fatalf("live node lost after promotion: %+v, %v", got, err)
	}
}
