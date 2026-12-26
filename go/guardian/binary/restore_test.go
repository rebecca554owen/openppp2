package binary

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDetectVersionFromWrapperScript(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ppp")
	script := "#!/bin/sh\necho 'Version:      v2.3.2-d1ce3ae2'\nexit 255\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectVersion(path, true); got != "v2.3.2-d1ce3ae2" {
		t.Fatalf("detectVersion() = %q, want v2.3.2-d1ce3ae2", got)
	}
}

func TestRestorePersistsBinaryRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ppp")
	script := "#!/bin/sh\necho 'Version:      v9.9.9-deadbeef'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(dir)
	info, err := mgr.Register(path)
	if err != nil {
		t.Fatal(err)
	}
	items, err := mgr.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("List() len = %d, want 1", len(items))
	}

	mgr2 := NewManager(dir)
	if n := mgr2.Restore(items); n != 1 {
		t.Fatalf("Restore() = %d, want 1", n)
	}
	restored, err := mgr2.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(restored) != 1 || restored[0].ID != info.ID || !restored[0].Active {
		t.Fatalf("restored = %+v, want active %s", restored, info.ID)
	}
	if restored[0].Path != path {
		t.Fatalf("restored path = %q, want %q", restored[0].Path, path)
	}
}

func TestWrapperTargetSizeHash(t *testing.T) {
	dir := t.TempDir()
	payload := filepath.Join(dir, "payload-ppp")
	if err := os.WriteFile(payload, []byte("real-binary-content-0123456789"), 0o755); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "ppp")
	script := "#!/bin/sh\n# guardian-target=" + payload + "\nexec " + payload + " \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(dir)
	info, err := mgr.Register(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	want, err := computeSHA256(payload)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != int64(len("real-binary-content-0123456789")) {
		t.Fatalf("size = %d, want payload size", info.Size)
	}
	if info.SHA256 != want || info.Target != payload {
		t.Fatalf("sha/target = %q/%q, want %q/%q", info.SHA256, info.Target, want, payload)
	}
}

func TestActivateSwitchesActiveBinary(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)
	makeBin := func(name, body string) *BinaryInfo {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n# "+body+"\necho 'Version: v1.2.3-abcdef'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		info, err := mgr.Register(p)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	first := makeBin("ppp-a", "a")
	second := makeBin("ppp-b", "b")
	if !first.Active || second.Active {
		t.Fatalf("initial active state unexpected: first=%v second=%v", first.Active, second.Active)
	}
	if _, err := mgr.Activate(second.ID); err != nil {
		t.Fatal(err)
	}
	items, err := mgr.List()
	if err != nil {
		t.Fatal(err)
	}
	activeCount := 0
	for _, item := range items {
		if item.ID == second.ID && !item.Active {
			t.Fatalf("second binary should be active")
		}
		if item.ID == first.ID && item.Active {
			t.Fatalf("first binary should be inactive")
		}
		if item.Active {
			activeCount++
		}
	}
	if activeCount != 1 {
		t.Fatalf("active count = %d, want 1", activeCount)
	}
	if _, err := mgr.Activate("missing"); err == nil {
		t.Fatal("Activate missing id should fail")
	}
}

func TestRestoreDropsStaleVersionAfterBinaryReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ppp")
	oldScript := "#!/bin/sh\necho 'Version:      v2.1.11-aaaaaaaa'\n"
	if err := os.WriteFile(path, []byte(oldScript), 0o755); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(dir)
	old, err := mgr.Register(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the upgrade: same path, new payload.
	newScript := "#!/bin/sh\necho 'Version:      v2.1.12-ccc0a148'\n"
	if err := os.WriteFile(path, []byte(newScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mgr2 := NewManager(dir)
	if n := mgr2.Restore([]BinaryInfo{*old}); n != 1 {
		t.Fatalf("Restore() = %d, want 1", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		items, err := mgr2.List()
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 1 && items[0].Version == "v2.1.12-ccc0a148" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("restored binary kept stale version: %+v", items)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
