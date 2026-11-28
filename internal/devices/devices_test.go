package devices

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func testDevice(t *testing.T, id string) Device {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	return Device{
		ID:       id,
		Name:     "Pixel " + id,
		Endpoint: "https://push.example.org/up/" + id,
		P256dh:   base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()),
		Auth:     base64.RawURLEncoding.EncodeToString(auth),
	}
}

func TestValidate(t *testing.T) {
	good := testDevice(t, "0b7c7f9e-1d2a-4c3b-9e8f-123456789abc")
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	padded := good
	padded.Auth = base64.URLEncoding.EncodeToString(mustDecode(t, good.Auth))
	if err := padded.Validate(); err != nil {
		t.Errorf("padded base64 rejected: %v", err)
	}
	for name, mut := range map[string]func(*Device){
		"no id":        func(d *Device) { d.ID = "" },
		"bad id":       func(d *Device) { d.ID = "../x" },
		"no endpoint":  func(d *Device) { d.Endpoint = "" },
		"relative url": func(d *Device) { d.Endpoint = "/push" },
		"ftp url":      func(d *Device) { d.Endpoint = "ftp://x/y" },
		"bad p256dh":   func(d *Device) { d.P256dh = "AAAA" },
		"bad auth":     func(d *Device) { d.Auth = "AAAA" },
	} {
		d := good
		mut(&d)
		if d.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	b, err := DecodeBase64(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "devices.json")
	static := testDevice(t, "static-1")
	r, err := New(path, []Device{static}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, b := testDevice(t, "a"), testDevice(t, "b")
	for _, d := range []Device{a, b} {
		if err := r.Upsert(d); err != nil {
			t.Fatal(err)
		}
	}
	// Upsert by id replaces the endpoint.
	a2 := a
	a2.Endpoint = "https://push.example.org/up/a-rotated"
	if err := r.Upsert(a2); err != nil {
		t.Fatal(err)
	}
	if err := r.Upsert(static); !errors.Is(err, ErrStatic) {
		t.Fatalf("upsert static: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("devices.json: %v %v", fi, err)
	}

	r2, err := New(path, []Device{static}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, d := r2.Counts(); s != 1 || d != 2 {
		t.Fatalf("counts after reload: %d static, %d dynamic", s, d)
	}
	got, ok := r2.Get("a")
	if !ok || got.Endpoint != a2.Endpoint || got.Static {
		t.Fatalf("reloaded a = %+v", got)
	}
	list := r2.List()
	if len(list) != 3 || !list[0].Static || list[1].ID != "a" || list[2].ID != "b" {
		t.Fatalf("list = %+v", list)
	}

	if removed, err := r2.Delete("b"); err != nil || !removed {
		t.Fatalf("delete: %v %v", removed, err)
	}
	if removed, err := r2.Delete("b"); err != nil || removed {
		t.Fatalf("second delete: %v %v", removed, err)
	}
	if _, err := r2.Delete("static-1"); !errors.Is(err, ErrStatic) {
		t.Fatalf("delete static: %v", err)
	}
	r3, _ := New(path, nil, nil)
	if _, d := r3.Counts(); d != 1 {
		t.Fatalf("dynamic after delete+reload = %d", d)
	}

	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("unexpected files: %v", entries)
	}
}

func TestRemoveGone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	static := testDevice(t, "s")
	r, _ := New(path, []Device{static}, nil)
	d := testDevice(t, "d")
	_ = r.Upsert(d)

	if removed, _ := r.RemoveGone("s", static.Endpoint); removed {
		t.Fatal("static device removed")
	}
	if removed, _ := r.RemoveGone("d", "https://old.example.org/x"); removed {
		t.Fatal("device removed although endpoint changed")
	}
	if removed, _ := r.RemoveGone("d", d.Endpoint); !removed {
		t.Fatal("dynamic device not removed")
	}
	r2, _ := New(path, []Device{static}, nil)
	if _, ok := r2.Get("d"); ok {
		t.Fatal("gone device persisted")
	}
	if _, ok := r2.Get("s"); !ok {
		t.Fatal("static device lost")
	}
}

func TestConcurrentUpserts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	r, _ := New(path, nil, nil)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		d := testDevice(t, fmt.Sprintf("dev-%02d", i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Upsert(d); err != nil {
				t.Error(err)
			}
			_ = r.List()
		}()
	}
	wg.Wait()
	r2, err := New(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, d := r2.Counts(); d != 32 {
		t.Fatalf("persisted %d devices", d)
	}
}

func TestDuplicateStatic(t *testing.T) {
	d := testDevice(t, "x")
	if _, err := New("", []Device{d, d}, nil); err == nil {
		t.Fatal("duplicate static ids accepted")
	}
}

func TestLoadSkipsInvalidAndShadowed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.json")
	good, static := testDevice(t, "good"), testDevice(t, "s")
	bad := testDevice(t, "bad")
	bad.Auth = "AA"
	data, _ := json.Marshal(fileFormat{Devices: []Device{good, bad, static, good}})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	r, err := New(path, []Device{static}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if s, d := r.Counts(); s != 1 || d != 1 {
		t.Fatalf("counts: %d static, %d dynamic", s, d)
	}
	if e, ok := r.Get("s"); !ok || !e.Static {
		t.Fatal("static device replaced by stored one")
	}
	for _, want := range []string{"invalid stored device", "shadowed by a static device", "duplicate stored device"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log missing %q:\n%s", want, logs.String())
		}
	}
}
