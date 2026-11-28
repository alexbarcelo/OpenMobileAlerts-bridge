package devices

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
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

// clock is a settable fake clock.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newRegistry(t *testing.T, static ...Device) (*Registry, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)}
	r, err := New(static, time.Hour, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return r, c
}

func TestRegistry(t *testing.T) {
	static := testDevice(t, "static-1")
	r, _ := newRegistry(t, static)
	a, b := testDevice(t, "a"), testDevice(t, "b")
	for _, d := range []Device{a, b} {
		if changed, err := r.Upsert(d); err != nil || !changed {
			t.Fatalf("upsert %s: %v %v", d.ID, changed, err)
		}
	}
	// Upsert by id replaces the endpoint.
	a2 := a
	a2.Endpoint = "https://push.example.org/up/a-rotated"
	if changed, err := r.Upsert(a2); err != nil || !changed {
		t.Fatalf("rotate endpoint: %v %v", changed, err)
	}
	if _, err := r.Upsert(static); !errors.Is(err, ErrStatic) {
		t.Fatalf("upsert static: %v", err)
	}
	if s, d := r.Counts(); s != 1 || d != 2 {
		t.Fatalf("counts: %d static, %d dynamic", s, d)
	}
	got, ok := r.Get("a")
	if !ok || got.Endpoint != a2.Endpoint || got.Static || got.Expires.IsZero() {
		t.Fatalf("a = %+v", got)
	}
	if e, _ := r.Get("static-1"); !e.Static || !e.Expires.IsZero() {
		t.Fatalf("static = %+v", e)
	}
	list := r.List()
	if len(list) != 3 || !list[0].Static || list[1].ID != "a" || list[2].ID != "b" {
		t.Fatalf("list = %+v", list)
	}

	if removed, err := r.Delete("b"); err != nil || !removed {
		t.Fatalf("delete: %v %v", removed, err)
	}
	if removed, err := r.Delete("b"); err != nil || removed {
		t.Fatalf("second delete: %v %v", removed, err)
	}
	if _, err := r.Delete("static-1"); !errors.Is(err, ErrStatic) {
		t.Fatalf("delete static: %v", err)
	}
	if _, d := r.Counts(); d != 1 {
		t.Fatalf("dynamic after delete = %d", d)
	}
}

func TestUpsertChanged(t *testing.T) {
	r, c := newRegistry(t)
	d := testDevice(t, "d")
	if changed, _ := r.Upsert(d); !changed {
		t.Fatal("new device not reported as changed")
	}
	if changed, _ := r.Upsert(d); changed {
		t.Fatal("identical renewal reported as changed")
	}
	renamed := d
	renamed.Name = "renamed"
	if changed, _ := r.Upsert(renamed); changed {
		t.Fatal("rename reported as changed")
	}
	if e, _ := r.Get("d"); e.Name != "renamed" {
		t.Fatalf("rename not stored: %+v", e)
	}
	for name, mut := range map[string]func(*Device){
		"endpoint": func(x *Device) { x.Endpoint += "-new" },
		"p256dh":   func(x *Device) { x.P256dh = testDevice(t, "k").P256dh },
		"auth":     func(x *Device) { x.Auth = testDevice(t, "k").Auth },
	} {
		cur, _ := r.Get("d")
		next := cur.Device
		mut(&next)
		if changed, _ := r.Upsert(next); !changed {
			t.Errorf("%s change not reported", name)
		}
	}
	// Registering again after the lease ran out is a change: the bridge
	// had stopped delivering.
	c.advance(time.Hour)
	if _, ok := r.Get("d"); ok {
		t.Fatal("expired lease still visible")
	}
	if list := r.List(); len(list) != 0 {
		t.Fatalf("list after expiry: %+v", list)
	}
	if changed, _ := r.Upsert(renamed); !changed {
		t.Fatal("registration after expiry not reported as changed")
	}
}

func TestLeaseExpiryAndRenewal(t *testing.T) {
	static := testDevice(t, "s")
	r, c := newRegistry(t, static)
	a, b := testDevice(t, "a"), testDevice(t, "b")
	_, _ = r.Upsert(a)
	c.advance(30 * time.Minute)
	_, _ = r.Upsert(b)
	c.advance(20 * time.Minute)
	_, _ = r.Upsert(a) // renewal at +50m: lease until +110m

	c.advance(30 * time.Minute) // +80m: b (until +90m) and a still live
	if _, d := r.Counts(); d != 2 {
		t.Fatalf("live leases at +80m: %d", d)
	}
	c.advance(10 * time.Minute) // +90m: b ran out
	if _, ok := r.Get("b"); ok {
		t.Fatal("b visible after its lease ran out")
	}
	if s, d := r.Counts(); s != 1 || d != 1 {
		t.Fatalf("counts at +90m: %d static, %d dynamic", s, d)
	}
	if removed, _ := r.Delete("b"); removed {
		t.Fatal("deleting an expired lease reported as removed")
	}
	_, _ = r.Upsert(b)
	c.advance(time.Hour) // +150m: both ran out, static stays
	if got := r.Prune(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("pruned %v", got)
	}
	if got := r.Prune(); len(got) != 0 {
		t.Fatalf("second prune %v", got)
	}
	if list := r.List(); len(list) != 1 || !list[0].Static {
		t.Fatalf("list after prune: %+v", list)
	}
}

func TestRemoveGone(t *testing.T) {
	static := testDevice(t, "s")
	r, _ := newRegistry(t, static)
	d := testDevice(t, "d")
	_, _ = r.Upsert(d)

	if r.RemoveGone("s", static.Endpoint) {
		t.Fatal("static device removed")
	}
	if r.RemoveGone("d", "https://old.example.org/x") {
		t.Fatal("device removed although endpoint changed")
	}
	if !r.RemoveGone("d", d.Endpoint) {
		t.Fatal("dynamic device not removed")
	}
	if _, ok := r.Get("d"); ok {
		t.Fatal("gone device still registered")
	}
	if _, ok := r.Get("s"); !ok {
		t.Fatal("static device lost")
	}
}

func TestConcurrentUpserts(t *testing.T) {
	r, _ := newRegistry(t)
	var wg sync.WaitGroup
	for i := range 32 {
		d := testDevice(t, fmt.Sprintf("dev-%02d", i))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Upsert(d); err != nil {
				t.Error(err)
			}
			_ = r.List()
			_ = r.Prune()
		}()
	}
	wg.Wait()
	if _, d := r.Counts(); d != 32 {
		t.Fatalf("registered %d devices", d)
	}
}

func TestNew(t *testing.T) {
	d := testDevice(t, "x")
	if _, err := New([]Device{d, d}, time.Hour, nil); err == nil {
		t.Fatal("duplicate static ids accepted")
	}
	bad := d
	bad.Auth = "AA"
	if _, err := New([]Device{bad}, time.Hour, nil); err == nil {
		t.Fatal("invalid static device accepted")
	}
	if _, err := New(nil, 0, nil); err == nil {
		t.Fatal("zero TTL accepted")
	}
}
