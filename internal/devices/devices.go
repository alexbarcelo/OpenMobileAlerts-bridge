// Package devices keeps the set of push subscriptions the bridge delivers to.
//
// Devices come from two sources: static devices declared in the config file
// and dynamic devices registered through the HTTP API. Dynamic devices are
// leases held in memory: a registration is valid for the registry's TTL and
// must be renewed by registering again. Nothing is persisted, so after a
// restart dynamic devices are known again once they renew.
package devices

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Device is one push subscription. The JSON and YAML shapes are identical to
// the body of POST /api/v1/devices.
type Device struct {
	ID       string `json:"id" yaml:"id"`
	Name     string `json:"name" yaml:"name"`
	Endpoint string `json:"endpoint" yaml:"endpoint"`
	P256dh   string `json:"p256dh" yaml:"p256dh"`
	Auth     string `json:"auth" yaml:"auth"`
}

// Limits applied by Validate.
const (
	MaxIDLength   = 128
	MaxNameLength = 256
	MaxURLLength  = 4096
)

// ErrStatic is returned when an API call tries to modify a static device.
var ErrStatic = errors.New("device is defined statically in the configuration")

// Validate checks that the device is usable for Web Push delivery.
func (d Device) Validate() error {
	if d.ID == "" {
		return errors.New("id is required")
	}
	if len(d.ID) > MaxIDLength {
		return fmt.Errorf("id longer than %d characters", MaxIDLength)
	}
	for _, r := range d.ID {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return errors.New("id may only contain letters, digits, '-', '_' and '.'")
		}
	}
	if len(d.Name) > MaxNameLength {
		return fmt.Errorf("name longer than %d characters", MaxNameLength)
	}
	if d.Endpoint == "" {
		return errors.New("endpoint is required")
	}
	if len(d.Endpoint) > MaxURLLength {
		return fmt.Errorf("endpoint longer than %d characters", MaxURLLength)
	}
	u, err := url.Parse(d.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("endpoint must be an absolute http(s) URL")
	}
	if _, err := d.PublicKey(); err != nil {
		return err
	}
	if _, err := d.AuthSecret(); err != nil {
		return err
	}
	return nil
}

// PublicKey decodes p256dh into a P-256 public key.
func (d Device) PublicKey() (*ecdh.PublicKey, error) {
	raw, err := DecodeBase64(d.P256dh)
	if err != nil {
		return nil, errors.New("p256dh is not valid base64url")
	}
	pk, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, errors.New("p256dh is not an uncompressed P-256 point")
	}
	return pk, nil
}

// AuthSecret decodes the 16 byte auth secret.
func (d Device) AuthSecret() ([]byte, error) {
	raw, err := DecodeBase64(d.Auth)
	if err != nil {
		return nil, errors.New("auth is not valid base64url")
	}
	if len(raw) != 16 {
		return nil, errors.New("auth must decode to 16 bytes")
	}
	return raw, nil
}

// DecodeBase64 decodes base64url, tolerating padding and the standard
// alphabet, since push clients are not always strict about it.
func DecodeBase64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	s = strings.NewReplacer("+", "-", "/", "_").Replace(s)
	return base64.RawURLEncoding.DecodeString(s)
}

// Entry is a device together with its origin.
type Entry struct {
	Device
	Static bool
	// Expires is when the lease of a dynamic device runs out; zero for
	// static devices.
	Expires time.Time
}

// lease is a dynamic device and the end of its registration.
type lease struct {
	Device
	expires time.Time
}

// Registry holds static devices and leased dynamic devices. It is safe for
// concurrent use.
type Registry struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.RWMutex
	static  map[string]Device
	dynamic map[string]lease
}

// New creates a registry with the given static devices. Dynamic devices
// registered later are leased for ttl. now is the clock (time.Now if nil).
func New(static []Device, ttl time.Duration, now func() time.Time) (*Registry, error) {
	if ttl <= 0 {
		return nil, errors.New("registration TTL must be positive")
	}
	if now == nil {
		now = time.Now
	}
	r := &Registry{
		ttl:     ttl,
		now:     now,
		static:  make(map[string]Device),
		dynamic: make(map[string]lease),
	}
	for _, d := range static {
		if err := d.Validate(); err != nil {
			return nil, fmt.Errorf("static device %q: %w", d.ID, err)
		}
		if _, dup := r.static[d.ID]; dup {
			return nil, fmt.Errorf("static device %q defined twice", d.ID)
		}
		r.static[d.ID] = d
	}
	return r, nil
}

// TTL returns the lease length of dynamic devices.
func (r *Registry) TTL() time.Duration { return r.ttl }

// Upsert registers or renews a dynamic device, leasing it for the TTL from
// now. changed reports whether the device is new, its previous lease had run
// out, or its subscription (endpoint, p256dh or auth) differs; a renewal
// that only changes the name is not a change.
func (r *Registry) Upsert(d Device) (changed bool, err error) {
	if err := d.Validate(); err != nil {
		return false, err
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.static[d.ID]; ok {
		return false, ErrStatic
	}
	prev, existed := r.dynamic[d.ID]
	changed = !existed || !now.Before(prev.expires) ||
		prev.Endpoint != d.Endpoint || prev.P256dh != d.P256dh || prev.Auth != d.Auth
	r.dynamic[d.ID] = lease{Device: d, expires: now.Add(r.ttl)}
	return changed, nil
}

// Delete removes a dynamic device. It reports whether a live lease existed.
func (r *Registry) Delete(id string) (bool, error) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.static[id]; ok {
		return false, ErrStatic
	}
	l, ok := r.dynamic[id]
	delete(r.dynamic, id)
	return ok && now.Before(l.expires), nil
}

// RemoveGone handles a device whose push endpoint no longer exists. Dynamic
// devices are deleted, but only if they still point at endpoint (the device
// may have re-registered meanwhile). Static devices are kept. It reports
// whether a device was removed.
func (r *Registry) RemoveGone(id, endpoint string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.dynamic[id]
	if !ok || l.Endpoint != endpoint {
		return false
	}
	delete(r.dynamic, id)
	return true
}

// Prune removes the dynamic devices whose lease has run out and returns
// their ids, sorted. Expired devices are already invisible to Get, List and
// Counts; Prune releases their memory.
func (r *Registry) Prune() []string {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for id, l := range r.dynamic {
		if !now.Before(l.expires) {
			delete(r.dynamic, id)
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Get returns a device by id, unless its lease has run out.
func (r *Registry) Get(id string) (Entry, bool) {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d, ok := r.static[id]; ok {
		return Entry{Device: d, Static: true}, true
	}
	if l, ok := r.dynamic[id]; ok && now.Before(l.expires) {
		return Entry{Device: l.Device, Expires: l.expires}, true
	}
	return Entry{}, false
}

// List returns all devices with a live lease, static first, each group
// sorted by id.
func (r *Registry) List() []Entry {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, len(r.static)+len(r.dynamic))
	for _, d := range sorted(r.static) {
		out = append(out, Entry{Device: d, Static: true})
	}
	for _, l := range sorted(r.dynamic) {
		if now.Before(l.expires) {
			out = append(out, Entry{Device: l.Device, Expires: l.expires})
		}
	}
	return out
}

// Counts returns the number of static devices and of dynamic devices with
// a live lease.
func (r *Registry) Counts() (static, dynamic int) {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, l := range r.dynamic {
		if now.Before(l.expires) {
			dynamic++
		}
	}
	return len(r.static), dynamic
}

func sorted[T any](m map[string]T) []T {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]T, 0, len(m))
	for _, id := range ids {
		out = append(out, m[id])
	}
	return out
}
