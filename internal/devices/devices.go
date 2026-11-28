// Package devices keeps the set of push subscriptions the bridge delivers to.
//
// Devices come from two sources: static devices declared in the config file
// and dynamic devices registered through the HTTP API. Dynamic devices are
// persisted atomically to a JSON file so they survive restarts.
package devices

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/fsutil"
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
}

// Registry holds static and dynamic devices. It is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	path    string
	static  map[string]Device
	dynamic map[string]Device
}

type fileFormat struct {
	Devices []Device `json:"devices"`
}

// New creates a registry with the given static devices and loads dynamic
// devices from path (a missing file means no dynamic devices). An empty path
// disables persistence. Stored devices that are invalid or whose id is now
// used by a static device are skipped with a warning on log (which may be
// nil); they disappear from the file on the next save.
func New(path string, static []Device, log *slog.Logger) (*Registry, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	r := &Registry{
		path:    path,
		static:  make(map[string]Device),
		dynamic: make(map[string]Device),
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
	if path == "" {
		return r, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for i, d := range f.Devices {
		if err := d.Validate(); err != nil {
			log.Warn("ignoring invalid stored device", "file", path, "index", i, "device", d.ID, "err", err)
			continue
		}
		if _, isStatic := r.static[d.ID]; isStatic {
			log.Warn("ignoring stored device shadowed by a static device", "file", path, "device", d.ID)
			continue
		}
		if _, dup := r.dynamic[d.ID]; dup {
			log.Warn("ignoring duplicate stored device", "file", path, "device", d.ID)
			continue
		}
		r.dynamic[d.ID] = d
	}
	return r, nil
}

// Upsert inserts or replaces a dynamic device and persists the result.
func (r *Registry) Upsert(d Device) error {
	if err := d.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.static[d.ID]; ok {
		return ErrStatic
	}
	prev, existed := r.dynamic[d.ID]
	r.dynamic[d.ID] = d
	if err := r.saveLocked(); err != nil {
		if existed {
			r.dynamic[d.ID] = prev
		} else {
			delete(r.dynamic, d.ID)
		}
		return err
	}
	return nil
}

// Delete removes a dynamic device. It reports whether the device existed.
func (r *Registry) Delete(id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.static[id]; ok {
		return false, ErrStatic
	}
	prev, ok := r.dynamic[id]
	if !ok {
		return false, nil
	}
	delete(r.dynamic, id)
	if err := r.saveLocked(); err != nil {
		r.dynamic[id] = prev
		return false, err
	}
	return true, nil
}

// RemoveGone handles a device whose push endpoint no longer exists. Dynamic
// devices are deleted, but only if they still point at endpoint (the device
// may have re-registered meanwhile). Static devices are kept. It reports
// whether a device was removed.
func (r *Registry) RemoveGone(id, endpoint string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.dynamic[id]
	if !ok || d.Endpoint != endpoint {
		return false, nil
	}
	delete(r.dynamic, id)
	if err := r.saveLocked(); err != nil {
		r.dynamic[id] = d
		return false, err
	}
	return true, nil
}

// Get returns a device by id.
func (r *Registry) Get(id string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if d, ok := r.static[id]; ok {
		return Entry{Device: d, Static: true}, true
	}
	if d, ok := r.dynamic[id]; ok {
		return Entry{Device: d}, true
	}
	return Entry{}, false
}

// List returns all devices, static first, each group sorted by id.
func (r *Registry) List() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, len(r.static)+len(r.dynamic))
	for _, d := range sortedDevices(r.static) {
		out = append(out, Entry{Device: d, Static: true})
	}
	for _, d := range sortedDevices(r.dynamic) {
		out = append(out, Entry{Device: d})
	}
	return out
}

// Counts returns the number of static and dynamic devices.
func (r *Registry) Counts() (static, dynamic int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.static), len(r.dynamic)
}

func sortedDevices(m map[string]Device) []Device {
	out := make([]Device, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *Registry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(fileFormat{Devices: sortedDevices(r.dynamic)}, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(r.path, append(data, '\n'), 0o600)
}
