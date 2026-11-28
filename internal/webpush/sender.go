package webpush

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/alexbarcelo/openmobilealerts-bridge/internal/devices"
)

// Class classifies the outcome of a push.
type Class int

const (
	// OK means the push service accepted the message (2xx).
	OK Class = iota
	// Gone means the subscription no longer exists (404, 410).
	Gone
	// Transient means the push may succeed if retried later (network error,
	// 429, 5xx).
	Transient
	// Permanent means retrying will not help (other 4xx, invalid keys, ...).
	Permanent
)

func (c Class) String() string {
	switch c {
	case OK:
		return "ok"
	case Gone:
		return "gone"
	case Transient:
		return "transient"
	case Permanent:
		return "permanent"
	}
	return "unknown"
}

// Classify maps an HTTP status code from a push service to a Class.
func Classify(status int) Class {
	switch {
	case status >= 200 && status < 300:
		return OK
	case status == http.StatusNotFound || status == http.StatusGone:
		return Gone
	case status == http.StatusTooManyRequests || status >= 500:
		return Transient
	default:
		return Permanent
	}
}

// Urgency values (RFC 8030 §5.3).
const (
	UrgencyVeryLow = "very-low"
	UrgencyLow     = "low"
	UrgencyNormal  = "normal"
	UrgencyHigh    = "high"
)

// Options control a single push.
type Options struct {
	TTL     time.Duration
	Urgency string
	// Topic, if set, lets the push service replace an undelivered message
	// with the same topic by this one (RFC 8030 §5.4). At most 32 characters
	// of the base64url alphabet.
	Topic string
}

// ValidTopic reports whether s is a valid Topic header value.
func ValidTopic(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Result describes the outcome of a push.
type Result struct {
	Class Class
	// Status is the HTTP status code, or 0 if no response was received.
	Status int
	// Err holds the network or encryption error, or a description of the
	// push service's error response.
	Err error
	// RetryAfter is the delay requested by the push service's Retry-After
	// header (429, 503), or 0.
	RetryAfter time.Duration
}

// StatusLabel returns the HTTP status as a string, or "error" when no
// response was received. Intended for metric labels.
func (r Result) StatusLabel() string {
	if r.Status == 0 {
		return "error"
	}
	return strconv.Itoa(r.Status)
}

// Sender encrypts and delivers push messages.
type Sender struct {
	Keys    *VAPIDKeys
	Subject string
	Client  *http.Client
	// Now is used for VAPID token expiry; defaults to time.Now.
	Now func() time.Time
}

// defaultClient is used when Sender.Client is nil. Push services answer
// directly; a redirect is reported as a permanent failure rather than
// followed, so the request (and its VAPID token) only goes to the endpoint.
var defaultClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// NewSender returns a Sender with the default HTTP client.
func NewSender(keys *VAPIDKeys, subject string) *Sender {
	return &Sender{Keys: keys, Subject: subject, Client: defaultClient}
}

// Send encrypts payload for dev and POSTs it to the device's endpoint.
func (s *Sender) Send(ctx context.Context, dev devices.Device, payload []byte, opts Options) Result {
	uaPublic, err := dev.PublicKey()
	if err != nil {
		return Result{Class: Permanent, Err: err}
	}
	authSecret, err := dev.AuthSecret()
	if err != nil {
		return Result{Class: Permanent, Err: err}
	}
	body, err := Encrypt(payload, uaPublic, authSecret)
	if err != nil {
		return Result{Class: Permanent, Err: err}
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	authz, err := s.Keys.Authorization(dev.Endpoint, s.Subject, now())
	if err != nil {
		return Result{Class: Permanent, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dev.Endpoint, bytes.NewReader(body))
	if err != nil {
		return Result{Class: Permanent, Err: err}
	}
	ttl := int64(opts.TTL / time.Second)
	if ttl < 0 {
		ttl = 0
	}
	urgency := opts.Urgency
	if urgency == "" {
		urgency = UrgencyNormal
	}
	req.Header.Set("TTL", strconv.FormatInt(ttl, 10))
	req.Header.Set("Urgency", urgency)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", authz)
	if opts.Topic != "" {
		if !ValidTopic(opts.Topic) {
			return Result{Class: Permanent, Err: fmt.Errorf("invalid topic %q", opts.Topic)}
		}
		req.Header.Set("Topic", opts.Topic)
	}

	client := s.Client
	if client == nil {
		client = defaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return Result{Class: Transient, Err: err}
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	res := Result{Class: Classify(resp.StatusCode), Status: resp.StatusCode}
	if res.Class != OK {
		res.Err = fmt.Errorf("push service returned %s: %s", resp.Status, bytes.TrimSpace(snippet))
	}
	if res.Class == Transient {
		res.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), now())
	}
	return res
}

// parseRetryAfter parses a Retry-After value (delay in seconds or HTTP date).
func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(min(secs, int64(24*time.Hour/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}
