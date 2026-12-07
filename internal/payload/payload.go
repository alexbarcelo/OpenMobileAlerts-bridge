// Package payload converts Alertmanager webhook notifications into OMA v1
// push messages (see docs/protocol.md).
package payload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Protocol constants.
const (
	Version        = 1
	MaxMessageSize = 3000
	MaxSummary     = 256
	MaxLabels      = 8
	MaxLabelValue  = 128
	Ellipsis       = "…"
)

// Message types.
const (
	TypeAlert     = "alert"
	TypeHeartbeat = "heartbeat"
	TypeTest      = "test"
)

// Alert states.
const (
	StatusFiring   = "firing"
	StatusResolved = "resolved"
)

// sentLayout is RFC 3339 in UTC with millisecond precision, so that messages
// built within the same second still order correctly.
const sentLayout = "2006-01-02T15:04:05.000Z07:00"

// Webhook is the Alertmanager webhook payload (version 4).
type Webhook struct {
	Version           string            `json:"version"`
	GroupKey          string            `json:"groupKey"`
	TruncatedAlerts   int               `json:"truncatedAlerts"`
	Status            string            `json:"status"`
	Receiver          string            `json:"receiver"`
	GroupLabels       map[string]string `json:"groupLabels"`
	CommonLabels      map[string]string `json:"commonLabels"`
	CommonAnnotations map[string]string `json:"commonAnnotations"`
	ExternalURL       string            `json:"externalURL"`
	Alerts            []Alert           `json:"alerts"`
}

// Alert is one alert inside a webhook payload.
type Alert struct {
	Status       string            `json:"status"`
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt"`
	GeneratorURL string            `json:"generatorURL"`
	Fingerprint  string            `json:"fingerprint"`
}

// Message is an OMA v1 push message.
type Message struct {
	V     int        `json:"v"`
	Type  string     `json:"type"`
	Sent  string     `json:"sent"`
	Part  [2]int     `json:"part"`
	HB    *Heartbeat `json:"hb,omitempty"`
	Items []Item     `json:"items"`
}

// Heartbeat carries heartbeat metadata.
type Heartbeat struct {
	// Reason says why the heartbeat was sent: ReasonRequest, ReasonRegister
	// or ReasonChange.
	Reason string `json:"reason"`
	// Req echoes the request identifier of a ReasonRequest heartbeat.
	Req string `json:"req,omitempty"`
	// WD reports the state of the Watchdog alert as seen by the bridge.
	WD *Watchdog `json:"wd,omitempty"`
}

// Heartbeat reasons.
const (
	// ReasonRequest answers POST /api/v1/devices/{id}/heartbeat.
	ReasonRequest = "request"
	// ReasonRegister answers a new registration or a changed subscription.
	ReasonRegister = "register"
	// ReasonChange reports a change of the aggregate Watchdog state.
	ReasonChange = "change"
)

// Watchdog states reported in heartbeats.
const (
	WatchdogFiring   = StatusFiring
	WatchdogResolved = StatusResolved
	// WatchdogSilent: no Watchdog received within the timeout.
	WatchdogSilent  = "silent"
	WatchdogUnknown = "unknown"
)

// MaxWatchdogFingerprints caps wd.fps so heartbeats stay small.
const MaxWatchdogFingerprints = 16

// Watchdog is the Watchdog section of a heartbeat.
type Watchdog struct {
	// St is "firing", "resolved", "silent" or "unknown".
	St string `json:"st"`
	// Age is the number of seconds since the bridge last received the
	// stalest Watchdog alert in state St. Omitted when there is none.
	Age *int64 `json:"age,omitempty"`
	// Interval is the number of seconds expected between Watchdog webhooks.
	Interval int64 `json:"interval"`
	// Timeout is the number of seconds after which a Watchdog that is not
	// received counts as silent.
	Timeout int64 `json:"timeout"`
	// FPs are the fingerprints of the Watchdog alerts seen, so receivers can
	// exclude them when reconciling with Alertmanager.
	FPs []string `json:"fps,omitempty"`
}

// Item is one alert inside a Message.
type Item struct {
	FP    string            `json:"fp"`
	St    string            `json:"st"`
	Name  string            `json:"name"`
	Sev   string            `json:"sev,omitempty"`
	Sum   string            `json:"sum,omitempty"`
	Lbl   map[string]string `json:"lbl,omitempty"`
	Start string            `json:"start"`
	End   string            `json:"end,omitempty"`
	GK    string            `json:"gk,omitempty"`

	// lblOrder is the priority order of the Lbl keys; fit drops labels from
	// its end. Nil means byte-wise ascending key order.
	lblOrder []string
}

// Firing reports whether the item is firing.
func (it Item) Firing() bool { return it.St == StatusFiring }

// Options configure Build.
type Options struct {
	// WatchdogLabels select Watchdog alerts, which Build leaves out; all must
	// match by equality. An empty map disables Watchdog detection.
	WatchdogLabels map[string]string
	// Labels selects and orders the labels sent in lbl.
	Labels LabelOptions
	// Now is the build time; zero means time.Now().
	Now time.Time
}

// LabelOptions select and order the labels of an item.
type LabelOptions struct {
	// Drop lists labels that are never sent.
	Drop []string
	// Priority lists labels to keep first, in this order. The remaining
	// labels follow in byte-wise ascending order. At most MaxLabels are
	// kept, and an oversized item loses labels from the end of this order.
	Priority []string
}

// Result is the outcome of Build.
type Result struct {
	// Messages are the alert messages to deliver, in part order.
	Messages []Encoded
	// Watchdog holds the webhook's Watchdog alerts as items. They are never
	// delivered as alerts; the bridge tracks their state instead.
	Watchdog []Item
}

// Encoded is a message together with its JSON encoding.
type Encoded struct {
	Message Message
	Body    []byte
}

// Build converts a webhook into OMA v1 alert messages. Watchdog alerts are
// returned separately in Result.Watchdog and never become alert messages.
func Build(wh *Webhook, opts Options) (Result, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	gk := GroupKeyHash(wh.GroupKey)

	var res Result
	var alerts []Item
	for _, a := range wh.Alerts {
		it := toItem(a, gk, now, opts.Labels)
		if IsWatchdog(a.Labels, opts.WatchdogLabels) {
			res.Watchdog = append(res.Watchdog, it)
		} else {
			alerts = append(alerts, it)
		}
	}
	if len(alerts) == 0 {
		return res, nil
	}

	base := Message{V: Version, Type: TypeAlert, Sent: FormatSent(now)}
	groups, err := pack(base, alerts)
	if err != nil {
		return Result{}, err
	}
	res.Messages = make([]Encoded, 0, len(groups))
	for i, group := range groups {
		m := base
		m.Part = [2]int{i + 1, len(groups)}
		m.Items = group
		body, err := Encode(m)
		if err != nil {
			return Result{}, err
		}
		res.Messages = append(res.Messages, Encoded{Message: m, Body: body})
	}
	return res, nil
}

// MaxReqLength is the maximum length of a heartbeat request identifier.
const MaxReqLength = 64

// ValidReq reports whether s is a valid heartbeat request identifier:
// 1–64 chars of A-Z a-z 0-9 - _ .
func ValidReq(s string) bool {
	if s == "" || len(s) > MaxReqLength {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// HeartbeatMessage builds a "heartbeat" message carrying the Watchdog state.
// reason is one of the Reason constants; req is echoed (only meaningful with
// ReasonRequest) and must be empty or valid (see ValidReq).
func HeartbeatMessage(now time.Time, reason, req string, wd Watchdog) (Encoded, error) {
	if req != "" && !ValidReq(req) {
		return Encoded{}, fmt.Errorf("invalid heartbeat request id")
	}
	if len(wd.FPs) > MaxWatchdogFingerprints {
		wd.FPs = wd.FPs[:MaxWatchdogFingerprints]
	}
	m := Message{
		V:     Version,
		Type:  TypeHeartbeat,
		Sent:  FormatSent(now),
		Part:  [2]int{1, 1},
		HB:    &Heartbeat{Reason: reason, Req: req, WD: &wd},
		Items: []Item{},
	}
	body, err := Encode(m)
	return Encoded{Message: m, Body: body}, err
}

// Test builds a "test" message.
func Test(now time.Time) (Encoded, error) {
	m := Message{V: Version, Type: TypeTest, Sent: FormatSent(now), Part: [2]int{1, 1}, Items: []Item{}}
	body, err := Encode(m)
	return Encoded{Message: m, Body: body}, err
}

// FormatSent formats a build time for the "sent" field.
func FormatSent(t time.Time) string { return t.UTC().Format(sentLayout) }

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Encode serialises a message as compact JSON without HTML escaping.
func Encode(m Message) ([]byte, error) {
	if m.Items == nil {
		m.Items = []Item{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func encodeItem(it Item) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(it); err != nil {
		// Item only contains strings and string maps; this cannot fail.
		panic(fmt.Sprintf("payload: encode item: %v", err))
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// IsWatchdog reports whether labels match every selector label.
func IsWatchdog(labels, selector map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if lv, ok := labels[k]; !ok || lv != v {
			return false
		}
	}
	return true
}

// GroupKeyHash returns the first 16 hex chars of SHA-256(groupKey), or ""
// for an empty group key.
func GroupKeyHash(groupKey string) string {
	if groupKey == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(groupKey))
	return hex.EncodeToString(sum[:])[:16]
}

// toItem converts one webhook alert into an item, applying the label
// selection and field-level truncation rules.
func toItem(a Alert, gk string, now time.Time, lo LabelOptions) Item {
	fp := a.Fingerprint
	if fp == "" {
		fp = Fingerprint(a.Labels)
	}
	st := a.Status
	if st != StatusFiring && st != StatusResolved {
		st = StatusFiring
		if !a.EndsAt.IsZero() && !a.EndsAt.After(now) {
			st = StatusResolved
		}
	}
	it := Item{
		FP:    fp,
		St:    st,
		Name:  a.Labels["alertname"],
		Sev:   a.Labels["severity"],
		Start: formatTime(a.StartsAt),
		GK:    gk,
	}
	if !a.EndsAt.IsZero() {
		it.End = formatTime(a.EndsAt)
	}
	sum := strings.TrimSpace(a.Annotations["summary"])
	if sum == "" {
		sum = strings.TrimSpace(a.Annotations["description"])
	}
	it.Sum = Truncate(sum, MaxSummary)

	keys := labelOrder(a.Labels, lo)
	if len(keys) > MaxLabels {
		keys = keys[:MaxLabels]
	}
	if len(keys) > 0 {
		it.Lbl = make(map[string]string, len(keys))
		for _, k := range keys {
			it.Lbl[k] = Truncate(a.Labels[k], MaxLabelValue)
		}
		it.lblOrder = keys
	}
	return it
}

// labelOrder returns the label names to send, most important first: the
// priority labels present (in priority order), then the others in
// byte-wise ascending order. alertname, severity and dropped labels are
// left out.
func labelOrder(labels map[string]string, lo LabelOptions) []string {
	skip := func(k string) bool {
		return k == "alertname" || k == "severity" || slices.Contains(lo.Drop, k)
	}
	keys := make([]string, 0, len(labels))
	for _, k := range lo.Priority {
		if _, ok := labels[k]; ok && !skip(k) && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	nPrio := len(keys)
	for k := range labels {
		if !skip(k) && !slices.Contains(lo.Priority, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys[nPrio:])
	return keys
}

// Truncate shortens s to at most n characters (runes). When shortened, the
// last character is "…".
func Truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	runes := []rune(s)
	return string(runes[:n-1]) + Ellipsis
}

// pack greedily groups items into messages whose encoding (with base as the
// envelope) stays within MaxMessageSize.
func pack(base Message, items []Item) ([][]Item, error) {
	// Measure the envelope with the widest plausible part numbers, so that
	// filling in the real ones can only shrink the message.
	env := base
	env.Part = [2]int{999999, 999999}
	env.Items = []Item{}
	envBytes, err := Encode(env)
	if err != nil {
		return nil, err
	}
	limit := MaxMessageSize - len(envBytes) // bytes available inside "[]"

	var groups [][]Item
	var cur []Item
	curLen := 0
	for _, it := range items {
		it, n := fit(it, limit)
		add := n
		if len(cur) > 0 {
			add++ // comma
		}
		if len(cur) > 0 && curLen+add > limit {
			groups = append(groups, cur)
			cur, curLen, add = nil, 0, n
		}
		cur = append(cur, it)
		curLen += add
	}
	if len(cur) > 0 {
		groups = append(groups, cur)
	}
	return groups, nil
}

// fit shrinks a single item until its encoding is at most limit bytes:
// first labels are dropped (least important first, see labelOrder), then
// the summary is shortened.
// As a last resort the name and severity are shortened. The item is never
// dropped. It returns the item and its encoded length.
func fit(it Item, limit int) (Item, int) {
	n := len(encodeItem(it))
	if n <= limit {
		return it, n
	}
	if len(it.Lbl) > 0 {
		keys := it.lblOrder
		if len(keys) != len(it.Lbl) {
			keys = slices.Sorted(maps.Keys(it.Lbl))
		}
		it.Lbl = maps.Clone(it.Lbl)
		for i := len(keys) - 1; i >= 0 && n > limit; i-- {
			delete(it.Lbl, keys[i])
			if len(it.Lbl) == 0 {
				it.Lbl = nil
			}
			n = len(encodeItem(it))
		}
	}
	for _, field := range []*string{&it.Sum, &it.Name, &it.Sev} {
		if n <= limit {
			break
		}
		*field = shrink(&it, field, limit)
		n = len(encodeItem(it))
	}
	return it, n
}

// shrink returns the longest truncation of *field (ending in "…") for which
// *it encodes within limit, or "" if none does. field must point into *it.
func shrink(it *Item, field *string, limit int) string {
	orig := *field
	runes := utf8.RuneCountInString(orig)
	fits := func(k int) bool {
		*field = Truncate(orig, k)
		ok := len(encodeItem(*it)) <= limit
		*field = orig
		return ok
	}
	// Largest k in [1, runes-1] that fits; truncations are monotonic in size.
	lo, hi := 0, runes-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if fits(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo == 0 {
		return ""
	}
	return Truncate(orig, lo)
}

// Fingerprint computes the Alertmanager/Prometheus label set fingerprint
// (FNV-1a 64 over sorted name/value pairs), formatted as 16 hex chars. It is
// only used when a webhook alert lacks the fingerprint field.
func Fingerprint(labels map[string]string) string {
	const (
		offset64      = 14695981039346656037
		prime64       = 1099511628211
		separatorByte = 255
	)
	names := make([]string, 0, len(labels))
	for k := range labels {
		names = append(names, k)
	}
	sort.Strings(names)
	var sum uint64 = offset64
	add := func(s string) {
		for i := 0; i < len(s); i++ {
			sum ^= uint64(s[i])
			sum *= prime64
		}
	}
	addByte := func(b byte) {
		sum ^= uint64(b)
		sum *= prime64
	}
	for _, k := range names {
		add(k)
		addByte(separatorByte)
		add(labels[k])
		addByte(separatorByte)
	}
	return fmt.Sprintf("%016x", sum)
}
