package payload

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/prometheus/common/model"
)

var (
	now  = time.Date(2026, 11, 27, 10, 0, 0, 123456789, time.UTC)
	opts = Options{
		WatchdogLabels: map[string]string{"alertname": "Watchdog"},
		Now:            now,
	}
)

func alert(i int, status string) Alert {
	return Alert{
		Status: status,
		Labels: map[string]string{
			"alertname": "HighCPU",
			"severity":  "critical",
			"instance":  fmt.Sprintf("db-%d:9100", i),
			"job":       "node",
		},
		Annotations: map[string]string{"summary": fmt.Sprintf("CPU above 95%% on db-%d for 10m", i)},
		StartsAt:    time.Date(2026, 11, 27, 9, 50, 0, 0, time.UTC),
		Fingerprint: fmt.Sprintf("%016x", i),
	}
}

// messages builds wh and returns its alert messages.
func messages(wh *Webhook, o Options) ([]Encoded, error) {
	res, err := Build(wh, o)
	return res.Messages, err
}

func decode(t *testing.T, e Encoded) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(e.Body, &m); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, e.Body)
	}
	return m
}

func checkParts(t *testing.T, msgs []Encoded) {
	t.Helper()
	for i, m := range msgs {
		if len(m.Body) > MaxMessageSize {
			t.Errorf("message %d is %d bytes", i+1, len(m.Body))
		}
		if m.Message.Part != [2]int{i + 1, len(msgs)} {
			t.Errorf("message %d part = %v", i+1, m.Message.Part)
		}
		d := decode(t, m)
		if d["v"].(float64) != 1 {
			t.Errorf("v = %v", d["v"])
		}
	}
}

func TestSingleAlertShape(t *testing.T) {
	a := alert(1, StatusFiring)
	a.EndsAt = time.Date(2026, 11, 27, 10, 5, 0, 0, time.UTC)
	wh := &Webhook{Version: "4", GroupKey: `{}:{alertname="HighCPU"}`, Alerts: []Alert{a}}
	msgs, err := messages(wh, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("got %d messages", len(msgs))
	}
	got := string(msgs[0].Body)
	want := `{"v":1,"type":"alert","sent":"2026-11-27T10:00:00.123Z","part":[1,1],"items":[` +
		`{"fp":"0000000000000001","st":"firing","name":"HighCPU","sev":"critical",` +
		`"sum":"CPU above 95% on db-1 for 10m","lbl":{"instance":"db-1:9100","job":"node"},` +
		`"start":"2026-11-27T09:50:00Z","end":"2026-11-27T10:05:00Z","gk":"` + GroupKeyHash(wh.GroupKey) + `"}]}`
	if got != want {
		t.Fatalf("body mismatch\n got: %s\nwant: %s", got, want)
	}
	if len(GroupKeyHash("x")) != 16 {
		t.Fatal("gk must be 16 hex chars")
	}
}

func TestZeroEndsAtOmittedAndNoGroupKey(t *testing.T) {
	msgs, err := messages(&Webhook{Alerts: []Alert{alert(1, StatusFiring)}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	it := decode(t, msgs[0])["items"].([]any)[0].(map[string]any)
	if _, ok := it["end"]; ok {
		t.Error("end present for zero endsAt")
	}
	if _, ok := it["gk"]; ok {
		t.Error("gk present for empty groupKey")
	}
	if _, ok := decode(t, msgs[0])["hb"]; ok {
		t.Error("hb present on alert message")
	}
}

func TestResolvedItems(t *testing.T) {
	a := alert(1, StatusResolved)
	a.EndsAt = time.Date(2026, 11, 27, 9, 59, 0, 0, time.UTC)
	msgs, err := messages(&Webhook{Status: "resolved", Alerts: []Alert{a}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	it := msgs[0].Message.Items[0]
	if it.St != StatusResolved || it.End != "2026-11-27T09:59:00Z" {
		t.Fatalf("item = %+v", it)
	}
}

func TestManyAlertsSplitIntoParts(t *testing.T) {
	var alerts []Alert
	for i := range 200 {
		alerts = append(alerts, alert(i, StatusFiring))
	}
	msgs, err := messages(&Webhook{GroupKey: "g", Alerts: alerts}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) < 2 {
		t.Fatalf("expected several parts, got %d", len(msgs))
	}
	checkParts(t, msgs)
	seen := map[string]bool{}
	for _, m := range msgs {
		if m.Message.Type != TypeAlert {
			t.Errorf("type = %s", m.Message.Type)
		}
		for _, it := range m.Message.Items {
			seen[it.FP] = true
			if len(it.Lbl) != 2 || it.Sum == "" {
				t.Errorf("item %s was shrunk unnecessarily", it.FP)
			}
		}
	}
	if len(seen) != 200 {
		t.Fatalf("got %d distinct items, want 200", len(seen))
	}
	// Greedy: every part except the last cannot fit the next item.
	for i := 0; i < len(msgs)-1; i++ {
		next := encodeItem(msgs[i+1].Message.Items[0])
		if len(msgs[i].Body)+1+len(next) <= MaxMessageSize {
			t.Errorf("part %d could have held another item", i+1)
		}
	}
}

func TestOversizedSingleAlert(t *testing.T) {
	a := alert(1, StatusFiring)
	for i := range 20 {
		a.Labels[fmt.Sprintf("label_%02d", i)] = strings.Repeat("v", 500)
	}
	a.Annotations["summary"] = strings.Repeat("é", 1000)
	msgs, err := messages(&Webhook{Alerts: []Alert{a}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, msgs)
	if len(msgs) != 1 || len(msgs[0].Message.Items) != 1 {
		t.Fatalf("item must be kept in one message: %d messages", len(msgs))
	}
	it := msgs[0].Message.Items[0]
	if len(it.Lbl) > MaxLabels {
		t.Errorf("lbl has %d keys", len(it.Lbl))
	}
	for k, v := range it.Lbl {
		if !strings.HasPrefix(k, "label_") {
			continue
		}
		if utf8.RuneCountInString(v) > MaxLabelValue || !strings.HasSuffix(v, Ellipsis) {
			t.Errorf("label %s not truncated: %d chars", k, utf8.RuneCountInString(v))
		}
	}
	// Labels are dropped last-first: the remaining ones are a sorted prefix.
	if _, ok := it.Lbl["instance"]; len(it.Lbl) > 0 && !ok {
		t.Errorf("first label dropped before later ones: %v", it.Lbl)
	}
	if utf8.RuneCountInString(it.Sum) != MaxSummary || !strings.HasSuffix(it.Sum, Ellipsis) {
		t.Errorf("sum: %d chars", utf8.RuneCountInString(it.Sum))
	}
	if it.Name != "HighCPU" || it.FP != "0000000000000001" {
		t.Errorf("identity fields changed: %+v", it)
	}
}

func TestSummaryShortenedAfterLabelsDropped(t *testing.T) {
	a := alert(1, StatusFiring)
	a.Labels["zz"] = strings.Repeat("v", 128)
	// A name long enough that even without labels, a full summary won't fit.
	a.Labels["alertname"] = strings.Repeat("N", 2600)
	a.Annotations["summary"] = strings.Repeat("s", 300)
	msgs, err := messages(&Webhook{Alerts: []Alert{a}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, msgs)
	it := msgs[0].Message.Items[0]
	if it.Lbl != nil {
		t.Errorf("labels should be dropped first: %v", it.Lbl)
	}
	n := utf8.RuneCountInString(it.Sum)
	if n == 0 || n >= MaxSummary || !strings.HasSuffix(it.Sum, Ellipsis) {
		t.Errorf("sum should be shortened, got %d chars", n)
	}
	if it.Name != a.Labels["alertname"] {
		t.Error("name must not be shortened while summary can be")
	}
	// Maximal: one more character would not fit. Packing reserves room for
	// six-digit part numbers, so allow for the difference to "[1,1]".
	slack := len("999999,999999") - len("1,1")
	longer := it
	longer.Sum = Truncate(a.Annotations["summary"], n+1)
	if len(msgs[0].Body)-len(encodeItem(it))+len(encodeItem(longer)) <= MaxMessageSize-slack {
		t.Error("sum was shortened more than necessary")
	}
}

func TestWatchdogSeparation(t *testing.T) {
	wd := Alert{
		Status:      StatusFiring,
		Labels:      map[string]string{"alertname": "Watchdog", "severity": "none"},
		Annotations: map[string]string{"summary": "Alerting pipeline heartbeat. Always firing."},
		StartsAt:    now.Add(-time.Hour),
		Fingerprint: "aaaaaaaaaaaaaaaa",
	}
	wh := &Webhook{Alerts: []Alert{alert(1, StatusFiring), wd, alert(2, StatusResolved)}}
	res, err := Build(wh, opts)
	if err != nil {
		t.Fatal(err)
	}
	msgs := res.Messages
	checkParts(t, msgs)
	if len(msgs) != 1 || msgs[0].Message.Type != TypeAlert || len(msgs[0].Message.Items) != 2 || msgs[0].Message.HB != nil {
		t.Fatalf("want one alert message without the Watchdog, got %d: %s", len(msgs), msgs[0].Body)
	}
	if len(res.Watchdog) != 1 || res.Watchdog[0].FP != "aaaaaaaaaaaaaaaa" || !res.Watchdog[0].Firing() {
		t.Fatalf("watchdog items: %+v", res.Watchdog)
	}

	// Only Watchdog alerts: no messages at all.
	res, _ = Build(&Webhook{Alerts: []Alert{wd}}, opts)
	if len(res.Messages) != 0 || len(res.Watchdog) != 1 {
		t.Fatalf("watchdog-only: %+v", res)
	}

	// All selector labels must match.
	o := opts
	o.WatchdogLabels = map[string]string{"alertname": "Watchdog", "env": "prod"}
	res, _ = Build(&Webhook{Alerts: []Alert{wd}}, o)
	if len(res.Messages) != 1 || res.Messages[0].Message.Type != TypeAlert || len(res.Watchdog) != 0 {
		t.Fatal("partial label match treated as Watchdog")
	}
}

func TestLabelOptions(t *testing.T) {
	a := alert(1, StatusFiring)
	for i := range 10 {
		a.Labels[fmt.Sprintf("a%02d", i)] = "v"
	}
	a.Labels["namespace"] = "prod"
	a.Labels["pod"] = "api-0"
	a.Labels["prometheus"] = "monitoring/k8s"
	lo := LabelOptions{
		Drop:     []string{"prometheus", "a00", "alertname"},
		Priority: []string{"pod", "namespace", "missing", "a00"},
	}
	it := toItem(a, "", now, lo)
	if len(it.Lbl) != MaxLabels {
		t.Fatalf("lbl has %d keys", len(it.Lbl))
	}
	want := []string{"pod", "namespace", "a01", "a02", "a03", "a04", "a05", "a06"}
	if !slices.Equal(it.lblOrder, want) {
		t.Fatalf("order = %v, want %v", it.lblOrder, want)
	}
	if _, ok := it.Lbl["prometheus"]; ok || it.Name != "HighCPU" {
		t.Fatalf("drop: %+v", it)
	}

	// Oversized: labels go from the end of the priority order.
	for _, k := range want {
		a.Labels[k] = strings.Repeat("x", 500)
	}
	a.Labels["alertname"] = strings.Repeat("N", 2400)
	res, err := Build(&Webhook{Alerts: []Alert{a}}, Options{Labels: lo, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	checkParts(t, res.Messages)
	got := res.Messages[0].Message.Items[0].Lbl
	if len(got) == 0 || len(got) == MaxLabels {
		t.Fatalf("expected some labels dropped, got %v", got)
	}
	for _, k := range want[:len(got)] {
		if _, ok := got[k]; !ok {
			t.Fatalf("kept %v, want the first %d of %v", got, len(got), want)
		}
	}
}

func TestHeartbeatMessage(t *testing.T) {
	age := int64(42)
	fps := make([]string, MaxWatchdogFingerprints+5)
	for i := range fps {
		fps[i] = fmt.Sprintf("%016x", i)
	}
	e, err := HeartbeatMessage(now, ReasonRequest, "abc-1.2_x", Watchdog{St: WatchdogFiring, Age: &age, Interval: 360, Timeout: 1440, FPs: fps})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Body) > MaxMessageSize {
		t.Fatalf("ping is %d bytes", len(e.Body))
	}
	d := decode(t, e)
	if d["type"] != TypeHeartbeat || d["part"].([]any)[0].(float64) != 1 || len(d["items"].([]any)) != 0 {
		t.Errorf("envelope: %s", e.Body)
	}
	hb := d["hb"].(map[string]any)
	wd := hb["wd"].(map[string]any)
	if _, ok := hb["interval"]; ok || hb["reason"] != "request" || hb["req"] != "abc-1.2_x" ||
		wd["st"] != "firing" || wd["age"].(float64) != 42 || wd["interval"].(float64) != 360 || wd["timeout"].(float64) != 1440 {
		t.Errorf("hb: %s", e.Body)
	}
	if n := len(wd["fps"].([]any)); n != MaxWatchdogFingerprints {
		t.Errorf("fps: %d, want %d", n, MaxWatchdogFingerprints)
	}

	// Unknown, change: no age, no fps, no req.
	e, _ = HeartbeatMessage(now, ReasonChange, "", Watchdog{St: WatchdogUnknown, Interval: 360, Timeout: 1440})
	for _, k := range []string{`"age"`, `"fps"`, `"req"`, `"hb":{"interval"`} {
		if strings.Contains(string(e.Body), k) {
			t.Errorf("unknown heartbeat has %s: %s", k, e.Body)
		}
	}
	if !strings.Contains(string(e.Body), `"reason":"change"`) {
		t.Errorf("reason missing: %s", e.Body)
	}

	if _, err := HeartbeatMessage(now, ReasonRequest, "bad id!", Watchdog{}); err == nil {
		t.Error("invalid req accepted")
	}
}

func TestValidReq(t *testing.T) {
	for s, want := range map[string]bool{
		"":                      false,
		"a":                     true,
		"3f6c0e2a":              true,
		"A-Z_a.z-09":            true,
		"with space":            false,
		"slash/":                false,
		"é":                     false,
		strings.Repeat("x", 64): true,
		strings.Repeat("x", 65): false,
	} {
		if ValidReq(s) != want {
			t.Errorf("ValidReq(%q) = %v", s, !want)
		}
	}
}

func TestEmptyWebhook(t *testing.T) {
	msgs, err := messages(&Webhook{}, opts)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("got %d messages, err %v", len(msgs), err)
	}
}

func TestTestMessage(t *testing.T) {
	m, err := Test(now)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"v":1,"type":"test","sent":"2026-11-27T10:00:00.123Z","part":[1,1],"items":[]}`
	if string(m.Body) != want {
		t.Fatalf("got %s", m.Body)
	}
}

func TestFieldTruncation(t *testing.T) {
	a := alert(1, StatusFiring)
	a.Annotations = map[string]string{"description": strings.Repeat("d", 300)}
	for i := range 12 {
		a.Labels[fmt.Sprintf("k%02d", i)] = "v"
	}
	a.Labels["instance"] = strings.Repeat("i", 200)
	it := toItem(a, "", now, LabelOptions{})
	if utf8.RuneCountInString(it.Sum) != MaxSummary || !strings.HasPrefix(it.Sum, "ddd") || !strings.HasSuffix(it.Sum, Ellipsis) {
		t.Errorf("sum from description: %q", it.Sum)
	}
	if len(it.Lbl) != MaxLabels {
		t.Errorf("lbl has %d keys", len(it.Lbl))
	}
	if _, ok := it.Lbl["alertname"]; ok {
		t.Error("alertname in lbl")
	}
	if _, ok := it.Lbl["severity"]; ok {
		t.Error("severity in lbl")
	}
	if Truncate("abc", 3) != "abc" || Truncate("abcd", 3) != "ab…" {
		t.Error("Truncate")
	}
}

func TestNoHTMLEscaping(t *testing.T) {
	a := alert(1, StatusFiring)
	a.Annotations["summary"] = "a < b && c > d"
	msgs, _ := messages(&Webhook{Alerts: []Alert{a}}, opts)
	if !strings.Contains(string(msgs[0].Body), "a < b && c > d") {
		t.Fatalf("HTML escaped: %s", msgs[0].Body)
	}
}

func TestFingerprintFallback(t *testing.T) {
	for _, ls := range []map[string]string{
		nil,
		{"foo": "bar"},
		{"alertname": "HighCPU", "instance": "db-1:9100", "job": "node", "severity": "critical"},
	} {
		mls := model.LabelSet{}
		for k, v := range ls {
			mls[model.LabelName(k)] = model.LabelValue(v)
		}
		if got, want := Fingerprint(ls), mls.Fingerprint().String(); got != want {
			t.Errorf("Fingerprint(%v) = %s, want %s", ls, got, want)
		}
	}
	if it := toItem(Alert{Labels: map[string]string{"foo": "bar"}}, "", now, LabelOptions{}); it.FP != Fingerprint(map[string]string{"foo": "bar"}) {
		t.Errorf("missing fingerprint not computed: %q", it.FP)
	}
}
