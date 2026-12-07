package setup

import (
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestURI(t *testing.T) {
	for _, c := range []struct {
		token, ext, int, want string
	}{
		{"tok", "", "", "openmobilealerts://setup?v=1&token=tok"},
		{"tok", "https://omabridge.example.org", "", "openmobilealerts://setup?v=1&token=tok&external=https%3A%2F%2Fomabridge.example.org"},
		{"a b&c=d+e", "https://x.org/p?q=1", "http://10.0.0.5:8787", "openmobilealerts://setup?v=1&token=a%20b%26c%3Dd%2Be&external=https%3A%2F%2Fx.org%2Fp%3Fq%3D1&internal=http%3A%2F%2F10.0.0.5%3A8787"},
	} {
		got := URI(c.token, c.ext, c.int)
		if got != c.want {
			t.Errorf("URI(%q, %q, %q) =\n %s\nwant\n %s", c.token, c.ext, c.int, got, c.want)
		}
		// Round trip through a standard URL parser.
		u, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if u.Scheme != Scheme || u.Host != Host || q.Get("v") != "1" || q.Get("token") != c.token || q.Get("external") != c.ext || q.Get("internal") != c.int {
			t.Errorf("round trip of %s: %v %v %v", got, u.Scheme, u.Host, q)
		}
	}
}

func TestRender(t *testing.T) {
	var b strings.Builder
	if err := Render(&b, URI("secret-token", "https://omabridge.example.org", "")); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	width := utf8.RuneCountInString(lines[0])
	// Square: width modules, ceil(width/2) rows.
	if width < 21+2*quietZone || len(lines) != (width+1)/2 {
		t.Fatalf("%d lines of %d runes", len(lines), width)
	}
	for i, l := range lines {
		if utf8.RuneCountInString(l) != width {
			t.Fatalf("line %d has %d runes, want %d", i, utf8.RuneCountInString(l), width)
		}
	}
	// The quiet zone is light: the first row is all full blocks.
	if strings.Trim(lines[0], "█") != "" {
		t.Errorf("first row not light: %q", lines[0])
	}
}

func TestPrintHeaderHidesToken(t *testing.T) {
	for _, hasURL := range []bool{true, false} {
		var b strings.Builder
		if err := Print(&b, URI("secret-token", "", ""), hasURL); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "secret-token") {
			t.Fatal("token printed in clear")
		}
		header, _, _ := strings.Cut(b.String(), "\n")
		if strings.Contains(header, "only the API token") == hasURL {
			t.Errorf("hasURL=%v header: %s", hasURL, header)
		}
	}
}
