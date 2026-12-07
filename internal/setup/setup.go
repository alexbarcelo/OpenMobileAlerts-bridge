// Package setup builds the setup link that configures the OpenMobileAlerts
// app for this bridge, and renders it as a QR code for a terminal.
//
// The link contains api_token. It is printed on stderr (never through the
// structured logger) and only when the operator leaves setup.qr enabled.
package setup

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"rsc.io/qr"
)

// Scheme, host and version of the setup link.
const (
	Scheme  = "openmobilealerts"
	Host    = "setup"
	Version = "1"
)

// quietZone is the light border around the code, in modules.
const quietZone = 2

// URI returns the setup link:
//
//	openmobilealerts://setup?v=1&token=<api_token>[&external=<url>][&internal=<url>]
//
// Values are percent-encoded (a space is %20, never +). Empty URLs are left
// out.
func URI(token, externalURL, internalURL string) string {
	var b strings.Builder
	b.WriteString(Scheme + "://" + Host + "?v=" + Version)
	for _, p := range []struct{ k, v string }{
		{"token", token},
		{"external", externalURL},
		{"internal", internalURL},
	} {
		if p.v == "" {
			continue
		}
		b.WriteString("&" + p.k + "=" + escape(p.v))
	}
	return b.String()
}

func escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// Print writes the setup QR code for the given link to w, preceded by a
// header line that never contains the token. hasURL says whether the link
// carries a bridge URL.
func Print(w io.Writer, link string, hasURL bool) error {
	header := "Scan this QR code with OpenMobileAlerts to add this bridge. It contains the API token; disable it with setup.qr: false."
	if !hasURL {
		header = "Scan this QR code with OpenMobileAlerts: it carries only the API token, enter the bridge URL in the app (set setup.external_url to include it). Disable it with setup.qr: false."
	}
	if _, err := fmt.Fprintln(w, header); err != nil {
		return err
	}
	return Render(w, link)
}

// Render writes text as a QR code made of Unicode half blocks, two modules
// per character row, with a quiet zone. Light modules are drawn as blocks,
// so the code reads correctly on a dark terminal (and inverted on a light
// one; the app also decodes inverted codes).
func Render(w io.Writer, text string) error {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return fmt.Errorf("encode QR: %w", err)
	}
	light := func(x, y int) bool { return !code.Black(x, y) } // outside the symbol: light
	var b strings.Builder
	for y := -quietZone; y < code.Size+quietZone; y += 2 {
		for x := -quietZone; x < code.Size+quietZone; x++ {
			top, bottom := light(x, y), light(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteByte('\n')
	}
	_, err = io.WriteString(w, b.String())
	return err
}
