package fingerprint

import (
	"crypto/tls"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
)

// Well-known header profile names.
const (
	HeaderProfileBrowser  = "browser-order"
	HeaderProfileStandard = "standard-order"
	HeaderProfileMinimal  = "minimal-order"
	HeaderProfileReversed = "reversed-order"
)

// Well-known TLS profile names.
const (
	TLSProfileChrome  = "chrome-hello"
	TLSProfileRandom  = "random-hello"
	TLSProfileLegacy  = "legacy-hello"
	TLSProfileCustom  = "custom-ja3"
	TLSProfileNeutral = "neutral"
)

// defaultHeaderProfiles are the header shapes mixed across variants. They
// only reorder/case headers that real browsers and HTTP clients commonly send
// and never remove a header a template defined.
func defaultHeaderProfiles() []HeaderProfile {
	return []HeaderProfile{
		{
			Name: HeaderProfileBrowser,
			// Typical Chromium request head shape.
			Order: []string{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection", "Content-Type", "Content-Length"},
			Casing: map[string]string{
				"User-Agent":      "User-Agent",
				"Accept":          "Accept",
				"Accept-Language": "Accept-Language",
				"Accept-Encoding": "Accept-Encoding",
			},
			ExtraHeaders: map[string]string{
				"Accept-Encoding": "gzip, deflate, br",
			},
		},
		{
			Name: HeaderProfileStandard,
			// curl-like shape: method first, then a short alphabet-ish head.
			Order: []string{"Host", "Accept", "User-Agent", "Connection", "Accept-Language", "Content-Type", "Content-Length"},
			Casing: map[string]string{
				"User-Agent": "user-agent",
				"Accept":     "accept",
			},
		},
		{
			Name: HeaderProfileMinimal,
			// Keep only what the request already carries, Host first.
			Order:  []string{"Host", "User-Agent", "Connection", "Content-Type"},
			Casing: map[string]string{"Connection": "connection"},
		},
		{
			Name: HeaderProfileReversed,
			// Deliberately unusual order so WAF ordering heuristics see
			// more than one shape.
			Order:  []string{"Content-Length", "Content-Type", "Connection", "Accept-Encoding", "Accept-Language", "Accept", "User-Agent", "Host"},
			Casing: map[string]string{"Accept-Language": "accept-language"},
		},
	}
}

// defaultTLSProfiles covers the ClientHello shapes fastdialer can produce.
func defaultTLSProfiles() []TLSProfile {
	return []TLSProfile{
		{
			Name:       TLSProfileChrome,
			Strategy:   impersonate.Chrome,
			MinVersion: tls.VersionTLS12,
		},
		{
			Name:     TLSProfileRandom,
			Strategy: impersonate.Random,
		},
		{
			// Legacy profile keeps a TLS 1.2 floor so older targets still
			// complete the handshake.
			Name:       TLSProfileLegacy,
			Strategy:   impersonate.Random,
			MinVersion: tls.VersionTLS10,
			MaxVersion: tls.VersionTLS12,
		},
	}
}

// defaultVariants builds the bundled variant set. The set is deliberately
// balanced between HTTP-capable and HTTPS-only variants so plain targets
// still have several shapes to rotate through.
func defaultVariants() []Variant {
	headers := defaultHeaderProfiles()
	tlsProfiles := defaultTLSProfiles()

	variants := make([]Variant, 0, len(headers)*2+len(tlsProfiles))

	// Plain-HTTP variants: no TLS profile, vary header shape and reuse policy.
	for i, header := range headers {
		policy := ConnectionReuse
		if i%2 == 1 {
			policy = ConnectionClose
		}
		variants = append(variants, Variant{
			ID:          "http-" + header.Name,
			Description: "plaintext request with " + header.Name + " headers and " + policy.String() + " connections",
			Header:      header.Clone(),
			Connection:  policy,
			TLS:         TLSProfile{Name: TLSProfileNeutral},
			HTTPOnly:    true,
		})
	}

	// HTTPS variants: combine each header shape with each TLS profile and an
	// alternating reuse policy so all three dimensions actually move.
	for i, header := range headers {
		for j, tlsProfile := range tlsProfiles {
			policy := ConnectionReuse
			if (i+j)%2 == 1 {
				policy = ConnectionClose
			}
			variants = append(variants, Variant{
				ID:          "https-" + header.Name + "-" + tlsProfile.Name,
				Description: "TLS " + tlsProfile.Name + " with " + header.Name + " headers and " + policy.String() + " connections",
				Header:      header.Clone(),
				Connection:  policy,
				TLS:         tlsProfile,
				HTTPSOnly:   true,
			})
		}
	}

	return variants
}

// DefaultVariants returns a fresh, defensive copy of the bundled variant
// set. Callers may freely mutate the returned slice.
func DefaultVariants() []Variant {
	source := defaultVariants()
	out := make([]Variant, len(source))
	for i := range source {
		out[i] = source[i]
		out[i].Header = source[i].Header.Clone()
	}
	return out
}
