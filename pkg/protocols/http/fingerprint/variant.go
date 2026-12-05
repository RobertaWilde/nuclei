// Package fingerprint implements request fingerprint diversification for
// HTTP scans. A single, static request profile (fixed header order, always
// fresh or always reused connections, one TLS ClientHello) lets a WAF
// fingerprint the scanner itself and block every request it makes.
//
// A Variant is one concrete combination of the three wire-level dimensions a
// WAF can observe without inspecting the payload:
//
//   - Header order / casing (HTTP/1.x request head shape).
//   - Connection reuse policy (keep-alive vs Connection: close).
//   - TLS ClientHello parameters (JA3/JA4 shape via utls impersonation).
//
// The Selector keeps a "template -> variant -> use count" table, picks a
// variant for every request, avoids reusing the same variant against the same
// target while other variants remain, and reports how diversified the
// resulting traffic actually was.
package fingerprint

import (
	"crypto/tls"
	"fmt"
	"strings"

	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
)

// Scheme is the transport protocol a request is sent over. It drives variant
// compatibility: for example, TLS ClientHello variants cannot apply to plain
// HTTP targets.
type Scheme uint8

const (
	// SchemeAny means the request scheme is unknown or irrelevant.
	SchemeAny Scheme = iota
	// SchemeHTTP is a plaintext http:// target.
	SchemeHTTP
	// SchemeHTTPS is a TLS-wrapped https:// target.
	SchemeHTTPS
)

// ConnectionPolicy selects the connection reuse behaviour of a variant.
type ConnectionPolicy uint8

const (
	// ConnectionDefault leaves the keep-alive decision to the scan-wide
	// client pool configuration.
	ConnectionDefault ConnectionPolicy = iota
	// ConnectionReuse forces keep-alive so the request rides an existing
	// pooled connection when one is available.
	ConnectionReuse
	// ConnectionClose forces "Connection: close" and a fresh connection for
	// the request.
	ConnectionClose
)

// String returns the human-readable name of the connection policy.
func (c ConnectionPolicy) String() string {
	switch c {
	case ConnectionReuse:
		return "reuse"
	case ConnectionClose:
		return "close"
	default:
		return "default"
	}
}

// HeaderProfile describes the HTTP/1.x header shape of a variant.
//
// Go's net/http transport sorts header keys before writing them, so exact
// wire order is only controllable on the raw (rawhttp / pipeline) paths. On
// the standard transport the same profile still changes the observable
// profile through key casing (non-canonical map keys are preserved on the
// wire) and through which optional headers are present. Order is fully
// honoured for unsafe and pipelined requests, which write headers from an
// ordered slice.
type HeaderProfile struct {
	// Name identifies the profile in stats and logs.
	Name string
	// Order is the preferred wire order of header names, matched
	// case-insensitively. Headers not listed keep their original relative
	// order and are emitted after the ordered ones. An empty Order means
	// "leave the request's header order untouched".
	Order []string
	// Casing maps a canonical header name to the exact byte casing to emit
	// (e.g. "User-Agent" -> "user-agent"). Entries only apply when the
	// transport preserves casing; unknown names are ignored.
	Casing map[string]string
	// ExtraHeaders are optional headers mixed in by this profile. They are
	// only added when the request does not already set the header, so
	// template-defined headers always win.
	ExtraHeaders map[string]string
}

// Clone returns a deep copy of the header profile so callers cannot mutate
// the package-owned default set.
func (h HeaderProfile) Clone() HeaderProfile {
	clone := HeaderProfile{Name: h.Name}
	if len(h.Order) > 0 {
		clone.Order = append([]string(nil), h.Order...)
	}
	if len(h.Casing) > 0 {
		clone.Casing = make(map[string]string, len(h.Casing))
		for k, v := range h.Casing {
			clone.Casing[k] = v
		}
	}
	if len(h.ExtraHeaders) > 0 {
		clone.ExtraHeaders = make(map[string]string, len(h.ExtraHeaders))
		for k, v := range h.ExtraHeaders {
			clone.ExtraHeaders[k] = v
		}
	}
	return clone
}

// TLSProfile describes the TLS ClientHello shape of a variant. A zero value
// (Strategy == impersonate.None) means the variant does not alter TLS
// behaviour, which is the only valid shape for plain HTTP targets.
type TLSProfile struct {
	// Name identifies the profile in stats and logs.
	Name string
	// Strategy selects the fastdialer utls impersonation strategy.
	Strategy impersonate.Strategy
	// JA3 is a full JA3 string used when Strategy is impersonate.Custom.
	// It is ignored for every other strategy and must be empty for them.
	JA3 string
	// MinVersion / MaxVersion optionally bound tls.Config versions. Zero
	// means the variant does not constrain the version range.
	MinVersion uint16
	MaxVersion uint16

	// identity is the parsed JA3 spec, resolved lazily and cached so the hot
	// path never re-parses a JA3 string.
	identity *impersonate.Identity
}

// Identity resolves and caches the structured ClientHello spec for a custom
// JA3 profile. It returns nil for non-custom profiles.
func (t *TLSProfile) Identity() (*impersonate.Identity, error) {
	if t.Strategy != impersonate.Custom {
		return nil, nil
	}
	if t.identity != nil {
		return t.identity, nil
	}
	spec, err := parseJA3(t.JA3)
	if err != nil {
		return nil, err
	}
	identity := impersonate.Identity(*spec)
	t.identity = &identity
	return t.identity, nil
}

// Variant is one selectable request fingerprint.
type Variant struct {
	// ID is the stable, unique identifier of the variant.
	ID string
	// Description is a short human-readable summary.
	Description string
	// Header is the HTTP/1.x header shape.
	Header HeaderProfile
	// Connection is the reuse policy.
	Connection ConnectionPolicy
	// TLS is the ClientHello shape. A zero TLS profile is required for
	// variants intended to work against plain HTTP targets.
	TLS TLSProfile
	// HTTPOnly marks a variant that is incompatible with https:// targets.
	HTTPOnly bool
	// HTTPSOnly marks a variant that is incompatible with http:// targets.
	HTTPSOnly bool
}

// Compatible reports whether the variant can be applied to a request going
// to the given scheme. An unknown scheme (SchemeAny) is treated as
// compatible with every variant, since the caller has no contrary evidence.
func (v *Variant) Compatible(scheme Scheme) bool {
	if v == nil {
		return false
	}
	switch scheme {
	case SchemeHTTP:
		if v.HTTPSOnly {
			return false
		}
		// A TLS-only profile has no meaning on a plaintext connection.
		if v.TLS.Strategy != impersonate.None {
			return false
		}
	case SchemeHTTPS:
		if v.HTTPOnly {
			return false
		}
	}
	return true
}

// Fingerprint returns a compact, stable description of the variant's wire
// shape. It is used in logs and the diversity report.
func (v *Variant) Fingerprint() string {
	parts := []string{"hdr=" + v.Header.Name, "conn=" + v.Connection.String()}
	if v.TLS.Strategy != impersonate.None {
		parts = append(parts, "tls="+v.TLS.Name)
	} else {
		parts = append(parts, "tls=none")
	}
	return strings.Join(parts, " ")
}

// Validate checks internal consistency of a variant and returns an error
// describing the first problem found.
func (v *Variant) Validate() error {
	if v == nil {
		return ErrEmptyVariant
	}
	if strings.TrimSpace(v.ID) == "" {
		return fmt.Errorf("%w: variant id is empty", ErrInvalidVariant)
	}
	if v.HTTPOnly && v.HTTPSOnly {
		return fmt.Errorf("%w: variant %q is marked both HTTPOnly and HTTPSOnly", ErrInvalidVariant, v.ID)
	}
	if v.HTTPOnly && v.TLS.Strategy != impersonate.None {
		return fmt.Errorf("%w: http-only variant %q cannot carry a TLS profile", ErrInvalidVariant, v.ID)
	}
	if v.TLS.Strategy == impersonate.Custom && strings.TrimSpace(v.TLS.JA3) == "" {
		return fmt.Errorf("%w: custom TLS profile on variant %q has no JA3 string", ErrInvalidVariant, v.ID)
	}
	if v.TLS.Strategy != impersonate.Custom && v.TLS.JA3 != "" {
		return fmt.Errorf("%w: variant %q sets a JA3 string without the custom strategy", ErrInvalidVariant, v.ID)
	}
	if v.TLS.MinVersion != 0 && v.TLS.MaxVersion != 0 && v.TLS.MinVersion > v.TLS.MaxVersion {
		return fmt.Errorf("%w: variant %q TLS min version exceeds max version", ErrInvalidVariant, v.ID)
	}
	if v.Connection != ConnectionDefault && v.Connection != ConnectionReuse && v.Connection != ConnectionClose {
		return fmt.Errorf("%w: variant %q has an unknown connection policy", ErrInvalidVariant, v.ID)
	}
	return nil
}

// ApplyTLSConfig copies the variant's TLS version bounds onto a tls.Config.
// It does not install the impersonation strategy itself; that is a dial-time
// concern handled by the client pool, which receives the profile id.
func (v *Variant) ApplyTLSConfig(config *tls.Config) {
	if config == nil || v.TLS.Strategy == impersonate.None {
		return
	}
	if v.TLS.MinVersion != 0 {
		config.MinVersion = v.TLS.MinVersion
	}
	if v.TLS.MaxVersion != 0 {
		config.MaxVersion = v.TLS.MaxVersion
	}
}
