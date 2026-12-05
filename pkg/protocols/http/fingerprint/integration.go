package fingerprint

import (
	"net/url"
	"strings"

	"github.com/projectdiscovery/retryablehttp-go"
)

// PreparedRequest is the result of preparing one HTTP request: the chosen
// variant plus the bookkeeping the caller needs to finish wiring the request
// (TLS-variant client-pool key and release on failure).
type PreparedRequest struct {
	// Selection carries the chosen variant and reuse flag.
	Selection Selection
	// FingerprintID is the value to set on
	// httpclientpool.Configuration.FingerprintID before fetching a client.
	FingerprintID string
}

// Prepare selects a variant for one request and applies everything the
// variant controls that can be expressed on the given transport. The
// standard request and/or raw adapter may be nil when that path is not used
// by the caller.
//
// It returns the prepared record and the selection error, if any. On error
// no usage is recorded and the caller may proceed with its default
// fingerprint-less behaviour; the boundary is surfaced via Snapshot().
func Prepare(templateID, rawURL string, standard *retryablehttp.Request, raw RawHeaderView) (PreparedRequest, error) {
	selector := Manager()
	scheme := schemeFromURL(rawURL)

	selection, err := selector.Select(templateID, targetFromURL(rawURL), scheme)
	if err != nil {
		return PreparedRequest{}, err
	}

	prepared := PreparedRequest{
		Selection:     selection,
		FingerprintID: selection.Variant.ID,
	}

	if standard != nil {
		selection.Variant.ApplyToStandardRequest(standard)
	}
	if raw != nil {
		selection.Variant.ApplyToRawRequest(raw)
	}
	return prepared, nil
}

// Release undoes the accounting of a prepared request when the underlying
// HTTP exchange never happened (build error, pre-send failure).
func (p PreparedRequest) Release(templateID, rawURL string) {
	if p.FingerprintID == "" {
		return
	}
	Manager().Release(templateID, targetFromURL(rawURL), p.FingerprintID)
}

// schemeFromURL maps a request URL to a compatibility scheme. URLs without an
// explicit scheme default to SchemeAny so variants are never rejected purely
// because the input omitted it.
func schemeFromURL(rawURL string) Scheme {
	switch {
	case strings.HasPrefix(strings.ToLower(rawURL), "https://"):
		return SchemeHTTPS
	case strings.HasPrefix(strings.ToLower(rawURL), "http://"):
		return SchemeHTTP
	default:
		return SchemeAny
	}
}

// targetFromURL normalizes a URL to a host:port target key, stripping path,
// query and user info so the same target shares one rotation state regardless
// of which path a template requests.
func targetFromURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return rawURL
	}
	return parsed.Host
}
