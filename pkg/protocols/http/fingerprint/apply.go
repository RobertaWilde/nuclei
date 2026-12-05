package fingerprint

import (
	"net/http"
	"sort"
	"strings"

	rawhttpclient "github.com/projectdiscovery/rawhttp/client"

	"github.com/projectdiscovery/retryablehttp-go"
)

// RawHeaderView is the subset of the parsed raw request that the header
// profile needs to rewrite. Use NewRawHeaderAdapter to wrap the concrete
// *raw.Request without importing the raw package from here (which would
// create an import cycle through the http protocol package).
type RawHeaderView interface {
	GetHeaders() map[string]string
	SetHeaders(map[string]string)
	GetUnsafeHeaders() rawhttpclient.Headers
	SetUnsafeHeaders(rawhttpclient.Headers)
}

// rawHeaderAdapter bridges a header map plus an ordered header slice to the
// RawHeaderView interface without depending on the raw request type.
type rawHeaderAdapter struct {
	headers       map[string]string
	unsafeHeaders rawhttpclient.Headers
}

// NewRawHeaderAdapter wraps the two header representations the raw/pipeline
// paths carry. Pass the parsed request's Headers and UnsafeHeaders fields.
func NewRawHeaderAdapter(headers map[string]string, unsafeHeaders rawhttpclient.Headers) RawHeaderView {
	return &rawHeaderAdapter{headers: headers, unsafeHeaders: unsafeHeaders}
}

func (a *rawHeaderAdapter) GetHeaders() map[string]string        { return a.headers }
func (a *rawHeaderAdapter) SetHeaders(headers map[string]string) { a.headers = headers }
func (a *rawHeaderAdapter) GetUnsafeHeaders() rawhttpclient.Headers {
	return a.unsafeHeaders
}
func (a *rawHeaderAdapter) SetUnsafeHeaders(headers rawhttpclient.Headers) {
	a.unsafeHeaders = headers
}

// ApplyToStandardRequest reshapes a request sent through the net/http based
// transport. It applies header casing and optional extra headers, and sets the
// connection reuse directive. Header *order* on this path is decided by
// net/http itself (keys are sorted on the wire); see HeaderProfile.
//
// The request is mutated in place and also returned for convenience.
func (v *Variant) ApplyToStandardRequest(req *retryablehttp.Request) *retryablehttp.Request {
	if v == nil || req == nil {
		return req
	}

	for canonical, casing := range v.Header.Casing {
		values, ok := req.Header[http.CanonicalHeaderKey(canonical)]
		if !ok {
			// retryablehttp keeps keys mostly canonical already; fall back to
			// a case-insensitive scan for headers inserted with raw casing.
			values, ok = headerLookupFold(req.Header, canonical)
		}
		if !ok {
			continue
		}
		deleteHeaderFold(req.Header, canonical)
		req.Header[casing] = values
	}

	for key, value := range v.Header.ExtraHeaders {
		if req.Header.Get(key) != "" {
			continue
		}
		req.Header.Set(key, value)
	}

	switch v.Connection {
	case ConnectionClose:
		req.Header.Set("Connection", "close")
		req.Close = true
	case ConnectionReuse:
		if strings.EqualFold(req.Header.Get("Connection"), "close") {
			req.Header.Del("Connection")
		}
		req.Close = false
	}

	return req
}

// ApplyToRawRequest reshapes a request sent through rawhttp / the pipeline
// client. Unlike the standard transport, this path writes headers in slice
// order, so the variant's header Order is honoured exactly. It rewrites both
// the ordered UnsafeHeaders slice and the unordered Headers map so downstream
// consumers see a consistent view.
func (v *Variant) ApplyToRawRequest(raw RawHeaderView) {
	if v == nil || raw == nil {
		return
	}

	headers := raw.GetHeaders()
	if headers == nil {
		headers = make(map[string]string)
	}

	for key, value := range v.Header.ExtraHeaders {
		if _, exists := headerMapLookupFold(headers, key); !exists {
			headers[key] = value
		}
	}

	for canonical, casing := range v.Header.Casing {
		if value, ok := headerMapLookupFold(headers, canonical); ok {
			deleteHeaderMapFold(headers, canonical)
			headers[casing] = value
		}
	}
	raw.SetHeaders(headers)

	ordered := orderHeaders(headers, v.Header.Order, v.Header.Casing)

	switch v.Connection {
	case ConnectionClose:
		ordered = upsertHeader(ordered, "Connection", "close")
	case ConnectionReuse:
		ordered = deleteHeaderFoldSlice(ordered, "Connection")
	}
	raw.SetUnsafeHeaders(ordered)
}

// orderHeaders builds an ordered rawhttp header slice from an unordered map.
// Names in preferredOrder come first (case-insensitive match); every other
// header follows in stable, alphabetical order so the shape is deterministic.
// casing overrides the emitted key form for known canonical names.
func orderHeaders(headers map[string]string, preferredOrder []string, casing map[string]string) rawhttpclient.Headers {
	emitted := make(map[string]struct{}, len(headers))
	out := make(rawhttpclient.Headers, 0, len(headers))

	emit := func(key string) {
		value, ok := headerMapLookupFold(headers, key)
		if !ok {
			return
		}
		if _, done := emitted[strings.ToLower(key)]; done {
			return
		}
		emitted[strings.ToLower(key)] = struct{}{}
		outKey := key
		if replacement, ok := casing[http.CanonicalHeaderKey(key)]; ok {
			outKey = replacement
		}
		out = append(out, rawhttpclient.Header{Key: outKey, Value: value})
	}

	for _, key := range preferredOrder {
		emit(key)
	}

	remaining := make([]string, 0, len(headers))
	for key := range headers {
		if _, done := emitted[strings.ToLower(key)]; !done {
			remaining = append(remaining, key)
		}
	}
	sort.Strings(remaining)
	for _, key := range remaining {
		emit(key)
	}
	return out
}

func upsertHeader(headers rawhttpclient.Headers, key, value string) rawhttpclient.Headers {
	for i := range headers {
		if strings.EqualFold(headers[i].Key, key) {
			headers[i].Value = value
			return headers
		}
	}
	return append(headers, rawhttpclient.Header{Key: key, Value: value})
}

func deleteHeaderFoldSlice(headers rawhttpclient.Headers, key string) rawhttpclient.Headers {
	out := headers[:0]
	for _, header := range headers {
		if !strings.EqualFold(header.Key, key) {
			out = append(out, header)
		}
	}
	return out
}

func headerLookupFold(header http.Header, name string) ([]string, bool) {
	for key, values := range header {
		if strings.EqualFold(key, name) {
			return values, true
		}
	}
	return nil, false
}

func deleteHeaderFold(header http.Header, name string) {
	for key := range header {
		if strings.EqualFold(key, name) {
			delete(header, key)
		}
	}
}

func headerMapLookupFold(headers map[string]string, name string) (string, bool) {
	for key, value := range headers {
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

func deleteHeaderMapFold(headers map[string]string, name string) {
	for key := range headers {
		if strings.EqualFold(key, name) {
			delete(headers, key)
		}
	}
}
