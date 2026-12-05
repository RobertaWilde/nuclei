package fingerprint

import (
	"net/http"
	"testing"

	rawhttpclient "github.com/projectdiscovery/rawhttp/client"
	"github.com/projectdiscovery/retryablehttp-go"
)

func TestApplyToStandardRequestCasingAndConnection(t *testing.T) {
	variant := &Variant{
		ID: "std",
		Header: HeaderProfile{
			Name: "p",
			Casing: map[string]string{
				"User-Agent": "user-agent",
			},
			ExtraHeaders: map[string]string{
				"X-Variant": "rotated",
			},
		},
		Connection: ConnectionClose,
	}

	req, err := retryablehttp.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("User-Agent", "nuclei")

	variant.ApplyToStandardRequest(req)

	values, ok := headerLookupFold(req.Header, "User-Agent")
	if !ok || len(values) == 0 || values[0] != "nuclei" {
		t.Fatalf("User-Agent value changed: ok=%v values=%v", ok, values)
	}
	if _, ok := req.Header["user-agent"]; !ok {
		t.Fatalf("expected raw-cased user-agent key, headers=%v", req.Header)
	}
	if got := req.Header.Get("X-Variant"); got != "rotated" {
		t.Fatalf("extra header not applied: %q", got)
	}
	if req.Header.Get("Connection") != "close" || !req.Close {
		t.Fatalf("connection close not applied: header=%q close=%v", req.Header.Get("Connection"), req.Close)
	}
}

func TestApplyToStandardRequestDoesNotOverrideTemplateHeaders(t *testing.T) {
	variant := &Variant{
		ID: "std",
		Header: HeaderProfile{
			ExtraHeaders: map[string]string{"X-Trace": "variant"},
		},
	}
	req, _ := retryablehttp.NewRequest("GET", "http://example.com/", nil)
	req.Header.Set("X-Trace", "template-value")

	variant.ApplyToStandardRequest(req)

	if got := req.Header.Get("X-Trace"); got != "template-value" {
		t.Fatalf("template header was overridden: %q", got)
	}
}

func TestApplyToRawRequestOrdersHeaders(t *testing.T) {
	variant := &Variant{
		ID: "raw",
		Header: HeaderProfile{
			Name:  "ordered",
			Order: []string{"Host", "X-First", "X-Second", "User-Agent"},
		},
	}

	headers := map[string]string{
		"User-Agent": "nuclei",
		"X-Second":   "two",
		"X-First":    "one",
		"Host":       "example.com",
	}
	adapter := NewRawHeaderAdapter(headers, nil)
	variant.ApplyToRawRequest(adapter)

	ordered := adapter.GetUnsafeHeaders()
	if len(ordered) != 4 {
		t.Fatalf("expected 4 ordered headers, got %d: %v", len(ordered), ordered)
	}

	gotOrder := make([]string, len(ordered))
	for i, header := range ordered {
		gotOrder[i] = header.Key
	}
	wantOrder := []string{"Host", "X-First", "X-Second", "User-Agent"}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("header order mismatch at %d: got %v want %v", i, gotOrder, wantOrder)
		}
	}
}

func TestApplyToRawRequestConnectionPolicy(t *testing.T) {
	closeVariant := &Variant{
		ID:         "close",
		Header:     HeaderProfile{Name: "p"},
		Connection: ConnectionClose,
	}
	adapter := NewRawHeaderAdapter(map[string]string{"Host": "x"}, rawhttpclient.Headers{})
	closeVariant.ApplyToRawRequest(adapter)

	found := false
	for _, header := range adapter.GetUnsafeHeaders() {
		if header.Key == "Connection" && header.Value == "close" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Connection: close not present in %v", adapter.GetUnsafeHeaders())
	}

	reuseVariant := &Variant{
		ID:         "reuse",
		Header:     HeaderProfile{Name: "p"},
		Connection: ConnectionReuse,
	}
	adapter2 := NewRawHeaderAdapter(
		map[string]string{"Host": "x", "Connection": "close"},
		rawhttpclient.Headers{{Key: "Connection", Value: "close"}},
	)
	reuseVariant.ApplyToRawRequest(adapter2)
	for _, header := range adapter2.GetUnsafeHeaders() {
		if http.CanonicalHeaderKey(header.Key) == "Connection" {
			t.Fatalf("Connection header should be removed on reuse policy: %v", adapter2.GetUnsafeHeaders())
		}
	}
}

func TestDefaultVariantsAreValidAndDiverse(t *testing.T) {
	variants := DefaultVariants()
	if len(variants) < 8 {
		t.Fatalf("expected a sizeable default set, got %d", len(variants))
	}

	ids := make(map[string]struct{})
	var httpCount, httpsCount int
	for i := range variants {
		v := &variants[i]
		if err := v.Validate(); err != nil {
			t.Fatalf("default variant %s invalid: %v", v.ID, err)
		}
		if _, dup := ids[v.ID]; dup {
			t.Fatalf("duplicate default variant id %s", v.ID)
		}
		ids[v.ID] = struct{}{}

		if v.HTTPOnly {
			httpCount++
		}
		if v.HTTPSOnly {
			httpsCount++
		}
		if v.Header.Name == "" {
			t.Fatalf("variant %s has no header profile", v.ID)
		}
	}

	if httpCount == 0 || httpsCount == 0 {
		t.Fatalf("default set must cover both schemes: http=%d https=%d", httpCount, httpsCount)
	}

	// Mutating the returned slice must not affect later callers.
	variants[0].ID = "mutated"
	again := DefaultVariants()
	if again[0].ID == "mutated" {
		t.Fatal("DefaultVariants returned shared state")
	}
}

func TestPrepareEndToEnd(t *testing.T) {
	if err := InitManager(ManagerOptions{
		Enabled:     true,
		Variants:    testVariants(),
		Policy:      PolicyRotate,
		OnExhausted: ExhaustedReuse,
	}); err != nil {
		t.Fatalf("InitManager: %v", err)
	}
	defer SetEnabled(false)

	req, _ := retryablehttp.NewRequest("GET", "http://example.com/path?q=1", nil)
	req.Header.Set("User-Agent", "nuclei")

	prepared, err := Prepare("tpl", "http://example.com/path?q=1", req, nil)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if prepared.FingerprintID == "" {
		t.Fatal("prepared request has no fingerprint id")
	}

	report := Manager().Snapshot()
	if report.TotalSelections != 1 {
		t.Fatalf("expected 1 recorded selection, got %d", report.TotalSelections)
	}

	prepared.Release("tpl", "http://example.com/path?q=1")
	report = Manager().Snapshot()
	if report.TotalSelections != 0 {
		t.Fatalf("release should undo selection, got %d", report.TotalSelections)
	}
}

func TestTargetNormalizationStripsPath(t *testing.T) {
	first := targetFromURL("http://example.com:8080/a/b?x=1")
	second := targetFromURL("http://example.com:8080/c/d?y=2")
	if first != second || first != "example.com:8080" {
		t.Fatalf("target normalization failed: %q vs %q", first, second)
	}
	if got := schemeFromURL("https://example.com"); got != SchemeHTTPS {
		t.Fatalf("scheme parse: %v", got)
	}
	if got := schemeFromURL("example.com"); got != SchemeAny {
		t.Fatalf("schemaless URL should map to Any, got %v", got)
	}
}
