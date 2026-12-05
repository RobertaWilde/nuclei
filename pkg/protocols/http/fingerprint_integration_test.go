package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/fingerprint"
)

// TestFingerprintDiversificationAppliedToRequests proves the end-to-end path:
// when diversification is enabled, requests reaching the test server carry a
// variant-selected connection directive and the selector records one usage
// per request in the template -> variant table.
func TestFingerprintDiversificationAppliedToRequests(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	var mu sync.Mutex
	connectionHeaders := make(map[string]int)
	ts := newFingerprintTestServer(&mu, connectionHeaders)
	defer ts.Close()

	require.NoError(t, fingerprint.InitManager(fingerprint.ManagerOptions{
		Enabled:     true,
		Variants:    fingerprint.DefaultVariants(),
		Policy:      fingerprint.PolicyRotate,
		OnExhausted: fingerprint.ExhaustedReuse,
	}))
	defer fingerprint.SetEnabled(false)
	fingerprint.ResetManager()

	request := &Request{
		ID: "testing-fingerprint-diversification",
		Raw: []string{
			"GET /{{path}} HTTP/1.1\nHost: {{Hostname}}",
		},
		Payloads: map[string]interface{}{
			"path": []string{"a", "b", "c", "d"},
		},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"ok"},
			}},
		},
	}

	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-fingerprint-diversification",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched int
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), ts.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched++
			}
		},
	)
	require.NoError(t, err)
	require.Equal(t, 4, matched, "all four requests should match")

	report := fingerprint.Manager().Snapshot()
	require.Equal(t, int64(4), report.TotalSelections, "every request records one selection")
	require.GreaterOrEqual(t, report.DistinctVariantsUsed, 2, "rotation should use more than one variant")
	require.Greater(t, report.Coverage, 0.0)

	// The table must expose the template -> variant -> count structure.
	rows := fingerprint.Manager().TableRows()
	require.NotEmpty(t, rows)
	var rowTotal int64
	for _, row := range rows {
		require.Equal(t, "testing-fingerprint-diversification", row.TemplateID)
		require.NotEmpty(t, row.VariantID)
		rowTotal += row.Count
	}
	require.Equal(t, int64(4), rowTotal)

	// The close-policy variants must have reached the wire as Connection: close.
	mu.Lock()
	closeCount := connectionHeaders["close"]
	mu.Unlock()
	require.Greater(t, closeCount, 0, "at least one close-policy variant should reach the wire")
}

// TestFingerprintDisabledLeavesRequestsUntouched confirms the zero-cost path:
// with diversification off, no selection is recorded and the request works.
func TestFingerprintDisabledLeavesRequestsUntouched(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	var mu sync.Mutex
	connectionHeaders := make(map[string]int)
	ts := newFingerprintTestServer(&mu, connectionHeaders)
	defer ts.Close()

	require.NoError(t, fingerprint.InitManager(fingerprint.ManagerOptions{Enabled: false}))
	fingerprint.ResetManager()

	request := &Request{
		ID: "testing-fingerprint-disabled",
		Raw: []string{
			"GET / HTTP/1.1\nHost: {{Hostname}}",
		},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"ok"},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-fingerprint-disabled",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched int
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), ts.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched++
			}
		},
	)
	require.NoError(t, err)
	require.Equal(t, 1, matched)
	require.Equal(t, int64(0), fingerprint.Manager().Snapshot().TotalSelections,
		"disabled diversification must not record selections")
}

func newFingerprintTestServer(mu *sync.Mutex, connectionHeaders map[string]int) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		connectionHeaders[r.Header.Get("Connection")]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return httptest.NewServer(mux)
}

// TestFingerprintOverHTTPS exercises the TLS dimension: HTTPS-only variants
// must complete a real handshake against a TLS server and the selection must
// be recorded.
func TestFingerprintOverHTTPS(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	require.NoError(t, fingerprint.InitManager(fingerprint.ManagerOptions{
		Enabled:     true,
		Variants:    fingerprint.DefaultVariants(),
		Policy:      fingerprint.PolicyRotate,
		OnExhausted: fingerprint.ExhaustedReuse,
	}))
	defer fingerprint.SetEnabled(false)
	fingerprint.ResetManager()

	request := &Request{
		ID:     "testing-fingerprint-https",
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Path:   []string{"{{BaseURL}}/secure"},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:  "body",
				Type:  matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher},
				Words: []string{"ok"},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-fingerprint-https",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched int
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), ts.URL),
		make(output.InternalEvent),
		make(output.InternalEvent),
		func(event *output.InternalWrappedEvent) {
			if event.OperatorsResult != nil && event.OperatorsResult.Matched {
				matched++
			}
		},
	)
	require.NoError(t, err)
	require.Equal(t, 1, matched)

	report := fingerprint.Manager().Snapshot()
	require.Equal(t, int64(1), report.TotalSelections)
	require.Equal(t, 1, report.DistinctVariantsUsed)

	// The selected variant for an HTTPS target must itself be an HTTPS variant.
	variant, ok := fingerprint.Manager().Variant(report.Usage[0].VariantID)
	require.True(t, ok)
	require.True(t, variant.Compatible(fingerprint.SchemeHTTPS))
	require.False(t, variant.Compatible(fingerprint.SchemeHTTP), "TLS variants are not HTTP-compatible")
}
