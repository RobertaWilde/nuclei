package http

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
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

// startRawCaptureServer accepts one raw HTTP/1.x connection, records the
// header names in the exact order they arrived on the wire, and returns a
// minimal 200 response.
func startRawCaptureServer(t *testing.T) (string, func() []string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	var captured []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()

		reader := bufio.NewReader(conn)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				break
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				break
			}
			if strings.Contains(trimmed, ":") {
				captured = append(captured, strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[0]))
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()

	return "http://" + listener.Addr().String(), func() []string {
		<-done
		return captured
	}
}

// TestFingerprintUnsafeRawHeaderOrder proves the unsafe rawhttp path emits
// headers in the variant's exact wire order, which the standard transport
// cannot express.
func TestFingerprintUnsafeRawHeaderOrder(t *testing.T) {
	options := testutils.DefaultOptions
	testutils.Init(options)

	// A single HTTP-only variant whose profile pins a distinctive order.
	variant := fingerprint.Variant{
		ID:         "raw-order-test",
		Header:     fingerprint.HeaderProfile{Name: "p", Order: []string{"Host", "X-Zebra", "X-Apple", "User-Agent"}},
		Connection: fingerprint.ConnectionReuse,
		TLS:        fingerprint.TLSProfile{Name: fingerprint.TLSProfileNeutral},
		HTTPOnly:   true,
	}
	require.NoError(t, fingerprint.InitManager(fingerprint.ManagerOptions{
		Enabled:     true,
		Variants:    []fingerprint.Variant{variant},
		OnExhausted: fingerprint.ExhaustedReuse,
	}))
	defer fingerprint.SetEnabled(false)
	fingerprint.ResetManager()

	target, getCaptured := startRawCaptureServer(t)

	request := &Request{
		ID:     "testing-fingerprint-unsafe-order",
		Unsafe: true,
		Raw: []string{
			"GET / HTTP/1.1\r\n" +
				"Host: {{Hostname}}\r\n" +
				"User-Agent: nuclei-test\r\n" +
				"X-Apple: one\r\n" +
				"X-Zebra: two\r\n\r\n",
		},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{{
				Part:   "status_code",
				Type:   matchers.MatcherTypeHolder{MatcherType: matchers.StatusMatcher},
				Status: []int{200},
			}},
		},
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   "testing-fingerprint-unsafe-order",
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	require.NoError(t, request.Compile(executerOpts))

	var matched int
	err := request.ExecuteWithResults(
		contextargs.NewWithInput(context.Background(), target),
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

	captured := getCaptured()
	require.NotEmpty(t, captured, "server captured no headers")

	// Locate the relative order of the two custom headers; the variant puts
	// X-Zebra before X-Apple regardless of their position relative to Host.
	zebra := indexOf(captured, "X-Zebra")
	apple := indexOf(captured, "X-Apple")
	require.GreaterOrEqual(t, zebra, 0, "X-Zebra missing from wire: %v", captured)
	require.GreaterOrEqual(t, apple, 0, "X-Apple missing from wire: %v", captured)
	require.Less(t, zebra, apple, "expected X-Zebra before X-Apple on the wire, got %v", captured)

	report := fingerprint.Manager().Snapshot()
	require.Equal(t, int64(1), report.TotalSelections)
	require.Equal(t, "raw-order-test", report.Usage[0].VariantID)
}

func indexOf(slice []string, want string) int {
	for i, value := range slice {
		if strings.EqualFold(value, want) {
			return i
		}
	}
	return -1
}
