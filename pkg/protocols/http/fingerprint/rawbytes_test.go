package fingerprint

import (
	"strings"
	"testing"
)

func TestRewriteRawRequestBytesReordersAndKeepsBody(t *testing.T) {
	variant := &Variant{
		ID:         "rb",
		Header:     HeaderProfile{Name: "p", Order: []string{"Host", "X-Zebra", "X-Apple", "User-Agent"}},
		Connection: ConnectionClose,
	}

	raw := []byte("GET / HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: nuclei\r\n" +
		"X-Apple: one\r\n" +
		"X-Zebra: two\r\n\r\n" +
		"body-bytes")

	out := variant.RewriteRawRequestBytes(raw)
	text := string(out)

	if !strings.HasPrefix(text, "GET / HTTP/1.1\r\n") {
		t.Fatalf("request line not preserved: %q", text)
	}
	if !strings.HasSuffix(text, "\r\n\r\nbody-bytes") {
		t.Fatalf("body not preserved: %q", text)
	}

	lines := strings.Split(strings.SplitN(text, "\r\n\r\n", 2)[0], "\r\n")
	wantOrder := []string{"GET / HTTP/1.1", "Host: example.com", "X-Zebra: two", "X-Apple: one", "User-Agent: nuclei", "Connection: close"}
	if len(lines) != len(wantOrder) {
		t.Fatalf("line count mismatch: got %v want %v", lines, wantOrder)
	}
	for i := range wantOrder {
		if lines[i] != wantOrder[i] {
			t.Fatalf("line %d mismatch: got %q want %q", i, lines[i], wantOrder[i])
		}
	}
}

func TestRewriteRawRequestBytesReuseRemovesConnection(t *testing.T) {
	variant := &Variant{
		ID:         "rb",
		Header:     HeaderProfile{Name: "p"},
		Connection: ConnectionReuse,
	}
	raw := []byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	out := string(variant.RewriteRawRequestBytes(raw))
	if strings.Contains(strings.ToLower(out), "connection:") {
		t.Fatalf("Connection header should be removed on reuse: %q", out)
	}
}

func TestRewriteRawRequestBytesNoBody(t *testing.T) {
	variant := &Variant{
		ID:         "rb",
		Header:     HeaderProfile{Name: "p", Order: []string{"Host", "X-A"}},
		Connection: ConnectionDefault,
	}
	raw := []byte("GET / HTTP/1.1\r\nX-A: 1\r\nHost: x\r\n\r\n")
	out := string(variant.RewriteRawRequestBytes(raw))
	if !strings.Contains(out, "Host: x\r\nX-A: 1\r\n") {
		t.Fatalf("expected Host first, got %q", out)
	}
}

func TestRewriteRawRequestBytesNilSafe(t *testing.T) {
	var variant *Variant
	if got := variant.RewriteRawRequestBytes([]byte("x")); string(got) != "x" {
		t.Fatalf("nil variant should pass bytes through, got %q", got)
	}
	v := &Variant{}
	if got := v.RewriteRawRequestBytes(nil); len(got) != 0 {
		t.Fatalf("empty bytes should stay empty, got %q", got)
	}
}
