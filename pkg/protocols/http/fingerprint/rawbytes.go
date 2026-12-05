package fingerprint

import (
	"bytes"
	"strings"
)

// RewriteRawRequestBytes reorders the header block of an unsafe (rawhttp)
// request so its on-the-wire header order matches the variant's profile. The
// request line and body are preserved byte-for-byte; only header lines move.
//
// rawhttp sends unsafe requests from the raw bytes rather than a parsed
// header structure, so this is the only point where wire order can be
// changed on that path. Headers absent from the profile's Order keep their
// original relative order and follow the ordered ones. The variant's
// connection policy rewrites the Connection header in the same pass.
func (v *Variant) RewriteRawRequestBytes(raw []byte) []byte {
	if v == nil || len(raw) == 0 {
		return raw
	}

	// Split the head (request line + headers) from the body on the first blank
	// line, tolerating both CRLF and LF.
	head, body, separator := splitHeadBody(raw)
	lines := splitHeadLines(head)
	if len(lines) <= 1 {
		return raw
	}

	requestLine := lines[0]
	headerLines := lines[1:]

	headerLines = v.applyConnectionToLines(headerLines)
	headerLines = reorderLines(headerLines, v.Header.Order)

	var out bytes.Buffer
	out.Grow(len(raw))
	out.WriteString(requestLine)
	out.WriteString("\r\n")
	for _, line := range headerLines {
		out.WriteString(line)
		out.WriteString("\r\n")
	}
	out.WriteString(separator)
	out.Write(body)
	return out.Bytes()
}

// splitHeadBody divides raw bytes into the head, body and the exact blank
// line separator that joined them.
func splitHeadBody(raw []byte) (head, body []byte, separator string) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return raw[:idx], raw[idx+4:], "\r\n"
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx+2:], "\n"
	}
	// No body: the whole input is the head.
	return raw, nil, "\r\n"
}

// splitHeadLines splits the head into lines without normalising their line
// endings (each returned line has its ending stripped).
func splitHeadLines(head []byte) []string {
	normalized := strings.ReplaceAll(string(head), "\r\n", "\n")
	return strings.Split(normalized, "\n")
}

// reorderLines moves header lines matching the preferred order (matched
// case-insensitively on the header name) to the front, preserving the order
// of every other header line. Duplicate names are all grouped together.
func reorderLines(lines []string, preferredOrder []string) []string {
	if len(preferredOrder) == 0 {
		return lines
	}

	used := make([]bool, len(lines))
	ordered := make([]string, 0, len(lines))

	for _, name := range preferredOrder {
		for i, line := range lines {
			if used[i] || !lineHasName(line, name) {
				continue
			}
			used[i] = true
			ordered = append(ordered, line)
		}
	}
	for i, line := range lines {
		if !used[i] {
			ordered = append(ordered, line)
		}
	}
	return ordered
}

// applyConnectionToLines rewrites or removes the Connection header line to
// match the variant policy.
func (v *Variant) applyConnectionToLines(lines []string) []string {
	switch v.Connection {
	case ConnectionClose:
		for i, line := range lines {
			if lineHasName(line, "Connection") {
				lines[i] = "Connection: close"
				return lines
			}
		}
		return append(lines, "Connection: close")
	case ConnectionReuse:
		out := lines[:0]
		for _, line := range lines {
			if !lineHasName(line, "Connection") {
				out = append(out, line)
			}
		}
		return out
	default:
		return lines
	}
}

// lineHasName reports whether a raw "Name: value" header line carries the
// given name, compared case-insensitively.
func lineHasName(line, name string) bool {
	colon := strings.IndexByte(line, ':')
	if colon < 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(line[:colon]), name)
}
