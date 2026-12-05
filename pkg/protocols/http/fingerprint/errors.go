package fingerprint

import "errors"

var (
	// ErrEmptyVariant is returned when a request asks for a fingerprint but
	// the selector has no variants configured at all.
	ErrEmptyVariant = errors.New("fingerprint: no variants configured")
	// ErrInvalidVariant is returned when a registered variant is internally
	// inconsistent (bad id, impossible scheme flags, malformed TLS profile).
	ErrInvalidVariant = errors.New("fingerprint: invalid variant")
	// ErrNoCompatibleVariant is returned when every configured variant is
	// incompatible with the request's scheme/target.
	ErrNoCompatibleVariant = errors.New("fingerprint: no variant compatible with target")
	// ErrVariantExhausted is returned when, for a given template and target,
	// every compatible variant has already been used and the policy forbids
	// reuse.
	ErrVariantExhausted = errors.New("fingerprint: all compatible variants already used for this target")
)
