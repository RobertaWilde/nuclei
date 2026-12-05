package fingerprint

import "sync"

// ManagerOptions configures the process-wide fingerprint manager.
type ManagerOptions struct {
	// Enabled turns diversification on. When false the manager keeps a
	// selector but the HTTP layer never asks it for a variant.
	Enabled bool
	// Variants optionally overrides the bundled set. Nil/empty means
	// DefaultVariants() is used.
	Variants []Variant
	// Policy is the unused-variant selection strategy.
	Policy SelectionPolicy
	// OnExhausted is the behaviour once a target has seen every variant.
	OnExhausted ExhaustedAction
}

var (
	defaultMu       sync.RWMutex
	defaultSelector *Selector
	enabled         bool
)

// InitManager (re)initialises the process-wide selector. It is safe to call
// again between scans; calling it with an empty variant set leaves the
// manager in a state where Select returns ErrEmptyVariant rather than
// panicking.
func InitManager(opts ManagerOptions) error {
	variants := opts.Variants
	if len(variants) == 0 {
		variants = DefaultVariants()
	}
	selector, err := NewSelector(Config{
		Variants:    variants,
		Policy:      opts.Policy,
		OnExhausted: opts.OnExhausted,
	})
	if err != nil {
		return err
	}

	defaultMu.Lock()
	defaultSelector = selector
	enabled = opts.Enabled
	defaultMu.Unlock()
	return nil
}

// SetEnabled toggles diversification without rebuilding the variant set.
func SetEnabled(on bool) {
	defaultMu.Lock()
	enabled = on
	defaultMu.Unlock()
}

// Enabled reports whether diversification is switched on.
func Enabled() bool {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	return enabled
}

// Manager returns the process-wide selector, initialising a disabled
// default on first use so callers never see a nil pointer.
func Manager() *Selector {
	defaultMu.RLock()
	selector := defaultSelector
	defaultMu.RUnlock()
	if selector != nil {
		return selector
	}

	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultSelector == nil {
		defaultSelector, _ = NewSelector(Config{
			Variants:    DefaultVariants(),
			Policy:      PolicyRotate,
			OnExhausted: ExhaustedReuse,
		})
	}
	return defaultSelector
}

// ResetManager clears the counters of the process-wide selector. It is meant
// to be paired with httpclientpool.ResetConnectionStats() at the start of a
// run so the diversity report is scoped to one execution.
func ResetManager() {
	Manager().Reset()
}
