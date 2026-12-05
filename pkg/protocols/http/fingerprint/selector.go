package fingerprint

import (
	"math"
	"math/rand/v2"
	"sort"
	"sync"
)

// SelectionPolicy decides how a variant is chosen when more than one unused
// compatible variant is available.
type SelectionPolicy uint8

const (
	// PolicyRotate walks the compatible variant list in order with a
	// per (template,target) cursor. It is deterministic and gives the most
	// even distribution, which keeps the hot path allocation-free.
	PolicyRotate SelectionPolicy = iota
	// PolicyRandom picks uniformly among the unused compatible variants.
	PolicyRandom
)

// ExhaustedAction decides what happens when every compatible variant has
// already been used against a given template+target pair.
type ExhaustedAction uint8

const (
	// ExhaustedReuse reuses the compatible variant with the lowest use count
	// and marks the selection as a reuse. Traffic stays diversified because
	// the least-used variant is always preferred.
	ExhaustedReuse ExhaustedAction = iota
	// ExhaustedError returns ErrVariantExhausted and leaves all counters
	// untouched so the caller can decide how to send the request.
	ExhaustedError
)

// Config configures a Selector.
type Config struct {
	// Variants is the selectable variant set. An empty slice is legal at
	// construction time (Select then returns ErrEmptyVariant) and may be
	// populated later via Replace.
	Variants []Variant
	// Policy selects the choice strategy among unused variants.
	Policy SelectionPolicy
	// OnExhausted selects the behaviour once all compatible variants were
	// used against a template+target pair.
	OnExhausted ExhaustedAction
}

// Selection is the result of a Select call.
type Selection struct {
	// Variant is the chosen variant, never nil on success.
	Variant *Variant
	// Reused is true when every compatible variant had already been used
	// against the template+target pair and the variant was selected again.
	Reused bool
}

// TableRow is one row of the "template -> variant -> use count" table,
// optionally broken down per target.
type TableRow struct {
	TemplateID string
	Target     string
	VariantID  string
	Count      int64
}

// targetState tracks, for one template+target pair, how often each variant
// was used and the rotation cursor into the compatible variant list.
type targetState struct {
	// counts maps variant id -> selections against this target.
	counts map[string]int64
	cursor int
}

// Selector performs per-request variant selection and owns the
// "template -> fingerprint variant -> use count" table. It is safe for
// concurrent use; the hot critical section only touches in-memory maps.
type Selector struct {
	mu sync.Mutex

	// variants and byID are the registered set. compatible holds
	// precomputed, allocation-free per-scheme lookup slices.
	variants   []*Variant
	byID       map[string]*Variant
	compatible [3][]*Variant // indexed by Scheme

	policy      SelectionPolicy
	onExhausted ExhaustedAction

	// table[templateID][target][variantID] = use count.
	table map[string]map[string]map[string]int64
	// states[templateID][target] = rotation state.
	states map[string]map[string]*targetState

	// global counts per variant, across all templates and targets.
	globalCounts map[string]int64

	totalSelections   int64
	reusedSelections  int64
	exhaustionEvents  int64
	incompatibleSkips int64
}

// NewSelector builds a selector from cfg. Every variant is validated and
// duplicate ids are rejected; an empty variant set is accepted and reported
// lazily from Select as ErrEmptyVariant.
func NewSelector(cfg Config) (*Selector, error) {
	s := &Selector{
		policy:       cfg.Policy,
		onExhausted:  cfg.OnExhausted,
		byID:         make(map[string]*Variant),
		table:        make(map[string]map[string]map[string]int64),
		states:       make(map[string]map[string]*targetState),
		globalCounts: make(map[string]int64),
	}
	if err := s.replaceLocked(cfg.Variants); err != nil {
		return nil, err
	}
	return s, nil
}

// Replace swaps the whole variant set, resetting every per-target rotation
// state. The usage table and global counters are intentionally preserved so
// a mid-scan reconfiguration does not erase the diversity report.
func (s *Selector) Replace(variants []Variant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceLocked(variants)
}

func (s *Selector) replaceLocked(variants []Variant) error {
	byID := make(map[string]*Variant, len(variants))
	owned := make([]*Variant, 0, len(variants))
	for i := range variants {
		v := &variants[i]
		if err := v.Validate(); err != nil {
			return err
		}
		if _, exists := byID[v.ID]; exists {
			return ErrInvalidVariant // duplicate id
		}
		byID[v.ID] = v
		owned = append(owned, v)
	}

	var compatible [3][]*Variant
	for _, scheme := range []Scheme{SchemeAny, SchemeHTTP, SchemeHTTPS} {
		for _, v := range owned {
			if v.Compatible(scheme) {
				compatible[scheme] = append(compatible[scheme], v)
			}
		}
	}

	s.variants = owned
	s.byID = byID
	s.compatible = compatible
	// Rotation cursors are keyed to the old set; drop them.
	s.states = make(map[string]map[string]*targetState)
	return nil
}

// Len returns the number of registered variants.
func (s *Selector) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.variants)
}

// Select chooses a variant for one request of templateID against target and
// records the usage in the table. It covers the four boundary cases:
//
//   - empty variant set -> ErrEmptyVariant
//   - no variant compatible with the scheme -> ErrNoCompatibleVariant
//   - all compatible variants already used -> ExhaustedAction policy
//   - otherwise the least-used / next-rotating unused variant is picked,
//     so the same variant is never repeated against a target while an
//     unused one remains.
func (s *Selector) Select(templateID, target string, scheme Scheme) (Selection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.variants) == 0 {
		return Selection{}, ErrEmptyVariant
	}

	candidates := s.compatible[scheme]
	if len(candidates) == 0 {
		s.incompatibleSkips++
		return Selection{}, ErrNoCompatibleVariant
	}

	state := s.stateLocked(templateID, target)

	// First pass: collect the unused compatible variants.
	unused := make([]*Variant, 0, len(candidates))
	var leastUsed *Variant
	var leastCount int64 = math.MaxInt64
	for _, v := range candidates {
		count := state.counts[v.ID]
		if count == 0 {
			unused = append(unused, v)
		}
		if count < leastCount {
			leastCount = count
			leastUsed = v
		}
	}

	var chosen *Variant
	reused := false

	if len(unused) > 0 {
		chosen = s.pickUnusedLocked(unused, state)
	} else {
		// Exhausted: every compatible variant has been used here.
		s.exhaustionEvents++
		if s.onExhausted == ExhaustedError {
			return Selection{}, ErrVariantExhausted
		}
		chosen = leastUsed
		reused = true
	}

	s.recordLocked(templateID, target, chosen.ID)
	if reused {
		s.reusedSelections++
	}
	return Selection{Variant: chosen, Reused: reused}, nil
}

// pickUnusedLocked selects one unused variant according to the policy and
// advances the per-target rotation cursor.
func (s *Selector) pickUnusedLocked(unused []*Variant, state *targetState) *Variant {
	if s.policy == PolicyRandom {
		return unused[rand.IntN(len(unused))]
	}
	n := len(unused)
	idx := state.cursor % n
	state.cursor++
	return unused[idx]
}

// stateLocked returns (creating on first use) the rotation state for a
// template+target pair.
func (s *Selector) stateLocked(templateID, target string) *targetState {
	targets := s.states[templateID]
	if targets == nil {
		targets = make(map[string]*targetState)
		s.states[templateID] = targets
	}
	state := targets[target]
	if state == nil {
		state = &targetState{counts: make(map[string]int64)}
		targets[target] = state
	}
	return state
}

// recordLocked increments every view of the usage table.
func (s *Selector) recordLocked(templateID, target, variantID string) {
	templates := s.table[templateID]
	if templates == nil {
		templates = make(map[string]map[string]int64)
		s.table[templateID] = templates
	}
	targets := templates[target]
	if targets == nil {
		targets = make(map[string]int64)
		templates[target] = targets
	}
	targets[variantID]++

	state := s.stateLocked(templateID, target)
	state.counts[variantID]++
	s.globalCounts[variantID]++
	s.totalSelections++
}

// Release undoes the last accounting of a selection when the request could
// not actually be sent (build failure, rate limit drop). It keeps the
// rotation cursor moving forward but removes one use from every counter, so
// an aborted request does not burn a variant's "unused" slot. It is safe
// to call with an empty variantID.
func (s *Selector) Release(templateID, target, variantID string) {
	if variantID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if targets, ok := s.table[templateID]; ok {
		if variants, ok := targets[target]; ok {
			if count, ok := variants[variantID]; ok && count > 0 {
				if count == 1 {
					delete(variants, variantID)
				} else {
					variants[variantID] = count - 1
				}
			}
		}
	}
	if stateByTarget, ok := s.states[templateID]; ok {
		if state, ok := stateByTarget[target]; ok {
			if count, ok := state.counts[variantID]; ok && count > 0 {
				if count == 1 {
					delete(state.counts, variantID)
				} else {
					state.counts[variantID] = count - 1
				}
			}
		}
	}
	if count, ok := s.globalCounts[variantID]; ok && count > 0 {
		if count == 1 {
			delete(s.globalCounts, variantID)
		} else {
			s.globalCounts[variantID] = count - 1
		}
	}
	if s.totalSelections > 0 {
		s.totalSelections--
	}
}

// Variant looks up a registered variant by id.
func (s *Selector) Variant(id string) (*Variant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.byID[id]
	return v, ok
}

// TableRows returns a snapshot of the full
// "template -> target -> variant -> use count" table, sorted for stable
// output.
func (s *Selector) TableRows() []TableRow {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows := make([]TableRow, 0)
	for templateID, targets := range s.table {
		for target, variants := range targets {
			for variantID, count := range variants {
				rows = append(rows, TableRow{
					TemplateID: templateID,
					Target:     target,
					VariantID:  variantID,
					Count:      count,
				})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].TemplateID != rows[j].TemplateID {
			return rows[i].TemplateID < rows[j].TemplateID
		}
		if rows[i].Target != rows[j].Target {
			return rows[i].Target < rows[j].Target
		}
		return rows[i].VariantID < rows[j].VariantID
	})
	return rows
}

// TemplateUsage returns the aggregated per-variant use counts of one
// template across all of its targets.
func (s *Selector) TemplateUsage(templateID string) map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make(map[string]int64)
	for _, variants := range s.table[templateID] {
		for variantID, count := range variants {
			out[variantID] += count
		}
	}
	return out
}

// Reset clears every counter and rotation state but keeps the registered
// variant set. It mirrors the per-run reset pattern of the connection stats.
func (s *Selector) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.table = make(map[string]map[string]map[string]int64)
	s.states = make(map[string]map[string]*targetState)
	s.globalCounts = make(map[string]int64)
	s.totalSelections = 0
	s.reusedSelections = 0
	s.exhaustionEvents = 0
	s.incompatibleSkips = 0
}
