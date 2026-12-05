// Package targetbudget tracks the request budget and value of each scan
// target. A target is admitted only while its request budget allows it, and
// an executed template can lower its value enough to terminate that target
// before the whole scan runs.
package targetbudget

import (
	"strings"
	"sync"
	"time"
)

// Reason records why a target stopped receiving work.
type Reason string

const (
	// ReasonBudgetExhausted means the target has no request budget left for
	// the next template.
	ReasonBudgetExhausted Reason = "budget_exhausted"
	// ReasonNegativeBenefit means the target's value fell below the configured
	// threshold and early termination was enabled.
	ReasonNegativeBenefit Reason = "negative_benefit"
)

// Config controls one scan's per-target budget and value evaluation.
type Config struct {
	// Budget is the maximum number of requests a target may run. Zero is a
	// valid budget: no request is admitted. A negative budget rejects every
	// request as well, although callers normally disable the manager instead.
	Budget int64 `json:"budget"`
	// BenefitPerResult is the value credited for one finding. Zero defaults
	// to one.
	BenefitPerResult int64 `json:"benefit_per_result"`
	// RequestCost is the value charged for one request. Zero defaults to one.
	RequestCost int64 `json:"request_cost"`
	// StopOnNegativeBenefit terminates a target once its cumulative value is
	// below BenefitThreshold.
	StopOnNegativeBenefit bool `json:"stop_on_negative_benefit"`
	// BenefitThreshold is the value at or above which a target may continue.
	// It defaults to zero, so a negative value terminates.
	BenefitThreshold int64 `json:"benefit_threshold"`
}

func (c Config) normalized() Config {
	if c.BenefitPerResult == 0 {
		c.BenefitPerResult = 1
	}
	if c.RequestCost == 0 {
		c.RequestCost = 1
	}
	return c
}

// Decision is an immutable record of the point at which a target was
// terminated or could not admit more work.
type Decision struct {
	Target    string    `json:"target"`
	Budget    int64     `json:"budget"`
	Used      int64     `json:"used"`
	Benefit   int64     `json:"benefit"`
	Reason    Reason    `json:"reason"`
	Exhausted bool      `json:"exhausted"`
	At        time.Time `json:"at"`
}

// State is the target-budget-used-benefit record of one target. Values are
// copied by Manager methods, so a State can be kept without holding the
// manager lock.
type State struct {
	Target    string `json:"target"`
	Budget    int64  `json:"budget"`
	Used      int64  `json:"used"`
	Benefit   int64  `json:"benefit"`
	Results   int64  `json:"results,omitempty"`
	Exhausted bool   `json:"exhausted"`
	// Terminated reports that no more templates may run on the target.
	Terminated bool      `json:"terminated"`
	Reason     Reason    `json:"reason,omitempty"`
	Decision   *Decision `json:"decision,omitempty"`
}

// Remaining returns the requests left in the target's budget. It never goes
// below zero, including when a request was rejected because it did not fit.
func (s State) Remaining() int64 {
	if s.Budget <= s.Used {
		return 0
	}
	return s.Budget - s.Used
}

type targetState struct {
	target     string
	budget     int64
	used       int64
	results    int64
	adjustment int64
	exhausted  bool
	terminated bool
	reason     Reason
	decision   *Decision
}

// Manager keeps the budget state of every target seen by one scan. It is safe
// for concurrent use. Targets are keyed by their input string after trimming
// surrounding whitespace, so a target repeated in the input shares one budget
// instead of resetting it.
type Manager struct {
	mu        sync.RWMutex
	config    Config
	now       func() time.Time
	states    map[string]*targetState
	order     []string
	decisions []Decision
}

// New creates a manager for config.
func New(config Config) *Manager {
	return &Manager{
		config: config.normalized(),
		now:    time.Now,
		states: make(map[string]*targetState),
	}
}

// Config returns the normalized configuration the manager uses.
func (m *Manager) Config() Config {
	if m == nil {
		return Config{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

func targetKey(target string) string {
	return strings.TrimSpace(target)
}

// Allow reports whether requests fit in a target's current budget. It does not
// consume budget or create state, which makes it suitable for a decision
// check in a hot path.
func (m *Manager) Allow(target string, requests int64) bool {
	if m == nil {
		return true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.allowLocked(m.states[targetKey(target)], requests)
}

// CanSpend is an alias for Allow.
func (m *Manager) CanSpend(target string, requests int64) bool {
	return m.Allow(target, requests)
}

// Check is an alias for Allow.
func (m *Manager) Check(target string, requests int64) bool {
	return m.Allow(target, requests)
}

func (m *Manager) allowLocked(state *targetState, requests int64) bool {
	if requests < 0 {
		requests = 0
	}
	if state == nil {
		return requests <= m.config.Budget
	}
	if state.terminated || state.exhausted {
		return requests == 0
	}
	if state.used >= state.budget {
		return requests == 0
	}
	return requests <= state.budget-state.used
}

// Reserve consumes requests for target when they fit in its budget. The
// returned state is a snapshot of the target after the attempt. A false
// admission records a budget-exhaustion decision but does not consume the
// rejected requests.
func (m *Manager) Reserve(target string, requests int64) (State, bool) {
	if requests < 0 {
		requests = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	state := m.stateLocked(target)
	if !m.allowLocked(state, requests) {
		// A target that already stopped for a negative value keeps that
		// decision even if a later check would not fit in its budget. Budget
		// exhaustion is recorded only when it is the reason for rejection.
		if !state.terminated && requests > max(state.budget-state.used, 0) {
			m.exhaustLocked(state)
		}
		return m.snapshotLocked(state), false
	}
	if requests == 0 {
		return m.snapshotLocked(state), true
	}

	state.used += requests
	if state.used >= state.budget {
		m.exhaustLocked(state)
	}
	return m.snapshotLocked(state), true
}

// Observe records completed requests and findings for target. It is useful
// when request execution reports its own accounting. It marks a target
// exhausted at the exact boundary and evaluates negative benefit.
func (m *Manager) Observe(target string, requests, results int64) State {
	if requests < 0 {
		requests = 0
	}
	if results < 0 {
		results = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	state := m.stateLocked(target)
	if requests > 0 {
		state.used += requests
	}
	state.results += results
	m.evaluateLocked(state)
	return m.snapshotLocked(state)
}

// Settle records findings for the budget already reserved for target and
// re-evaluates its benefit. It is called after a template execution, so the
// request reservation and the execution's findings describe the same unit.
func (m *Manager) Settle(target string, results int64) State {
	if results < 0 {
		results = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	state := m.stateLocked(target)
	state.results += results
	m.evaluateLocked(state)
	return m.snapshotLocked(state)
}

// Record is an alias for Observe.
func (m *Manager) Record(target string, requests, results int64) State {
	return m.Observe(target, requests, results)
}

// AddBenefit applies an externally computed value delta to target. Negative
// deltas can force early termination when that option is enabled.
func (m *Manager) AddBenefit(target string, delta int64) State {
	m.mu.Lock()
	defer m.mu.Unlock()

	state := m.stateLocked(target)
	state.adjustment += delta
	m.evaluateLocked(state)
	return m.snapshotLocked(state)
}

// RecordBenefit is an alias for AddBenefit.
func (m *Manager) RecordBenefit(target string, delta int64) State {
	return m.AddBenefit(target, delta)
}

// State returns the current record for target. A target that has not spent
// anything yet still reports the configured budget.
func (m *Manager) State(target string) State {
	if m == nil {
		return State{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	state := m.states[targetKey(target)]
	if state == nil {
		return State{Target: targetKey(target), Budget: m.config.Budget}
	}
	return m.snapshotLocked(state)
}

// Snapshot is an alias for State.
func (m *Manager) Snapshot(target string) State {
	return m.State(target)
}

// States returns all target records in first-seen order.
func (m *Manager) States() []State {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	states := make([]State, 0, len(m.order))
	for _, target := range m.order {
		states = append(states, m.snapshotLocked(m.states[target]))
	}
	return states
}

// Decisions returns the termination decisions in the order they were made.
func (m *Manager) Decisions() []Decision {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	decisions := make([]Decision, len(m.decisions))
	copy(decisions, m.decisions)
	return decisions
}

func (m *Manager) stateLocked(target string) *targetState {
	key := targetKey(target)
	if state := m.states[key]; state != nil {
		return state
	}
	state := &targetState{
		target: key,
		budget: m.config.Budget,
	}
	m.states[key] = state
	m.order = append(m.order, key)
	return state
}

func (m *Manager) exhaustLocked(state *targetState) {
	if state.budget < 0 {
		state.budget = 0
	}
	state.exhausted = true
	if !state.terminated {
		state.terminated = true
		m.decideLocked(state, ReasonBudgetExhausted)
	}
}

func (m *Manager) evaluateLocked(state *targetState) {
	benefit := state.results*m.config.BenefitPerResult - state.used*m.config.RequestCost + state.adjustment
	if state.used >= state.budget {
		m.exhaustLocked(state)
	}
	if m.config.StopOnNegativeBenefit && benefit < m.config.BenefitThreshold && !state.terminated {
		state.terminated = true
		m.decideLocked(state, ReasonNegativeBenefit)
	}
}

func (m *Manager) decideLocked(state *targetState, reason Reason) {
	state.reason = reason
	decision := Decision{
		Target:    state.target,
		Budget:    state.budget,
		Used:      state.used,
		Benefit:   m.benefitLocked(state),
		Reason:    reason,
		Exhausted: state.exhausted,
		At:        m.now(),
	}
	state.decision = &decision
	m.decisions = append(m.decisions, decision)
}

func (m *Manager) benefitLocked(state *targetState) int64 {
	return state.results*m.config.BenefitPerResult - state.used*m.config.RequestCost + state.adjustment
}

func (m *Manager) snapshotLocked(state *targetState) State {
	snapshot := State{
		Target:     state.target,
		Budget:     state.budget,
		Used:       state.used,
		Benefit:    m.benefitLocked(state),
		Results:    state.results,
		Exhausted:  state.exhausted,
		Terminated: state.terminated,
		Reason:     state.reason,
	}
	if state.decision != nil {
		decision := *state.decision
		snapshot.Decision = &decision
	}
	return snapshot
}
