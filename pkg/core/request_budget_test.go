package core

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/targetbudget"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/types/scanstrategy"
)

type budgetTestExecuter struct {
	requests int
	results  int
	calls    atomic.Int64
}

func (b *budgetTestExecuter) Compile() error { return nil }
func (b *budgetTestExecuter) Requests() int  { return b.requests }
func (b *budgetTestExecuter) Execute(*scan.ScanContext) (bool, error) {
	b.calls.Add(1)
	return b.results > 0, nil
}
func (b *budgetTestExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	b.calls.Add(1)
	results := make([]*output.ResultEvent, b.results)
	for index := range results {
		results[index] = &output.ResultEvent{}
	}
	return results, nil
}

func budgetTestEngine(t *testing.T, config targetbudget.Config) *Engine {
	t.Helper()
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{Options: options, ResumeCfg: types.NewResumeCfg()})
	engine.SetRequestBudget(config)
	return engine
}

func budgetTestTemplates(executer *budgetTestExecuter, count int) []*templates.Template {
	templatesList := make([]*templates.Template, 0, count)
	for index := range count {
		templatesList = append(templatesList, &templates.Template{
			ID:       fmt.Sprintf("budget-%d", index),
			Executer: executer,
		})
	}
	return templatesList
}

type budgetAnnotationRecorder struct {
	events atomic.Int64
	last   atomic.Value
}

func (b *budgetAnnotationRecorder) callback(event *output.ResultEvent) {
	if event.RequestBudget == nil {
		return
	}
	b.events.Add(1)
	b.last.Store(event)
}

func runBudgetScan(engine *Engine, templatesList []*templates.Template, inputs ...string) {
	targets := &fakeTargetProvider{}
	for _, input := range inputs {
		targets.values = append(targets.values, &contextargs.MetaInput{Input: input})
	}
	engine.ExecuteScanWithOpts(context.Background(), templatesList, targets, true)
}

func TestRequestBudgetZeroAdmitsNoTemplate(t *testing.T) {
	engine := budgetTestEngine(t, targetbudget.Config{Budget: 0})
	executer := &budgetTestExecuter{requests: 1}
	var annotations budgetAnnotationRecorder
	engine.Callback = annotations.callback

	runBudgetScan(engine, budgetTestTemplates(executer, 4), "https://example.com")

	if calls := executer.calls.Load(); calls != 0 {
		t.Fatalf("executed %d templates with a zero budget", calls)
	}
	if got := annotations.events.Load(); got != 1 {
		t.Fatalf("budget annotations = %d, want 1", got)
	}
	state := engine.RequestBudget().State("https://example.com")
	if state.Budget != 0 || state.Used != 0 || !state.Exhausted || !state.Terminated {
		t.Fatalf("state = %#v, want budget 0, used 0, exhausted and terminated", state)
	}
	if state.Reason != targetbudget.ReasonBudgetExhausted {
		t.Fatalf("reason = %q, want %q", state.Reason, targetbudget.ReasonBudgetExhausted)
	}
	event := annotations.last.Load().(*output.ResultEvent)
	if event.RequestBudget.Budget != 0 || event.RequestBudget.Exhausted != true {
		t.Fatalf("annotation = %#v, want exhausted zero-budget record", event.RequestBudget)
	}
}

func TestRequestBudgetExactUseStopsRemainingTemplates(t *testing.T) {
	engine := budgetTestEngine(t, targetbudget.Config{Budget: 3})
	executer := &budgetTestExecuter{requests: 1}
	var annotations budgetAnnotationRecorder
	engine.Callback = annotations.callback

	runBudgetScan(engine, budgetTestTemplates(executer, 4), "https://example.com")

	if calls := executer.calls.Load(); calls != 3 {
		t.Fatalf("executed %d templates with budget 3, want 3", calls)
	}
	if got := annotations.events.Load(); got != 1 {
		t.Fatalf("budget annotations = %d, want 1", got)
	}
	state := engine.RequestBudget().State("https://example.com")
	if state.Used != 3 || !state.Exhausted || !state.Terminated {
		t.Fatalf("state = %#v, want used 3, exhausted and terminated", state)
	}
	decisions := engine.RequestBudgetDecisions()
	if len(decisions) != 1 || decisions[0].Reason != targetbudget.ReasonBudgetExhausted {
		t.Fatalf("decisions = %#v, want one budget-exhaustion decision", decisions)
	}
}

func TestRequestBudgetNegativeBenefitEndsTargetEarly(t *testing.T) {
	engine := budgetTestEngine(t, targetbudget.Config{
		Budget:                5,
		BenefitPerResult:      1,
		RequestCost:           1,
		StopOnNegativeBenefit: true,
	})
	executer := &budgetTestExecuter{requests: 1}
	var annotations budgetAnnotationRecorder
	engine.Callback = annotations.callback

	runBudgetScan(engine, budgetTestTemplates(executer, 5), "https://example.com")

	if calls := executer.calls.Load(); calls != 1 {
		t.Fatalf("executed %d templates after negative benefit, want 1", calls)
	}
	if got := annotations.events.Load(); got != 1 {
		t.Fatalf("budget annotations = %d, want 1", got)
	}
	state := engine.RequestBudget().State("https://example.com")
	if state.Used != 1 {
		t.Fatalf("used = %d, want 1", state.Used)
	}
	if state.Benefit != -1 {
		t.Fatalf("benefit = %d, want -1", state.Benefit)
	}
	if state.Exhausted {
		t.Fatal("negative benefit must stop before exhausting the budget")
	}
	if !state.Terminated || state.Reason != targetbudget.ReasonNegativeBenefit {
		t.Fatalf("state = %#v, want negative-benefit termination", state)
	}
	decisions := engine.RequestBudgetDecisions()
	if len(decisions) != 1 || decisions[0].Reason != targetbudget.ReasonNegativeBenefit {
		t.Fatalf("decisions = %#v, want one negative-benefit decision", decisions)
	}
}

func TestRequestBudgetDuplicateTargetSharesState(t *testing.T) {
	engine := budgetTestEngine(t, targetbudget.Config{Budget: 1})
	executer := &budgetTestExecuter{requests: 1}
	var annotations budgetAnnotationRecorder
	engine.Callback = annotations.callback

	runBudgetScan(engine, budgetTestTemplates(executer, 1), "https://example.com", "https://example.com")

	if calls := executer.calls.Load(); calls != 1 {
		t.Fatalf("duplicate target executed %d templates, want 1", calls)
	}
	if got := annotations.events.Load(); got != 1 {
		t.Fatalf("duplicate target produced %d annotations, want 1", got)
	}
	states := engine.RequestBudgetStates()
	if len(states) != 1 {
		t.Fatalf("duplicate target produced %d states, want 1", len(states))
	}
	if states[0].Used != 1 || !states[0].Exhausted {
		t.Fatalf("state = %#v, want used 1 and exhausted", states[0])
	}
}

func TestRequestBudgetStopsHostSprayTemplates(t *testing.T) {
	engine := budgetTestEngine(t, targetbudget.Config{Budget: 2})
	engine.options.ScanStrategy = scanstrategy.HostSpray.String()
	executer := &budgetTestExecuter{requests: 1}
	var annotations budgetAnnotationRecorder
	engine.Callback = annotations.callback

	runBudgetScan(engine, budgetTestTemplates(executer, 4), "https://example.com")

	if calls := executer.calls.Load(); calls != 2 {
		t.Fatalf("host spray executed %d templates with budget 2, want 2", calls)
	}
	if got := annotations.events.Load(); got != 1 {
		t.Fatalf("host spray produced %d budget annotations, want 1", got)
	}
	state := engine.RequestBudget().State("https://example.com")
	if state.Used != 2 || !state.Exhausted {
		t.Fatalf("state = %#v, want used 2 and exhausted", state)
	}
}

func TestRequestBudgetDisabledByDefault(t *testing.T) {
	options := &types.Options{
		BulkSize:                1,
		TemplateThreads:         1,
		HeadlessBulkSize:        1,
		HeadlessTemplateThreads: 1,
	}
	engine := New(options)
	engine.SetExecuterOptions(&protocols.ExecutorOptions{Options: options, ResumeCfg: types.NewResumeCfg()})
	if engine.RequestBudget() != nil {
		t.Fatal("request budgeting was enabled for zero-value options")
	}
	executer := &budgetTestExecuter{requests: 1}
	var annotations budgetAnnotationRecorder
	engine.Callback = annotations.callback
	runBudgetScan(engine, budgetTestTemplates(executer, 4), "https://example.com")
	if calls := executer.calls.Load(); calls != 4 {
		t.Fatalf("executed %d templates without budgeting, want 4", calls)
	}
	if got := annotations.events.Load(); got != 0 {
		t.Fatalf("disabled budgeting produced %d annotations, want 0", got)
	}
}
