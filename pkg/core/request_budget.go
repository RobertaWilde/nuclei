package core

import (
	"fmt"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/targetbudget"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// reserveRequestBudget admits the template's declared requests for one target.
// A template is treated as one unit because its Requests count can describe
// hundreds of generated requests; admitting it with only part of its cost
// would let the scan exceed the target's cap.
func (e *Engine) reserveRequestBudget(
	template *templates.Template, value *contextargs.MetaInput,
) (targetbudget.State, bool, bool) {
	if e.targetBudget == nil || value == nil || value.Input == "" || template == nil {
		return targetbudget.State{}, true, false
	}
	requests := int64(templateRequestCost(template))
	if requests < 1 {
		requests = 1
	}
	state, admitted := e.targetBudget.Reserve(value.Input, requests)
	return state, admitted, true
}

// templateRequestCost is the number of requests a template declares. Workflow
// templates have no top-level executer, so their root steps are summed the way
// the scan plan estimates them. The root cap is enough to stop a workflow
// before it starts; steps still enforce their own execution semantics.
func templateRequestCost(template *templates.Template) int {
	if template == nil {
		return 0
	}
	if template.Executer != nil {
		return template.Executer.Requests()
	}
	if template.CompiledWorkflow == nil {
		return 0
	}
	var requests int
	for _, workflow := range template.CompiledWorkflow.Workflows {
		for _, executer := range workflow.Executers {
			if executer != nil && executer.Executer != nil {
				requests += executer.Executer.Requests()
			}
		}
	}
	return requests
}

// settleRequestBudget attributes the results of an admitted template to the
// target and evaluates whether its value should terminate the target early.
func (e *Engine) settleRequestBudget(template *templates.Template, value *contextargs.MetaInput, results int64) {
	if e.targetBudget == nil || value == nil || value.Input == "" {
		return
	}
	state := e.targetBudget.Settle(value.Input, results)
	e.annotateRequestBudget(template, value, state)
}

// requestBudgetStopped reports whether a target can no longer run a template.
// The supplied template is used only for its annotation if the target has
// not been reported yet.
func (e *Engine) requestBudgetStopped(template *templates.Template, value *contextargs.MetaInput) bool {
	if e.targetBudget == nil || value == nil || value.Input == "" {
		return false
	}
	if e.targetBudget.Allow(value.Input, 1) {
		return false
	}
	e.annotateRequestBudget(template, value, e.targetBudget.State(value.Input))
	return true
}

func (e *Engine) annotateRequestBudget(
	template *templates.Template, value *contextargs.MetaInput, state targetbudget.State,
) {
	if e.targetBudget == nil || template == nil || value == nil || value.Input == "" || !state.Terminated {
		return
	}
	if _, loaded := e.budgetNotified.LoadOrStore(state.Target, struct{}{}); loaded {
		return
	}

	reason := string(state.Reason)
	if reason == "" {
		reason = string(targetbudget.ReasonBudgetExhausted)
	}
	errorMessage := fmt.Sprintf(
		"target request budget stopped scan: reason=%s budget=%d used=%d benefit=%d",
		reason, state.Budget, state.Used, state.Benefit,
	)
	event := &output.ResultEvent{
		TemplateID:    template.ID,
		TemplatePath:  template.Path,
		Info:          template.Info,
		Type:          template.Type().String(),
		Host:          value.Input,
		MatcherStatus: false,
		Error:         errorMessage,
		Timestamp:     time.Now(),
		RequestBudget: &output.RequestBudgetInfo{
			Budget:     state.Budget,
			Used:       state.Used,
			Benefit:    state.Benefit,
			Exhausted:  state.Exhausted,
			Terminated: state.Terminated,
			Reason:     reason,
		},
	}
	if event.Metadata == nil {
		event.Metadata = make(map[string]interface{})
	}
	event.Metadata["request-budget"] = map[string]interface{}{
		"budget":     state.Budget,
		"used":       state.Used,
		"benefit":    state.Benefit,
		"exhausted":  state.Exhausted,
		"terminated": state.Terminated,
		"reason":     reason,
	}

	if e.Callback != nil {
		e.Callback(event)
	} else if e.executerOpts != nil && e.executerOpts.Output != nil {
		_ = e.executerOpts.Output.Write(event)
	}
}
