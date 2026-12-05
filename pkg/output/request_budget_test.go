package output

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/stretchr/testify/require"
)

func TestStandardWriterEmitsRequestBudgetAnnotation(t *testing.T) {
	writer, err := NewStandardWriter(&types.Options{JSONL: true})
	require.NoError(t, err)
	outputFile := &testWriteCloser{}
	writer.outputFile = outputFile
	writer.DisableStdout = true

	event := &ResultEvent{
		TemplateID: "budgeted-template",
		Type:       "http",
		Host:       "https://example.com",
		Error:      "target request budget stopped scan",
		RequestBudget: &RequestBudgetInfo{
			Budget:     2,
			Used:       2,
			Benefit:    -2,
			Exhausted:  true,
			Terminated: true,
			Reason:     "budget_exhausted",
		},
	}
	require.NoError(t, writer.Write(event))

	var written struct {
		RequestBudget *RequestBudgetInfo `json:"request-budget"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(outputFile.String())), &written))
	require.Equal(t, event.RequestBudget, written.RequestBudget)
}
