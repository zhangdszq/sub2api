package requestmodel

import (
	"slices"
	"strings"
	"testing"
)

func TestFableAdvisorModels(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"plain", `{"model":"executor","messages":[{"role":"user","content":"advisor_20260301"}]}`, nil},
		{"normal", `{"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-fable-5-1"}],"model":"executor"}`, []string{"claude-fable-5-1"}},
		{"custom", `{"tools":[{"type":"custom","name":"advisor","model":"claude-fable-5-1","input_schema":{"type":"advisor_20260301","model":"claude-fable-5"}}]}`, nil},
		{"escaped", `{"t\u006fols":[{"m\u006fdel":"claude-fable-5","type":"advis\u006fr_20260301"}]}`, []string{"claude-fable-5"}},
		{"duplicate candidates", `{"Tools":[{"model":"claude-fable-5","MODEL":"claude-fable-5-1","type":"advisor_20260301"}],"tools":[{"type":"irrelevant","Type":"advisor_20260301","model":"claude-fable-5-2"}]}`, []string{"claude-fable-5", "claude-fable-5-1", "claude-fable-5-2"}},
		{"other fields", `{"messages":[{"role":"assistant","content":[{"type":"advisor_20260301","model":"claude-fable-5"}]}],"metadata":{"tools":[{"type":"advisor_20260301","model":"claude-fable-5"}]}}`, nil},
		{"invalid", `{"tools":[null, 4, false, {},{"type":"advisor_20260301","model":4},{"type":"advisor_20260301","model":" "}]}`, nil},
		{"non-Fable", `{"tools":[{"name":"advisor","type":"advisor_20260301","model":"claude-opus-5-5"}]}`, nil},
		{"other", `{"tools":[{"type":"web_search_20260318","name":"web_search"},{"type":"code_execution_20260521","name":"code_execution"}]}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.body)
			got := FableAdvisorModels(body)
			if string(body) != tc.body {
				t.Fatal("modified request")
			}
			clear(body)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	advisor := `"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-fable-5"}]`
	for _, primary := range []string{"", "claude-sonnet-5-5"} {
		p := `{"model":"` + primary + `",` + advisor + `}`
		if got := FromBodyForRoute("/v1/messages", "application/json", []byte(p)); got != primary {
			t.Fatalf("advisor became primary %q", got)
		}
	}
	if got := FableAdvisorModels([]byte(strings.Repeat(" ", 10))); len(got) != 0 {
		t.Fatalf("unexpected %v", got)
	}
}
