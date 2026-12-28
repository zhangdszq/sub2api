package repository

import "testing"

func TestAccessRiskRoute(t *testing.T) {
	for _, tt := range []struct {
		route, path string
		ok          bool
	}{
		{"/v1beta/models/*modelAction", "/v1beta/models/gemini:generateContent", true},
		{"/v1/responses/*subpath", "/v1/responses/compact", true},
		{"/v1/videos/:request_id", "/v1/videos/id", true},
		{"/v1/videos/:request_id", "/v1/videos/id/child", false},
		{"/v1/messages", "/v1/messages/count_tokens", false},
		{"/v1/messages", "/v1/messages", true},
	} {
		if accessRouteMatches(tt.route, tt.path) != tt.ok {
			t.Error(tt)
		}
	}
}
