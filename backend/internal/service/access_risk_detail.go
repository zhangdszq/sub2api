package service

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/tidwall/gjson"
)

// Use only structured error fields. Never expose raw response bodies, request
// payloads, credentials, account identifiers or proxy metadata in risk reports.
type AccessErrorMessage struct {
	Type    string `json:"type,omitempty"`
	Message string `json:"message"`
}

type AccessDetail struct {
	ID        string               `json:"id"`
	Source    string               `json:"source"`
	Forwarded *bool                `json:"forwarded"`
	Client    *AccessErrorMessage  `json:"client,omitempty"`
	Upstream  []AccessErrorMessage `json:"upstream,omitempty"`
}

var accessSecret = regexp.MustCompile(`(?i)\b(?:bearer\s+|(?:authorization|(?:x-)?api[-_]?key|password|cookie|token|secret)["']?\s*[:=]\s*["']?)(?:bearer\s+)?[^\s,"';]+`)

func accessMessage(kind, message string) *AccessErrorMessage {
	clean := func(v string) string {
		v = strings.ToValidUTF8(strings.TrimSpace(v), "")
		v = accessSecret.ReplaceAllString(v, "[已脱敏]")
		return redactContentModerationSecrets(v)
	}
	if message == "" && kind == "" {
		return nil
	}
	return &AccessErrorMessage{Type: clean(truncateUTF8Bytes(kind, 128)), Message: clean(truncateUTF8Bytes(message, 4096))}
}

func (r *AccessRisk) Detail(ctx context.Context, id int64) (*AccessDetail, error) {
	e, o, err := r.repo.AccessError(ctx, id)
	if err != nil || e == nil {
		return nil, err
	}
	return describeAccessError(e, o), nil
}

func describeAccessError(e *AccessEvent, o *OpsErrorLogDetail) *AccessDetail {
	yes, no := true, false
	d := &AccessDetail{ID: e.ID, Source: "unknown"}
	switch {
	case e.Category == "blocked":
		d.Source, d.Forwarded = "gateway", &no
		d.Client = accessMessage("invalid_request_error", "Request blocked by access policy")
		return d
	case e.Upstream >= 300:
		d.Source, d.Forwarded = "upstream", &yes
	case e.Category == "stream_error" || (e.Status == 200 && e.Category == "extra_usage"):
		d.Source = "stream"
	}
	if o == nil {
		return d
	}
	if e.Status >= 400 || d.Source == "stream" {
		d.Client = accessMessage(o.Type, o.Message)
	}
	// Recovered retries can have different messages, even for the same
	// upstream status. Show matching attempts in order, not just the last one.
	var attempts []OpsUpstreamErrorEvent
	if json.Unmarshal([]byte(o.UpstreamErrors), &attempts) == nil {
		for _, a := range attempts {
			if a.Stage == string(GatewayFailureStageAccountAuth) || a.UpstreamStatusCode < 300 || a.UpstreamStatusCode != e.Upstream {
				continue
			}
			msg := gjson.Get(a.UpstreamResponseBody, "error.message").String()
			if msg == "" {
				msg = a.Message
			}
			if m := accessMessage(gjson.Get(a.UpstreamResponseBody, "error.type").String(), msg); m != nil {
				d.Upstream = append(d.Upstream, *m)
			}
		}
	}
	if e.Upstream >= 300 && len(d.Upstream) == 0 && o.UpstreamStatusCode != nil && *o.UpstreamStatusCode == e.Upstream {
		if m := accessMessage("", o.UpstreamErrorMessage); m != nil {
			d.Upstream = append(d.Upstream, *m)
		}
	}
	// No recorded HTTP status by itself does not prove a local rejection.
	noAttempts := o.UpstreamErrors == "" || o.UpstreamErrors == "null" || o.UpstreamErrors == "[]"
	if d.Source == "unknown" && noAttempts && o.AccountID == nil && o.UpstreamLatencyMs == nil &&
		o.UpstreamStatusCode == nil && o.UpstreamErrorMessage == "" {
		switch o.Phase {
		case "auth", "request", "billing", "concurrency", "routing":
			d.Source, d.Forwarded = "gateway", &no
		}
	}
	return d
}
