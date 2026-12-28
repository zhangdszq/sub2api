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

// Discard the complete credential suffix, including auth schemes, quoted
// values and additional cookie pairs. Redact before applying display limits.
var accessSecret = regexp.MustCompile(`(?is)\b(?:[a-z0-9_-]*(?:authorization|cookie|token|secret|password|passwd|pwd|private[_-]?key|api[_-]?key|session[_-]?id|credential|signature)|key)["']?\s*[:=].*|\b(?:bearer|basic)\s+[^\s,"';]+|-----BEGIN [^-]*PRIVATE KEY-----.*`)

func RedactedAccessMessage(kind, message string) *AccessErrorMessage {
	clean := func(v string, limit int) string {
		v = strings.ToValidUTF8(strings.ReplaceAll(strings.TrimSpace(v), "\x00", ""), "")
		v = accessSecret.ReplaceAllString(v, "[已脱敏]")
		return truncateUTF8Bytes(redactContentModerationSecrets(v), limit)
	}
	kind, message = clean(kind, 128), clean(message, 4096)
	if message == "" && kind == "" {
		return nil
	}
	return &AccessErrorMessage{Type: kind, Message: message}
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
	case e.LocalRejection != nil:
		d.Source, d.Forwarded = "gateway", &no
		d.Client = RedactedAccessMessage(e.LocalRejection.Type, e.LocalRejection.Message)
		return d
	case e.Category == "blocked":
		d.Source, d.Forwarded = "gateway", &no
		d.Client = RedactedAccessMessage("invalid_request_error", "Request blocked by access policy")
		return d
	case e.Upstream >= 300:
		d.Source, d.Forwarded = "upstream", &yes
	case e.Category == "stream_error" || (e.Status == 200 && e.Category == "extra_usage"):
		d.Source = "stream"
	}
	if o == nil {
		return d
	}
	if d.Source == "stream" && (o.Phase == "upstream" || o.UpstreamLatencyMs != nil) {
		d.Forwarded = &yes
	}
	if e.Status >= 400 || d.Source == "stream" {
		d.Client = RedactedAccessMessage(o.Type, o.Message)
	}
	// Recovered retries can have different messages, even for the same
	// upstream status. Show matching attempts in order, not just the last one.
	var attempts []OpsUpstreamErrorEvent
	if json.Unmarshal([]byte(o.UpstreamErrors), &attempts) == nil {
		for _, a := range attempts {
			if a.Stage == string(GatewayFailureStageAccountAuth) || a.UpstreamStatusCode != e.Upstream {
				continue
			}
			if e.Upstream == 0 {
				if a.Kind != "request_error" {
					continue
				}
				if d.Source == "unknown" {
					d.Source = "network"
				}
			}
			raw := a.UpstreamResponseBody
			if !gjson.Get(raw, "error.message").Exists() {
				raw = a.Detail
			}
			msg := gjson.Get(raw, "error.message").String()
			if msg == "" {
				msg = a.Message
			}
			if m := RedactedAccessMessage(gjson.Get(raw, "error.type").String(), msg); m != nil {
				d.Upstream = append(d.Upstream, *m)
			}
		}
	}
	if e.Upstream == 0 && d.Source == "unknown" && (o.Phase == "network" || (o.Phase == "upstream" && o.UpstreamErrorMessage != "")) {
		d.Source = "network"
	}
	if (d.Source == "network" || d.Source == "stream") && len(d.Upstream) == 0 && o.UpstreamErrorMessage != "" && o.UpstreamErrorMessage != o.Message {
		d.Upstream = append(d.Upstream, *RedactedAccessMessage("upstream_error", o.UpstreamErrorMessage))
	}
	if e.Upstream >= 300 && len(d.Upstream) == 0 && o.UpstreamStatusCode != nil && *o.UpstreamStatusCode == e.Upstream {
		if m := RedactedAccessMessage("", o.UpstreamErrorMessage); m != nil {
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
