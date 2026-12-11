package service

import (
	"bytes"
	"context"

	"github.com/tidwall/gjson"
)

func clientMetadataPassthrough(ctx context.Context, settings *SettingService) bool {
	if settings == nil {
		return false
	}
	_, enabled, _ := settings.GetGatewayForwardingSettings(ctx)
	return enabled
}

// Remove only client-owned user_id fields. Work on raw JSON so message contents,
// signed blocks and number representations elsewhere in the request stay intact.
// Visit all metadata objects and all user_id keys, including duplicate JSON keys.
func withoutClientMetadataUserID(body []byte) ([]byte, bool) {
	// Most native SDK calls omit metadata. Escaped JSON keys still need parsing.
	if !bytes.Contains(body, []byte(`"metadata"`)) && !bytes.Contains(body, []byte(`\u`)) {
		return body, false
	}
	var out []byte
	offset := 0
	parseRawJSONView(body).ForEach(func(key, metadata gjson.Result) bool {
		if key.Str != "metadata" || !metadata.IsObject() || !metadata.Get("user_id").Exists() {
			return true
		}
		if out == nil {
			out = make([]byte, 0, len(body))
		}
		out = append(out, body[offset:metadata.Index]...)
		out = append(out, '{')
		first := true
		metadata.ForEach(func(k, v gjson.Result) bool {
			if k.Str != "user_id" {
				if !first {
					out = append(out, ',')
				}
				first = false
				out = append(out, k.Raw...)
				out = append(out, ':')
				out = append(out, v.Raw...)
			}
			return true
		})
		out = append(out, '}')
		offset = metadata.Index + len(metadata.Raw)
		return true
	})
	if out == nil {
		return body, false
	}
	return append(out, body[offset:]...), true
}

// The handler retains its original parsed request for scheduling and subsequent
// attempts. Only the provider-facing copy can acquire provider-owned metadata.
func (s *GatewayService) anthropicForwardingRequest(ctx context.Context, account *Account, p *ParsedRequest) (*ParsedRequest, error) {
	if account == nil || account.Platform != PlatformAnthropic || clientMetadataPassthrough(ctx, s.settingService) {
		return p, nil
	}
	body, changed := withoutClientMetadataUserID(p.Body.Bytes())
	if !changed {
		return p, nil
	}
	out, err := p.CloneForBody(body)
	if err != nil {
		return nil, err
	}
	// This is the same scheduling attempt, with its accepted callback and resolved model.
	out.OnUpstreamAccepted = p.OnUpstreamAccepted
	out.Model = p.Model
	return out, nil
}
