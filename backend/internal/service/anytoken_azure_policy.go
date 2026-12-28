package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type azureSettings map[string]any

func azurePolicy(a *Account) azureSettings {
	if !managedAzureAccount(a) {
		return nil
	}
	m, _ := managedForwarding(a)["azure"].(map[string]any)
	return m
}
func (p azureSettings) value(k string) string { v, _ := p[k].(string); return v }
func (p azureSettings) rules(k string) map[string]any {
	var m map[string]any
	if raw := p.value(k); len(raw) > 0 && len(raw) <= 4096 {
		if json.Unmarshal([]byte(raw), &m) != nil || len(m) > 16 {
			return nil
		}
	}
	return m
}
func (p azureSettings) number(k string) float64 {
	v, _ := strconv.ParseFloat(toAzureString(p[k]), 64)
	return v
}
func toAzureString(v any) string { b, _ := json.Marshal(v); return string(b) }

var azureDeployment = regexp.MustCompile("^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$")
var azureParameter = regexp.MustCompile("^(temperature|top_p|seed|frequency_penalty|presence_penalty|parallel_tool_calls|reasoning_effort|verbosity|user)$")

func azureReadBody(req *http.Request) ([]byte, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, nil
	}
	data, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, err
	}
	setAzureBody(req, data)
	return data, nil
}
func setAzureBody(req *http.Request, data []byte) {
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	req.Body, _ = req.GetBody()
	req.ContentLength = int64(len(data))
}
func configureAzureRoute(req *http.Request, a *Account) error {
	p := azurePolicy(a)
	v := a.GetCredential("anytoken_azure_api_version")
	path := strings.TrimPrefix(req.URL.Path, "/openai/v1/")
	if ep := a.GetCredential("anytoken_azure_endpoint"); ep != "" {
		actual := strings.ReplaceAll(strings.TrimSuffix(path, "/compact"), "/", "_")
		if ep != actual {
			return errors.New("Azure endpoint does not match configured deployment")
		}
	}
	if path == "responses" || path == "responses/compact" {
		if override := p.value("responsesVersion"); override != "" {
			v = override
		}
	} else {
		switch path {
		case "chat/completions", "embeddings", "audio/speech", "audio/transcriptions", "audio/translations", "realtime", "moderations", "rerank", "images/generations":
		default:
			return errors.New("unsupported Azure endpoint")
		}
	}
	dated := azureDateVersion.MatchString(v)
	if dated {
		if _, err := time.Parse("2006-01-02", strings.TrimSuffix(v, "-preview")); err != nil {
			return errors.New("invalid Azure date")
		}
	}
	if !dated && v != "" && v != "preview" && v != "v1" {
		return errors.New("invalid Azure API version")
	}
	req.URL.RawPath = ""
	req.URL.RawQuery = ""
	if v != "" && v != "v1" {
		req.URL.RawQuery = "api-version=" + v
	}
	rules := p.rules("parameters")
	var model string
	if dated || len(rules) > 0 {
		if strings.HasPrefix(req.Header.Get("Content-Type"), "multipart/") {
			model, _ = req.Context().Value(azureDeploymentContext{}).(string)
		} else {
			data, err := azureReadBody(req)
			if err != nil {
				return err
			}
			model = gjson.GetBytes(data, "model").String()
			if path == "responses" || path == "chat/completions" {
				for k, val := range rules {
					if !azureParameter.MatchString(k) {
						return errors.New("unsupported Azure parameter")
					}
					if path == "responses" {
						switch k {
						case "reasoning_effort":
							k = "reasoning.effort"
						case "verbosity":
							k = "text.verbosity"
						}
					}
					data, err = sjson.SetBytes(data, k, val)
					if err != nil {
						return err
					}
				}
				if len(rules) > 0 {
					setAzureBody(req, data)
				}
			}
		}
	}
	if strings.HasPrefix(path, "responses") {
		if p.value("responsesPath") == "legacy" && !dated {
			return errors.New("dated version required")
		}
		if dated && p.value("responsesPath") != "v1" {
			req.URL.Path = "/openai/" + path
		}
	} else if dated {
		if !azureDeployment.MatchString(model) {
			return errors.New("invalid Azure deployment name")
		}
		req.URL.Path = "/openai/deployments/" + model + "/" + path
		if path == "realtime" {
			req.URL.Path = "/openai/realtime"
			req.URL.RawQuery += "&deployment=" + model
		}
	}
	for name, v := range p.rules("fixedHeaders") {
		name = strings.ToLower(name)
		value, ok := v.(string)
		if !ok || len(value) > 512 || strings.ContainsAny(value, "\r\n") || (name != "openai-beta" && (!channelHeaderName.MatchString(name) || channelForbiddenHeader.MatchString(name))) {
			return errors.New("invalid Azure header")
		}
		req.Header.Set(name, value)
	}
	return nil
}

type azureDeploymentContext struct{}
type azureDirectWS struct{}
type azureCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *azureCloseBody) Close() error { defer b.cancel(); return b.ReadCloser.Close() }

var azureKeyCursor sync.Map

func azureRoundTrip(req *http.Request, a *Account, do func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	if !managedAzureAccount(a) {
		return do(req)
	}
	p := azurePolicy(a)
	cancel := func() {}
	if n := p.number("timeoutSeconds"); n >= 5 && n <= 1800 {
		ctx, end := context.WithTimeout(req.Context(), time.Duration(n)*time.Second)
		cancel = end
		req = req.WithContext(ctx)
	}
	keys := strings.Split(req.Header.Get("api-key"), "\n")
	start := 0
	if len(keys) > 1 && keys[0] == "" {
		cancel()
		return nil, errors.New("invalid Azure keys")
	}
	if len(keys) > 1 {
		if len(keys) > 8 {
			cancel()
			return nil, errors.New("too many Azure keys")
		}
		counter, _ := azureKeyCursor.LoadOrStore(a.ID, &atomic.Uint64{})
		start = int((counter.(*atomic.Uint64).Add(1) - 1) % uint64(len(keys)))
		if p.value("keyMode") == "random" {
			start = rand.IntN(len(keys))
		}
		if req.GetBody == nil && req.Body != nil {
			if _, err := azureReadBody(req); err != nil {
				cancel()
				return nil, err
			}
		}
	}
	for i := 0; ; i++ {
		r := req.Clone(req.Context())
		if keys[0] != "" {
			r.Header.Set("api-key", keys[(start+i)%len(keys)])
		}
		if i > 0 && req.GetBody != nil {
			var err error
			r.Body, err = req.GetBody()
			if err != nil {
				cancel()
				return nil, err
			}
		}
		resp, err := do(r)
		if err != nil {
			cancel()
			return nil, err
		}
		if i+1 < len(keys) && (resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 429) {
			resp.Body.Close()
			continue
		}
		resp.Body = &azureCloseBody{resp.Body, cancel}
		return resp, nil
	}
}
