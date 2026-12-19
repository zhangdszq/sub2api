//go:build unit

package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/repository"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type tierE2EKeyRepo struct {
	service.APIKeyRepository
	key      *service.APIKey
	group    *service.Group
	fail     bool
	lookups  int
	onLookup func(int)
}

func (r *tierE2EKeyRepo) GetByKeyForAuth(_ context.Context, _ string) (*service.APIKey, error) {
	return r.key, nil
}
func (r *tierE2EKeyRepo) UpdateLastUsed(context.Context, int64, time.Time) error { return nil }
func (r *tierE2EKeyRepo) GetAuthoritativeTierGroup(_ context.Context, id, owner int64, credential string, group *int64) (*service.Group, error) {
	r.lookups++
	if r.onLookup != nil {
		r.onLookup(r.lookups)
	}
	if r.fail {
		return nil, errors.New("tier db unavailable")
	}
	if id != r.key.ID || owner != r.key.UserID || credential != r.key.Key || group == nil || *group != r.group.ID {
		return nil, errors.New("binding changed")
	}
	return r.group, nil
}

type tierE2EAccounts struct {
	service.AccountRepository
	accounts map[int64]*service.Account
}

type tierE2EChannels struct {
	service.ChannelRepository
	chained bool
}

func (r *tierE2EChannels) ListAll(context.Context) ([]service.Channel, error) {
	target := "claude-fable-5-2"
	if r.chained {
		target = "alias2"
	}
	return []service.Channel{{ID: 1, Status: service.StatusActive, GroupIDs: []int64{48}, ModelMapping: map[string]map[string]string{service.PlatformAnthropic: {"alias": target}}}}, nil
}
func (*tierE2EChannels) GetGroupPlatforms(context.Context, []int64) (map[int64]string, error) {
	return map[int64]string{48: service.PlatformAnthropic}, nil
}

func (r *tierE2EAccounts) GetByID(_ context.Context, id int64) (*service.Account, error) {
	return r.accounts[id], nil
}
func (r *tierE2EAccounts) ListModelAvailabilityCandidates(context.Context, *int64, []string, bool) ([]service.Account, error) {
	return nil, nil
}

func TestTierPolicyRealAuthHandlerSelectionAndForward(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, model string
		endpoint    string
		fail        bool
		max         bool
		fallback    bool
		channel     bool
		antigravity string
		want        int
		selected    int64
		advisor     string
	}{
		{"max selected over pro", "claude-fable-5-2", "messages", false, true, false, false, "", 200, 2, ""},
		{"no max cannot select pro", "claude-fable-5-2", "messages", false, false, false, false, "", 503, 0, ""},
		{"account alias cannot select pro", "alias", "messages", false, false, false, false, "", 503, 0, ""},
		{"mixed antigravity pro alias cannot escape", "alias", "messages", false, false, false, false, "PRO", 503, 0, ""},
		{"mixed antigravity max label is not Claude Max", "alias", "messages", false, false, false, false, "MAX", 503, 0, ""},
		{"channel antigravity pro alias chain cannot escape", "alias", "messages", false, false, false, true, "CHAIN_PRO", 503, 0, ""},
		{"channel antigravity max alias chain cannot escape", "alias", "messages", false, false, false, true, "CHAIN_MAX", 503, 0, ""},
		{"channel alias selects max", "alias", "messages", false, true, false, true, "", 200, 2, ""},
		{"channel alias cannot select pro", "alias", "messages", false, false, false, true, "", 503, 0, ""},
		{"chat channel alias cannot select pro", "alias", "chat/completions", false, false, false, true, "", 503, 0, ""},
		{"chat channel alias selects max", "alias", "chat/completions", false, true, false, true, "", 200, 2, ""},
		{"responses channel alias cannot select pro", "alias", "responses", false, false, false, true, "", 503, 0, ""},
		{"responses channel alias selects max", "alias", "responses", false, true, false, true, "", 200, 2, ""},
		{"count cannot select pro", "claude-fable-5-2", "messages/count_tokens", false, false, false, false, "", 503, 0, ""},
		{"count selects max", "claude-fable-5-2", "messages/count_tokens", false, true, false, false, "", 200, 2, ""},
		{"count account alias cannot select pro", "alias", "messages/count_tokens", false, false, false, false, "", 503, 0, ""},
		{"authority down fails closed", "claude-fable-5-2", "messages", true, true, false, false, "", 503, 0, ""},
		{"fallback preserves source restriction", "claude-fable-5-2", "messages", false, true, true, false, "", 200, 2, ""},
		{"fallback cannot use pro", "claude-fable-5-2", "messages", false, false, true, false, "", 503, 0, ""},
		{"count fallback rule enabled after selection", "claude-fable-5-2", "messages/count_tokens", false, false, true, false, "", 503, 0, ""},
		{"advisor claude-fable-5 messages Max", "claude-sonnet-5-5", "messages", false, true, false, false, "", 200, 2, "claude-fable-5"},
		{"advisor claude-fable-5 messages unavailable", "claude-sonnet-5-5", "messages", false, false, false, false, "", 503, 0, "claude-fable-5"},
		{"advisor claude-fable-5-1 messages Max", "claude-sonnet-5-5", "messages", false, true, false, false, "", 200, 2, "claude-fable-5-1"},
		{"advisor claude-fable-5-1 messages unavailable", "claude-sonnet-5-5", "messages", false, false, false, false, "", 503, 0, "claude-fable-5-1"},
		{"advisor claude-fable-5 messages/count_tokens Max", "claude-sonnet-5-5", "messages/count_tokens", false, true, false, false, "", 200, 2, "claude-fable-5"},
		{"advisor claude-fable-5 messages/count_tokens unavailable", "claude-sonnet-5-5", "messages/count_tokens", false, false, false, false, "", 503, 0, "claude-fable-5"},
		{"advisor claude-fable-5-1 messages/count_tokens Max", "claude-sonnet-5-5", "messages/count_tokens", false, true, false, false, "", 200, 2, "claude-fable-5-1"},
		{"advisor claude-fable-5-1 messages/count_tokens unavailable", "claude-sonnet-5-5", "messages/count_tokens", false, false, false, false, "", 503, 0, "claude-fable-5-1"},
		{"advisor fallback keeps Max policy", "claude-sonnet-5-5", "messages", false, true, true, false, "", 200, 2, "claude-fable-5-1"},
		{"advisor fallback without Max", "claude-sonnet-5-5", "messages/count_tokens", false, false, true, false, "", 503, 0, "claude-fable-5"},
		{"advisor policy authority unavailable", "claude-sonnet-5-5", "messages", true, true, false, false, "", 503, 0, "claude-fable-5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := &service.Group{ID: 48, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive, SubscriptionType: service.SubscriptionTypeStandard, RateMultiplier: 1, ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
			route := group
			if tc.fallback {
				route = &service.Group{ID: 49, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive, SubscriptionType: service.SubscriptionTypeStandard, RateMultiplier: 1, ModelTierRestrictions: map[string]string{}}
				group.ClaudeCodeOnly = true
				group.FallbackGroupID = &route.ID
			}
			if tc.name == "count fallback rule enabled after selection" {
				group.ModelTierRestrictions = map[string]string{}
			}
			if tc.advisor != "" {
				group.ModelTierRestrictions[tc.advisor] = "MAX_ONLY"
			}
			cached := *group
			cached.ModelTierRestrictions = nil
			mk := func(id int64, tier, typ string) *service.Account {
				a := &service.Account{ID: id, Priority: int(id), Concurrency: 5, Status: service.StatusActive, Schedulable: true, Platform: service.PlatformAnthropic, Type: typ, Credentials: map[string]any{"access_token": "unit-only", "api_key": "unit-only"}, Extra: map[string]any{"anytoken_pool_tier": tier}, AccountGroups: []service.AccountGroup{{AccountID: id, GroupID: route.ID}}}
				if typ == service.AccountTypeAPIKey {
					a.Credentials["model_mapping"] = map[string]any{"alias": "claude-fable-5-2"}
				}
				return a
			}
			proType := service.AccountTypeAPIKey
			if tc.advisor != "" {
				proType = service.AccountTypeOAuth
			}
			pro := mk(1, "PRO", proType)
			if tc.name == "count fallback rule enabled after selection" {
				delete(pro.Credentials, "model_mapping")
			}
			if tc.antigravity != "" {
				pro.Platform = service.PlatformAntigravity
				pro.Type = service.AccountTypeOAuth
				pro.Extra["anytoken_pool_tier"] = strings.TrimPrefix(tc.antigravity, "CHAIN_")
				pro.Extra["mixed_scheduling"] = true
				pro.Credentials["model_mapping"] = map[string]any{"alias": "claude-fable-5-2"}
				if strings.HasPrefix(tc.antigravity, "CHAIN_") {
					pro.Credentials["model_mapping"] = map[string]any{"alias": "claude-sonnet-4-5", "alias2": "claude-fable-5-2"}
				}
			}
			max := mk(2, "MAX", service.AccountTypeOAuth)
			accounts := []*service.Account{pro}
			if tc.max {
				accounts = append(accounts, max)
			}
			repo := &tierE2EAccounts{accounts: map[int64]*service.Account{1: pro, 2: max}}
			groups := &groupMapRepo{groups: map[int64]*service.Group{group.ID: group, route.ID: route}}
			server := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			base := repository.NewGatewayCache(client)
			snapshot := service.NewSchedulerSnapshotService(&groupScopedSchedulerCache{fakeSchedulerCache: &fakeSchedulerCache{accounts: accounts}}, nil, nil, nil, nil)
			upstream := &stickyWritebackUpstream{responses: map[int64]func() *http.Response{2: func() *http.Response {
				if tc.endpoint == "chat/completions" || tc.endpoint == "responses" {
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(compatStreamUsagePartialStream + compatStreamUsageCompletion))}
				}
				if tc.endpoint == "messages/count_tokens" {
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"input_tokens":26}`))}
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))}
			}}}
			if tc.advisor != "" {
				upstream.responses[1] = upstream.responses[2]
			}
			if tc.name == "count fallback rule enabled after selection" {
				upstream.responses[1] = func() *http.Response {
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"input_tokens":26}`))}
				}
			}
			cfg := &config.Config{RunMode: config.RunModeSimple}
			cfg.Gateway.Scheduling.LoadBatchEnabled = true
			var channel *service.ChannelService
			if tc.channel {
				channel = service.NewChannelService(&tierE2EChannels{chained: strings.HasPrefix(tc.antigravity, "CHAIN_")}, groups, nil, nil, nil)
			}
			conc := service.NewConcurrencyService(&stickyHealthyLoad{})
			gw := service.NewGatewayService(repo, groups, nil, nil, nil, nil, nil, base, cfg, snapshot, conc, service.NewBillingService(cfg, nil), nil, nil, nil, upstream, &service.DeferredService{}, nil, nil, nil, nil, nil, nil, channel, nil, nil, nil, nil)
			billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
			t.Cleanup(billing.Stop)
			h := &GatewayHandler{gatewayService: gw, billingCacheService: billing, cfg: cfg, concurrencyHelper: NewConcurrencyHelper(conc, SSEPingFormatClaude, 0)}
			user := &service.User{ID: 7, Status: service.StatusActive, Balance: 100, Concurrency: 5}
			key := &service.APIKey{ID: 5, UserID: 7, Key: "unit-test-enterprise-key", Status: service.StatusActive, GroupID: &cached.ID, Group: &cached, User: user}
			keyrepo := &tierE2EKeyRepo{key: key, group: group, fail: tc.fail}
			if tc.name == "count fallback rule enabled after selection" {
				keyrepo.onLookup = func(n int) {
					if n == 2 {
						route.ModelTierRestrictions = map[string]string{"claude-fable-5-2": "MAX_ONLY"}
					}
				}
			}
			keysvc := service.NewAPIKeyService(keyrepo, nil, groups, nil, nil, nil, cfg)
			router := gin.New()
			router.Use(gin.HandlerFunc(middleware.NewAPIKeyAuthMiddleware(keysvc, nil, cfg)))
			router.POST("/v1/messages", h.Messages)
			router.POST("/v1/messages/count_tokens", h.CountTokens)
			router.POST("/v1/chat/completions", h.ChatCompletions)
			router.POST("/v1/responses", h.Responses)
			body := `{"model":"` + tc.model + `","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`
			if tc.advisor != "" {
				body = strings.TrimSuffix(body, "}") + `,"tools":[{"name":"advisor","type":"advisor_20260301","model":"` + tc.advisor + `"}]}`
			}
			if tc.endpoint == "responses" {
				body = `{"model":"` + tc.model + `","max_output_tokens":16,"input":"hello"}`
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/"+tc.endpoint, strings.NewReader(body))
			req.Header.Set("x-api-key", key.Key)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if tc.name == "count fallback rule enabled after selection" {
				require.GreaterOrEqual(t, keyrepo.lookups, 2, "must reach final authority check")
			}
			require.Equal(t, tc.want, w.Code, w.Body.String())
			if tc.selected == 0 {
				require.Empty(t, upstream.seen)
			} else {
				require.Equal(t, []int64{tc.selected}, upstream.seen)
			}
		})
	}
}
