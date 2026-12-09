package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

const ClaudeCredentialHoldKey = "claude_oauth_refresh_required"

var (
	ErrClaudeUsageUnauthorized        = errors.New("Claude usage credential rejected")
	errClaudeCredentialVerdictPersist = errors.New("persist Claude credential verdict")
)

func (a *Account) isClaudeOAuthAccount() bool {
	return a != nil && a.Platform == PlatformAnthropic && a.Type == AccountTypeOAuth
}

func (a *Account) ClaudeCredentialHeld() bool {
	if a == nil || a.Platform != PlatformAnthropic || (a.Type != AccountTypeOAuth && a.Type != AccountTypeSetupToken) {
		return false
	}
	held, _ := a.Extra[ClaudeCredentialHoldKey].(bool)
	return held
}

func (a *Account) ClaudeCredentialExpired() bool {
	if !a.isClaudeOAuthAccount() {
		return false
	}
	expiry := a.GetCredentialAsTime("expires_at")
	return expiry != nil && !expiry.After(time.Now())
}

type ClaudeCredentialHoldRepository interface {
	SetClaudeCredentialVerdict(context.Context, int64, []byte, bool) error
	ClaudeDispatchToken(context.Context, int64) (string, error)
}

// Only a response for the credential actually sent can change its verdict.
func recordClaudeCredentialVerdict(ctx context.Context, repo AccountRepository, a *Account, token string, accepted bool) error {
	store, ok := repo.(ClaudeCredentialHoldRepository)
	if !ok || !a.isClaudeOAuthAccount() || token == "" {
		return nil
	}
	digest := sha256.Sum256([]byte(token))
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return store.SetClaudeCredentialVerdict(writeCtx, a.ID, digest[:], accepted)
}

func observeClaudeCredentialResponse(ctx context.Context, repo AccountRepository, a *Account, req *http.Request, status int, probe bool) error {
	if !a.isClaudeOAuthAccount() || (status != http.StatusUnauthorized && !(probe && status == http.StatusOK && a.ClaudeCredentialHeld())) {
		return nil
	}
	scheme, token, ok := strings.Cut(getHeaderRaw(req.Header, "authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil
	}
	return recordClaudeCredentialVerdict(ctx, repo, a, token, status == http.StatusOK)
}

func (s *GatewayService) sendAnthropicRequest(req *http.Request, proxyURL string, account *Account, profile *tlsfingerprint.Profile) (*http.Response, error) {
	if shouldRunAnthropicEgressCanary(req, proxyURL, account) {
		if canaryErr := s.anthropicEgressCanary().check(req.Context(), s.httpUpstream, proxyURL, account, profile); canaryErr != nil {
			return nil, canaryErr
		}
	}
	resp, err := s.httpUpstream.DoWithTLS(req, proxyURL, account.ID, account.Concurrency, profile)
	if err == nil && resp != nil {
		if writeErr := observeClaudeCredentialResponse(req.Context(), s.accountRepo, account, req, resp.StatusCode, false); writeErr != nil {
			slog.Error("claude_credential_hold_write_failed", "account_id", account.ID, "error", writeErr)
		}
	}
	return resp, err
}

// A successful issuer exchange confirms the new token. The repository checks
// that it is still current and differs from the last rejected token.
func (s *RateLimitService) ConfirmRefreshedClaudeToken(ctx context.Context, a *Account, token string) error {
	if err := recordClaudeCredentialVerdict(ctx, s.accountRepo, a, token, true); err != nil {
		return err
	}
	if s.tempUnschedCache != nil && a != nil && a.isClaudeOAuthAccount() {
		if delErr := s.tempUnschedCache.DeleteTempUnsched(ctx, a.ID); delErr != nil {
			slog.Warn("claude_credential_hold_clear_temp_unsched_cache_failed", "account_id", a.ID, "error", delErr)
		}
	}
	return nil
}
