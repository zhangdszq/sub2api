package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

const (
	ClaudeInjectionModeMicro = "MICRO"
	ClaudeInjectionModeFull  = "FULL"
	claudeUserModeCacheTTL   = 60 * time.Second
	claudeUserModeErrorTTL   = 5 * time.Second
	claudeUserModeCacheLimit = 4096
)

type cachedClaudeUserMode struct {
	mode      string
	expiresAt time.Time
}

func claudeOAuthUserInjectionModeKey(userID int64) string {
	return "claude_oauth_injection_mode:user:" + strconv.FormatInt(userID, 10)
}

// GetClaudeOAuthInjectionModeForUser reads authoritative persisted state for admin APIs.
// A missing user-specific setting selects MICRO.
func (s *SettingService) GetClaudeOAuthInjectionModeForUser(ctx context.Context, userID int64) (string, error) {
	if userID <= 0 {
		return "", infraerrors.BadRequest("INVALID_USER_ID", "user id must be positive")
	}
	if s == nil || s.settingRepo == nil {
		return "", fmt.Errorf("settings repository unavailable")
	}
	value, err := s.settingRepo.GetValue(ctx, claudeOAuthUserInjectionModeKey(userID))
	if errors.Is(err, ErrSettingNotFound) {
		return ClaudeInjectionModeMicro, nil
	}
	if err != nil {
		return "", err
	}
	if value == "" {
		return ClaudeInjectionModeMicro, nil
	}
	if value != ClaudeInjectionModeMicro && value != ClaudeInjectionModeFull {
		return "", fmt.Errorf("invalid stored Claude injection mode for user %d", userID)
	}
	return value, nil
}

// SetClaudeOAuthInjectionModeForUser persists before replacing the runtime cache.
// An in-flight older read cannot overwrite a successful save.
func (s *SettingService) SetClaudeOAuthInjectionModeForUser(ctx context.Context, userID int64, mode string) error {
	if userID <= 0 {
		return infraerrors.BadRequest("INVALID_USER_ID", "user id must be positive")
	}
	if mode != ClaudeInjectionModeMicro && mode != ClaudeInjectionModeFull {
		return infraerrors.BadRequest("INVALID_CLAUDE_INJECTION_MODE", "mode must be MICRO or FULL")
	}
	if s == nil || s.settingRepo == nil {
		return fmt.Errorf("settings repository unavailable")
	}
	// Serialize writes so their cache publication order matches persistence order.
	s.claudeUserModeWriteMu.Lock()
	defer s.claudeUserModeWriteMu.Unlock()
	if err := s.settingRepo.Set(ctx, claudeOAuthUserInjectionModeKey(userID), mode); err != nil {
		return err
	}
	s.claudeUserModeMu.Lock()
	defer s.claudeUserModeMu.Unlock()
	s.claudeUserModeGeneration++
	s.cacheClaudeUserModeLocked(userID, mode, claudeUserModeCacheTTL)
	return nil
}

func (s *SettingService) cacheClaudeUserModeLocked(userID int64, mode string, ttl time.Duration) {
	now := time.Now()
	if s.claudeUserModeCache == nil {
		s.claudeUserModeCache = make(map[int64]cachedClaudeUserMode)
	}
	if _, exists := s.claudeUserModeCache[userID]; !exists && len(s.claudeUserModeCache) >= claudeUserModeCacheLimit {
		for id, entry := range s.claudeUserModeCache {
			if !now.Before(entry.expiresAt) {
				delete(s.claudeUserModeCache, id)
			}
		}
		if len(s.claudeUserModeCache) >= claudeUserModeCacheLimit {
			clear(s.claudeUserModeCache)
		}
	}
	s.claudeUserModeCache[userID] = cachedClaudeUserMode{mode: mode, expiresAt: now.Add(ttl)}
}

// ClaudeOAuthMinimalSystemForUser is the gateway hot-path resolver. Failures use
// MICRO with a short cache; admin reads still return the underlying error.
func (s *SettingService) ClaudeOAuthMinimalSystemForUser(ctx context.Context, userID int64) bool {
	if s == nil || s.settingRepo == nil || userID <= 0 {
		return true
	}
	s.claudeUserModeMu.Lock()
	entry, ok := s.claudeUserModeCache[userID]
	s.claudeUserModeMu.Unlock()
	if ok && time.Now().Before(entry.expiresAt) {
		return entry.mode != ClaudeInjectionModeFull
	}
	value, _, _ := s.claudeUserModeSF.Do(strconv.FormatInt(userID, 10), func() (any, error) {
		s.claudeUserModeMu.Lock()
		entry, ok := s.claudeUserModeCache[userID]
		generation := s.claudeUserModeGeneration
		s.claudeUserModeMu.Unlock()
		if ok && time.Now().Before(entry.expiresAt) {
			return entry.mode, nil
		}
		dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewayForwardingDBTimeout)
		defer cancel()
		mode, err := s.GetClaudeOAuthInjectionModeForUser(dbCtx, userID)
		ttl := claudeUserModeCacheTTL
		if err != nil {
			mode = ClaudeInjectionModeMicro
			ttl = claudeUserModeErrorTTL
		}
		s.claudeUserModeMu.Lock()
		defer s.claudeUserModeMu.Unlock()
		if s.claudeUserModeGeneration == generation {
			s.cacheClaudeUserModeLocked(userID, mode, ttl)
		} else if current, exists := s.claudeUserModeCache[userID]; exists && time.Now().Before(current.expiresAt) {
			mode = current.mode
		}
		return mode, nil
	})
	return value != ClaudeInjectionModeFull
}
