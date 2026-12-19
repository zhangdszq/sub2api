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
	ClaudeInjectionModeMicro    = "MICRO"
	ClaudeInjectionModeFull     = "FULL"
	ClaudeInjectionModeZero     = "ZERO"
	ClaudeInjectionModeZeroDual = "ZERO_DUAL"
	claudeUserModeCacheTTL      = 60 * time.Second
	claudeUserModeErrorTTL      = 5 * time.Second
	claudeUserModeCacheLimit    = 4096
)

type cachedClaudeUserMode struct {
	mode      string
	expiresAt time.Time
	verified  bool // false when mode was inferred after a store failure
}

// Track only users with reads in progress; unrelated writes cannot invalidate
// their reads, and idle users do not leave an unbounded version map behind.
type claudeUserModeReadState struct {
	generation uint64
	readers    int
}

// Callers hold claudeUserModeMu.
func (s *SettingService) beginClaudeModeReadLocked(userID int64) (*claudeUserModeReadState, uint64) {
	if s.claudeUserModeReadStates == nil {
		s.claudeUserModeReadStates = make(map[int64]*claudeUserModeReadState)
	}
	state := s.claudeUserModeReadStates[userID]
	if state == nil {
		state = &claudeUserModeReadState{}
		s.claudeUserModeReadStates[userID] = state
	}
	state.readers++
	return state, state.generation
}

func (s *SettingService) endClaudeModeRead(userID int64, state *claudeUserModeReadState) {
	s.claudeUserModeMu.Lock()
	defer s.claudeUserModeMu.Unlock()
	state.readers--
	if state.readers == 0 {
		delete(s.claudeUserModeReadStates, userID)
	}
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
	if value != ClaudeInjectionModeMicro && value != ClaudeInjectionModeFull && value != ClaudeInjectionModeZero {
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
	if mode != ClaudeInjectionModeMicro && mode != ClaudeInjectionModeFull && mode != ClaudeInjectionModeZero {
		return infraerrors.BadRequest("INVALID_CLAUDE_INJECTION_MODE", "mode must be MICRO, FULL or ZERO")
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
	if state := s.claudeUserModeReadStates[userID]; state != nil {
		state.generation++
	}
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
	s.claudeUserModeCache[userID] = cachedClaudeUserMode{mode: mode, expiresAt: now.Add(ttl), verified: true}
}

// checkedClaudeOAuthInjectionModeForUser never treats an error fallback as an
// authoritative mode. A missing key is a successful, explicit MICRO default.
func (s *SettingService) checkedClaudeOAuthInjectionModeForUser(ctx context.Context, userID int64) (string, error) {
	if s == nil || s.settingRepo == nil || userID <= 0 {
		return "", fmt.Errorf("Claude injection mode is unavailable")
	}
	s.claudeUserModeMu.Lock()
	// Other nodes can change this user's mode without invalidating our cache.
	// Re-read authoritative state for every new protected request.
	state, generation := s.beginClaudeModeReadLocked(userID)
	s.claudeUserModeMu.Unlock()
	defer s.endClaudeModeRead(userID, state)
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewayForwardingDBTimeout)
	defer cancel()
	mode, err := s.GetClaudeOAuthInjectionModeForUser(dbCtx, userID)
	if err != nil {
		return "", err
	}
	s.claudeUserModeMu.Lock()
	defer s.claudeUserModeMu.Unlock()
	if state.generation != generation {
		// A concurrent write for this user invalidates this request snapshot.
		return "", fmt.Errorf("Claude injection mode changed during resolution")
	}
	s.cacheClaudeUserModeLocked(userID, mode, claudeUserModeCacheTTL)
	return mode, nil
}

// ClaudeOAuthMinimalSystemForUser is the gateway hot-path compatibility resolver.
func (s *SettingService) ClaudeOAuthMinimalSystemForUser(ctx context.Context, userID int64) bool {
	return s.ClaudeOAuthInjectionModeForUser(ctx, userID) != ClaudeInjectionModeFull
}

// ClaudeOAuthInjectionModeForUser resolves the cached mode for an authenticated user.
func (s *SettingService) ClaudeOAuthInjectionModeForUser(ctx context.Context, userID int64) string {
	if s == nil || s.settingRepo == nil || userID <= 0 {
		return ClaudeInjectionModeMicro
	}
	s.claudeUserModeMu.Lock()
	entry, ok := s.claudeUserModeCache[userID]
	s.claudeUserModeMu.Unlock()
	if ok && time.Now().Before(entry.expiresAt) {
		return entry.mode
	}
	value, _, _ := s.claudeUserModeSF.Do(strconv.FormatInt(userID, 10), func() (any, error) {
		s.claudeUserModeMu.Lock()
		entry, ok := s.claudeUserModeCache[userID]
		state, generation := s.beginClaudeModeReadLocked(userID)
		s.claudeUserModeMu.Unlock()
		defer s.endClaudeModeRead(userID, state)
		if ok && time.Now().Before(entry.expiresAt) {
			return entry.mode, nil
		}
		dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewayForwardingDBTimeout)
		defer cancel()
		mode, err := s.GetClaudeOAuthInjectionModeForUser(dbCtx, userID)
		ttl := claudeUserModeCacheTTL
		if err != nil {
			mode = ClaudeInjectionModeMicro
			// Do not silently inject an identity into a tenant whose last known
			// mode was ZERO when the settings store is temporarily unavailable.
			if ok && entry.mode == ClaudeInjectionModeZero {
				mode = ClaudeInjectionModeZero
			}
			ttl = claudeUserModeErrorTTL
		}
		s.claudeUserModeMu.Lock()
		defer s.claudeUserModeMu.Unlock()
		if state.generation == generation {
			s.cacheClaudeUserModeLocked(userID, mode, ttl)
			if err != nil {
				cached := s.claudeUserModeCache[userID]
				cached.verified = false
				s.claudeUserModeCache[userID] = cached
			}
		} else if current, exists := s.claudeUserModeCache[userID]; exists && time.Now().Before(current.expiresAt) {
			mode = current.mode
		}
		return mode, nil
	})
	return value.(string)
}
