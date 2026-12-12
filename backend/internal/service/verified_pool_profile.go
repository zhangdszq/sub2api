package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrPoolProfileConflict = errors.New("account binding changed or conflicting verified profile")

type PoolProfileFields struct {
	Subject      string `json:"account_uuid"`
	Organization string `json:"org_uuid"`
	Email        string `json:"email_address"`
}

type VerifiedPoolProfile struct {
	PoolID      string            `json:"-"`
	AccountID   int64             `json:"id"`
	AccountCode string            `json:"name"`
	Fields      PoolProfileFields `json:"extra"`
	VerifiedAt  time.Time         `json:"verified_at"`
}

// The bridge writes an integer. Match the exact JSON number, without rounding
// fractional values or conflating a missing binding with zero.
func (a *Account) PoolProfileBindingID() string {
	value := a.Extra["anytoken_account_id"]
	if value == nil {
		return ""
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(raw)
}

type VerifiedPoolProfileStore interface {
	RecordPoolProfile(context.Context, *Account, PoolProfileFields) error
	ReadPoolProfile(context.Context, int64) (*VerifiedPoolProfile, error)
}

func (s *adminServiceImpl) RecordPoolProfile(ctx context.Context, account *Account, fields PoolProfileFields) error {
	store, ok := s.accountRepo.(VerifiedPoolProfileStore)
	if !ok {
		return errors.New("account profile store unavailable")
	}
	return store.RecordPoolProfile(ctx, account, fields)
}
func (s *adminServiceImpl) ReadPoolProfile(ctx context.Context, id int64) (*VerifiedPoolProfile, error) {
	store, ok := s.accountRepo.(VerifiedPoolProfileStore)
	if !ok {
		return nil, errors.New("account profile store unavailable")
	}
	return store.ReadPoolProfile(ctx, id)
}

func PoolProfileRevision(accessToken string) string {
	digest := sha256.Sum256([]byte(accessToken))
	return hex.EncodeToString(digest[:])
}

func ValidPoolProfile(fields, expected PoolProfileFields) bool {
	for _, raw := range []string{fields.Subject, fields.Organization} {
		id, err := uuid.Parse(raw)
		if err != nil || id == uuid.Nil || id.String() != raw {
			return false
		}
	}
	return strings.TrimSpace(fields.Email) != "" && strings.TrimSpace(fields.Email) == fields.Email && strings.EqualFold(fields.Email, expected.Email) &&
		strings.EqualFold(fields.Organization, expected.Organization) &&
		(expected.Subject == "" || strings.EqualFold(fields.Subject, expected.Subject))
}
