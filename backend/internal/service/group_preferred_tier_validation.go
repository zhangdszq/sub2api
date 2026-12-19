package service

import (
	"fmt"
	"regexp"
)

var preferredTierPattern = regexp.MustCompile(`^claude-[a-z0-9][a-z0-9-]*\*?$`)

// validateModelTierRestrictions rejects malformed or unsupported admin rules.
// nil means the update was omitted; an empty map explicitly clears rules.
func validateModelTierRestrictions(rules map[string]string) error {
	if len(rules) > 64 {
		return fmt.Errorf("too many model tier restriction rules")
	}
	for pattern, tier := range rules {
		if len(pattern) > 128 || !preferredTierPattern.MatchString(pattern) || tier != "MAX_ONLY" {
			return fmt.Errorf("invalid model tier restriction rule %q", pattern)
		}
	}
	return nil
}
