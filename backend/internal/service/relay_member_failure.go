package service

import (
	"net/http"
	"strings"
)

// relayMemberFailureMarkers are provider verdicts on one Anthropic account or
// organization. A regional gateway emits none of them for its own ingress, so
// on a managed relay they always describe the regional member that served the
// request, never the relay's credential.
var relayMemberFailureMarkers = []string{
	"organization has been disabled",
	"account has been disabled",
	"account is disabled",
	"account suspended",
	"has been suspended",
	"token has been revoked",
	"account terminated",
	"account has been terminated",
	"account banned",
	"your account has been",
	"identity verification",
	"can't receive replies",
	"verification portal",
	"oauth authentication is currently not allowed",
	"credit balance",
}

// isRelayMemberAccountFailure reports a regional member's own ban, verification
// hold or billing failure carried back through a managed relay. The regional
// gateway has already stopped that member; disabling the relay as well would
// cut off every healthy member behind it until someone clears it by hand.
func isRelayMemberAccountFailure(statusCode int, body []byte) bool {
	switch statusCode {
	case http.StatusPaymentRequired:
		return true
	case http.StatusBadRequest, http.StatusForbidden:
	default:
		return false
	}
	text := strings.ToLower(strings.TrimSpace(extractUpstreamErrorMessage(body)))
	if text == "" {
		text = strings.ToLower(string(body))
	}
	text = strings.ReplaceAll(text, "’", "'")
	for _, marker := range relayMemberFailureMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}
