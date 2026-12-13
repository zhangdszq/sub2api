package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	rmq_client "github.com/apache/rocketmq-clients/golang/v5"
	v2 "github.com/apache/rocketmq-clients/golang/v5/protocol/v2"
)

// extractRocketMQTCPTargets normalizes RocketMQ 5.x endpoint strings (matching SDK
// pkg/utils.ParseTarget: bare host:port, semicolon/comma lists, ip:///host:port, and
// http(s)://host:port URLs) into host:port dial targets.
func extractRocketMQTCPTargets(rawEndpoints string) []string {
	cleaned := strings.TrimSpace(rawEndpoints)
	cleaned = strings.TrimPrefix(cleaned, "ip:///")
	parts := strings.FieldsFunc(cleaned, func(r rune) bool {
		return r == ';' || r == ','
	})
	targets := make([]string, 0, len(parts))
	for _, raw := range parts {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "://") {
			if u, err := url.Parse(item); err == nil && u.Host != "" {
				host := u.Host
				if !strings.Contains(host, ":") {
					if strings.EqualFold(u.Scheme, "https") {
						host += ":443"
					} else {
						host += ":80"
					}
				}
				targets = append(targets, host)
				continue
			}
		}
		targets = append(targets, item)
	}
	return targets
}

func probeRocketMQEndpointTCP(ctx context.Context, rawEndpoints string, timeout time.Duration) error {
	targets := extractRocketMQTCPTargets(rawEndpoints)
	if len(targets) == 0 {
		return fmt.Errorf("empty rocketmq endpoint")
	}
	dialer := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, addr := range targets {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dialer.DialContext(probeCtx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
	}
	return lastErr
}

// sanitizeRocketMQMessageKey ensures the key contains only printable non-whitespace ASCII
// characters and fits within RocketMQ 5.x broker limits so malformed IDs never trigger
// ILLEGAL_MESSAGE_KEY and isolate healthy brokers.
func sanitizeRocketMQMessageKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(trimmed), rmqMaxMessageKeyBytes))
	for i := 0; i < len(trimmed) && b.Len() < rmqMaxMessageKeyBytes; i++ {
		c := trimmed[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isNonRetryableRocketMQError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errRocketMQFastFail) || errors.Is(err, context.Canceled) {
		return true
	}
	if rpcErr, ok := rmq_client.AsErrRpcStatus(err); ok {
		code := rpcErr.GetCode()
		// RocketMQ 5.x gRPC status codes in 40000..49999 are client/auth/topic/key/size errors,
		// except 42900 (TOO_MANY_REQUESTS) and 40800 (REQUEST_TIMEOUT) which are transient.
		if code >= 40000 && code < 50000 &&
			code != int32(v2.Code_TOO_MANY_REQUESTS) &&
			code != int32(v2.Code_REQUEST_TIMEOUT) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "exceeds the threshold") ||
		strings.Contains(msg, "message type not match") ||
		strings.Contains(msg, "illegal_message_key") ||
		strings.Contains(msg, "unauthorized") ||
		strings.Contains(msg, "topic_not_found")
}

func anyTokenTraceTag(payload AnyTokenTracePayload) string {
	if payload.RiskGateBlocked {
		return "blocked"
	}
	if payload.GatewayValidationRejected || payload.StatusCode >= 400 {
		return "error"
	}
	return "usage"
}
