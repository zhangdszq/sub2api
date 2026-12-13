package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// OAuthExchangeProxyNotFoundReason 是 OAuth 换码时 proxy_id 查不到的机器可读 reason（跨系统契约）。
const OAuthExchangeProxyNotFoundReason = "PROXY_NOT_FOUND"

// resolveOAuthExchangeProxyURL 确定 OAuth 换码使用的代理地址。
//
// 未传 proxy_id 时沿用授权会话里记录的代理（可能为空，即直连）。传了 proxy_id 却查不到时
// 返回 400 PROXY_NOT_FOUND，绝不静默退回直连：换码请求会以数据面真实 IP 访问 Google /
// Anthropic，而调用方（控制面）完全无感。查询本身出错（如数据库故障）原样返回，不伪装成"不存在"。
func resolveOAuthExchangeProxyURL(ctx context.Context, repo ProxyRepository, proxyID *int64, sessionProxyURL string) (string, error) {
	if proxyID == nil {
		return sessionProxyURL, nil
	}
	if repo == nil {
		return "", newOAuthExchangeProxyNotFound(*proxyID)
	}
	proxy, err := repo.GetByID(ctx, *proxyID)
	if err != nil {
		if errors.Is(err, ErrProxyNotFound) {
			return "", newOAuthExchangeProxyNotFound(*proxyID)
		}
		return "", fmt.Errorf("load proxy %d: %w", *proxyID, err)
	}
	if proxy == nil {
		return "", newOAuthExchangeProxyNotFound(*proxyID)
	}
	return proxy.URL(), nil
}

func newOAuthExchangeProxyNotFound(proxyID int64) error {
	return infraerrors.Newf(http.StatusBadRequest, OAuthExchangeProxyNotFoundReason, "proxy not found: %d", proxyID)
}
