package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// 用量接口（GET /admin/accounts/:id/usage 与 POST /admin/accounts/usage/batch）访问上游时
// 传输层失败（拨号、代理、TLS、超时、连接被拒……HTTP 往返根本没完成）的对外契约。
//
// 控制面（AnyToken）按 reason 与 message 前缀把账号判为代理/网络故障（PROXY_ERROR），
// 因此状态码、reason 与前缀都是跨系统契约，修改前必须同步控制面。
// 上游真实返回的 HTTP 错误（401/403/429/5xx 等）不走这里，保持原有形态。
const (
	// UsageTransportErrorReason 是传输层失败的机器可读 reason。
	UsageTransportErrorReason = "UPSTREAM_TRANSPORT_ERROR"
	// UsageTransportErrorPrefix 是 message 的固定前缀，后接原始错误文本。
	// 与网关转发路径写入 temp_unschedulable_reason 的文案保持一致。
	UsageTransportErrorPrefix = "upstream transport error (proxy/network): "
)

// usageTransportErrorMarkers 兜底识别未保留类型信息的拨号器错误文本（均为小写）。
var usageTransportErrorMarkers = []string{
	"proxyconnect",
	"socks connect",
	"connect to proxy",
	"proxy connect failed",
	"proxy authentication required",
	"tls handshake",
	"i/o timeout",
	"connection refused",
	"connection reset",
	"no route to host",
	"network is unreachable",
	"no such host",
	"broken pipe",
}

// IsUpstreamTransportFailure 判断 err 是否表示到上游的 HTTP 往返没有完成
// （拨号 / 代理 / TLS / 超时 / 连接被拒等），而不是上游返回的 HTTP 错误或本地配置错误。
//
// 调用方主动取消（context.Canceled）不算：那只说明管理端断开，与代理和网络无关。
func IsUpstreamTransportFailure(err error) bool {
	if err == nil {
		return false
	}
	// 已结构化的应用错误（包括上游 HTTP 错误）保持原样，不重复归类。
	var appErr *infraerrors.ApplicationError
	if errors.As(err, &appErr) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		// url.Parse 也返回 *url.Error（Op="parse"），那是配置错误；其余都来自 HTTP 往返本身。
		// 注意 *url.Error 同时实现了 net.Error，必须先于 net.Error 判断。
		return urlErr.Op != "parse"
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	if isTLSTransportFailure(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range usageTransportErrorMarkers {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func isTLSTransportFailure(err error) bool {
	var recordErr tls.RecordHeaderError
	var verifyErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	return errors.As(err, &recordErr) || errors.As(err, &verifyErr) ||
		errors.As(err, &unknownAuthority) || errors.As(err, &hostnameErr) || errors.As(err, &invalidCert)
}

// NewUsageTransportError 把传输层失败转换为契约错误：HTTP 502、
// reason=UPSTREAM_TRANSPORT_ERROR、message = 固定前缀 + 原始错误（敏感查询参数已脱敏）。
// 原始错误保留为 cause，errors.Is(err, context.DeadlineExceeded) 等判断仍然有效。
func NewUsageTransportError(err error) error {
	if err == nil {
		return nil
	}
	message := UsageTransportErrorPrefix + sanitizeUpstreamErrorMessage(err.Error())
	return infraerrors.New(http.StatusBadGateway, UsageTransportErrorReason, message).WithCause(err)
}

// usageTransportErrorMessage 在 err 是用量传输层契约错误时返回其对外文案。
func usageTransportErrorMessage(err error) (string, bool) {
	var appErr *infraerrors.ApplicationError
	if !errors.As(err, &appErr) || appErr.Reason != UsageTransportErrorReason {
		return "", false
	}
	return appErr.Message, true
}
