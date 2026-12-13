package service

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	rmq_client "github.com/apache/rocketmq-clients/golang/v5"
	"go.uber.org/zap"
)

const (
	anyTokenRocketMQEndpointEnv   = "ANYTOKEN_ROCKETMQ_ENDPOINT"
	anyTokenRocketMQTopicEnv      = "ANYTOKEN_ROCKETMQ_TOPIC"
	anyTokenRocketMQAccessKeyEnv  = "ANYTOKEN_ROCKETMQ_ACCESS_KEY"
	anyTokenRocketMQSecretKeyEnv  = "ANYTOKEN_ROCKETMQ_SECRET_KEY"
	anyTokenRocketMQSSLEnabledEnv = "ANYTOKEN_ROCKETMQ_SSL_ENABLED"
	defaultAnyTokenRocketMQTopic  = "anytoken_api_traces"

	rmqMaxMessageKeyBytes         = 128
	rmqTCPProbeTimeout            = 2 * time.Second
	rmqStartTimeout               = 10 * time.Second
	rmqInitialBackoff             = 5 * time.Second
	rmqMaxBackoff                 = 5 * time.Minute
	rmqConsecutiveErrsBeforeReset = 10
	rmqMinResetInterval           = 60 * time.Second
)

var (
	// errRocketMQFastFail indicates the RocketMQ sink is currently unavailable, cooling down,
	// closed, or rejected with a non-retryable broker error; callers skip retries/sleeps and
	// immediately fall back to HTTP if configured.
	errRocketMQFastFail = errors.New("rocketmq trace sink fast-fail")

	// errRocketMQStarting indicates another worker is currently initializing the producer.
	// When HTTP fallback is enabled callers fail over immediately; in RocketMQ-only mode
	// callers retry briefly to ride out the cold-start handshake without dropping bursts.
	errRocketMQStarting = errors.New("rocketmq trace producer starting")

	rocketMQSDKInitOnce sync.Once
)

type anyTokenTraceSink interface {
	Send(ctx context.Context, payload AnyTokenTracePayload, body []byte) error
	Close(ctx context.Context) error
}

type rocketMQTraceConfig struct {
	Endpoint   string
	Topic      string
	AccessKey  string
	SecretKey  string
	SSLEnabled bool
}

func loadRocketMQTraceConfigFromEnv() *rocketMQTraceConfig {
	endpoint := strings.TrimSpace(os.Getenv(anyTokenRocketMQEndpointEnv))
	if endpoint == "" {
		return nil
	}
	topic := strings.TrimSpace(os.Getenv(anyTokenRocketMQTopicEnv))
	if topic == "" {
		topic = defaultAnyTokenRocketMQTopic
	}
	sslEnabled := true
	if rawSSL := strings.TrimSpace(os.Getenv(anyTokenRocketMQSSLEnabledEnv)); rawSSL != "" {
		sslEnabled = !strings.EqualFold(rawSSL, "false") && rawSSL != "0"
	}
	return &rocketMQTraceConfig{
		Endpoint:   endpoint,
		Topic:      topic,
		AccessKey:  strings.TrimSpace(os.Getenv(anyTokenRocketMQAccessKeyEnv)),
		SecretKey:  strings.TrimSpace(os.Getenv(anyTokenRocketMQSecretKeyEnv)),
		SSLEnabled: sslEnabled,
	}
}

// configureRocketMQSDK applies process-level SDK settings once during startup before any
// producer dials:
//   - Directly assigns rmq_client.EnableSsl (the SDK only reads rocketmq.client.enableSsl in init())
//   - Wraps rmq_client.NewRpcClient (invoked dynamically by client_manager.go) to prepend
//     WithRpcClientConnOption(WithZapLogger(zap.NewNop())), preventing the SDK's gRPC interceptor
//     from writing synchronous logs and full error payloads to /tmp/rocketmq-logger.log
//   - Silences the SDK's file/console logger noise via ResetLogger()
func configureRocketMQSDK(sslEnabled bool) {
	rocketMQSDKInitOnce.Do(func() {
		applyRocketMQSDKConfig(sslEnabled)
	})
}

func applyRocketMQSDKConfig(sslEnabled bool) {
	if strings.TrimSpace(os.Getenv(rmq_client.CLIENT_ENABLE_SSL)) == "" {
		rmq_client.EnableSsl = sslEnabled
	}
	origNewRpcClient := rmq_client.NewRpcClient
	nopLogger := zap.NewNop()
	rmq_client.NewRpcClient = func(target string, opts ...rmq_client.RpcClientOption) (rmq_client.RpcClient, error) {
		wrapped := make([]rmq_client.RpcClientOption, 0, len(opts)+1)
		wrapped = append(wrapped, rmq_client.WithRpcClientConnOption(rmq_client.WithZapLogger(nopLogger)))
		wrapped = append(wrapped, opts...)
		return origNewRpcClient(target, wrapped...)
	}
	if os.Getenv("mq.consoleAppender.enabled") == "" {
		_ = os.Setenv("mq.consoleAppender.enabled", "false")
	}
	if os.Getenv("rocketmq.client.logLevel") == "" {
		_ = os.Setenv("rocketmq.client.logLevel", "warn")
	}
	if os.Getenv("rocketmq.client.logRoot") == "" {
		_ = os.Setenv("rocketmq.client.logRoot", os.TempDir())
	}
	rmq_client.ResetLogger()
}
