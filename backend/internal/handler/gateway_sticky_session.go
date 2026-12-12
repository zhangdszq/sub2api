package handler

import (
	"context"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
)

// A continuation or a tool result must stay on the account that started the turn.
func responsesUserTurn(req *service.ParsedRequest, body []byte) bool {
	if req == nil || gjson.GetBytes(body, "previous_response_id").String() != "" || gjson.GetBytes(body, "conversation").String() != "" || service.HasAnthropicThread(req) {
		return false
	}
	input := gjson.ParseBytes(req.InputRaw())
	if input.Type == gjson.String {
		return input.Str != ""
	}
	if !input.IsArray() {
		return false
	}
	var last gjson.Result
	input.ForEach(func(_, item gjson.Result) bool { last = item; return true })
	if last.Get("role").String() != "user" {
		return false
	}
	if kind := last.Get("type").String(); kind != "" && kind != "message" {
		return false
	}
	content := last.Get("content")
	if content.Type == gjson.String {
		return content.Str != ""
	}
	if !content.IsArray() {
		return false
	}
	valid := false
	content.ForEach(func(_, part gjson.Result) bool {
		switch part.Get("type").String() {
		case "input_text", "input_file", "input_image":
			valid = true
		default:
			valid = false
			return false
		}
		return true
	})
	return valid
}

// Complete the bounded sticky write even if the client disconnects. Metered
// partial results may update cache evidence, but cannot commit a tentative move.
func (h *GatewayHandler) commitForwardSticky(ctx context.Context, log *zap.Logger, selection *service.AccountSelectionResult, key string, fs *FailoverState, attempted []int64, result *service.ForwardResult, overflow, success bool) {
	if key == "" || (!success && selection.StandInBackSwitched) {
		return
	}
	var usage *service.ClaudeUsage
	if result != nil {
		usage = &result.Usage
	}
	initial, _ := fs.StickyTraceSnapshot(nil)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := h.gatewayService.BindSelectionAfterForward(ctx, selection, key, initial, attempted, usage, overflow); err != nil {
		log.Warn("gateway.bind_sticky_session_failed", zap.Int64("account_id", selection.Account.ID), zap.Error(err))
	}
}
