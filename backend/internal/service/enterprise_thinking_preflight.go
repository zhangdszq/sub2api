package service

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/antigravity"
	"github.com/tidwall/gjson"
)

// PreflightThinkingSignatures examines already validated, duplicate-free native
// Messages input. Signatures are opaque: no guesses based on length, encoding,
// the model that produced them, or an empty thinking string. A nil body means
// no change. The caller decides whether the owner has opted into repair.
func (p *ParsedRequest) PreflightThinkingSignatures() ([]byte, int, error) {
	switch p.Model {
	case "claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5", "claude-sonnet-5-6", "claude-opus-5-6":
	default:
		return nil, 0, nil
	}
	raw := p.MessagesRaw()
	if !bytes.Contains(raw, []byte("thinking")) && !bytes.Contains(raw, []byte(`\u`)) {
		return nil, 0, nil
	}
	messages := gjson.Parse(openAIWSPayloadStringView(raw))
	if !messages.IsArray() {
		return nil, 0, nil
	}

	body := p.Body.Bytes()
	var out []byte
	var copied, removed, firstMessage, firstBlock int
	var needUser, unsafe bool
	messages.ForEach(func(mi, msg gjson.Result) bool {
		var role string
		var content gjson.Result
		msg.ForEach(func(k, v gjson.Result) bool {
			switch k.Str {
			case "role":
				role = v.Str
			case "content":
				content = v
			}
			return true
		})
		if needUser {
			// A tool result continues the previous assistant turn. Never
			// rewrite the reasoning that might be bound to that call.
			unsafe = role != "user" || !ordinaryUserTurn(content)
			needUser = false
			if unsafe {
				return false
			}
		}
		if role != "assistant" || !content.IsArray() {
			return true
		}

		hasText, protected := false, false
		before := removed
		content.ForEach(func(bi, block gjson.Result) bool {
			b := inspectHistoryBlock(block)
			switch b.kind {
			case "thinking":
				if b.badSignature {
					if removed == 0 {
						firstMessage, firstBlock = int(mi.Num), int(bi.Num)
					}
					removed++
					protected = protected || b.extra
				} else if removed > 0 {
					// Removing a block before a retained signed block breaks
					// its prefix binding. Do not cascade into valid history.
					unsafe = true
				}
			case "text":
				hasText = hasText || b.hasText
			default:
				protected = true
				if b.kind == "redacted_thinking" && removed > 0 {
					unsafe = true
				}
			}
			return !unsafe
		})
		if unsafe || before == removed {
			return !unsafe
		}
		if !hasText || protected {
			unsafe = true
			return false
		}
		needUser = true
		// Rebuild only affected arrays, copying retained blocks verbatim.
		// Each byte is visited a bounded number of times, even with many
		// malformed messages. Never turn thinking into visible text.
		if out == nil {
			out = make([]byte, 0, len(body))
		}
		offset := p.messagesRange.start + content.Index
		out = append(out, body[copied:offset+1]...)
		comma := false
		content.ForEach(func(_, block gjson.Result) bool {
			if inspectHistoryBlock(block).badSignature {
				return true
			}
			if comma {
				out = append(out, ',')
			}
			out = append(out, block.Raw...)
			comma = true
			return true
		})
		copied = offset + len(content.Raw) - 1
		return true
	})
	if unsafe || needUser {
		return nil, 0, fmt.Errorf("messages.%d.content.%d: invalid thinking signature; restore the original assistant turn or start a new conversation", firstMessage, firstBlock)
	}
	if removed == 0 {
		return nil, 0, nil
	}
	return append(out, body[copied:]...), removed, nil
}

type historyBlock struct {
	kind                         string
	badSignature, hasText, extra bool
}

func inspectHistoryBlock(block gjson.Result) historyBlock {
	var b historyBlock
	var sig gjson.Result
	block.ForEach(func(k, v gjson.Result) bool {
		switch k.Str {
		case "type":
			b.kind = v.Str
		case "signature":
			sig = v
		case "thinking":
			// Empty text is normal for omitted thinking.
		case "text":
			b.hasText = v.Type == gjson.String && strings.TrimSpace(v.Str) != ""
			b.extra = true
		default:
			b.extra = true
		}
		return true
	})
	if b.kind == "thinking" {
		b.badSignature = sig.Type != gjson.String || strings.TrimSpace(sig.Str) == "" ||
			sig.Str == antigravity.DummyThoughtSignature
	}
	return b
}

func ordinaryUserTurn(content gjson.Result) bool {
	if content.Type == gjson.String {
		return strings.TrimSpace(content.Str) != ""
	}
	if !content.IsArray() {
		return false
	}
	ok := false
	content.ForEach(func(_, block gjson.Result) bool {
		b := inspectHistoryBlock(block)
		ok = b.kind == "text" && b.hasText
		return ok
	})
	return ok
}
