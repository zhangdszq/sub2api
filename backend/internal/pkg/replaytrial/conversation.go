package replaytrial

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"
)

type message struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

type conversation struct {
	Messages []message `json:"messages"`
	Reply    string    `json:"reply"`
	Partial  bool      `json:"partial"`
	Reasons  []string  `json:"partial_reasons,omitempty"`
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func array(v any) []any           { a, _ := v.([]any); return a }
func str(v any) string            { s, _ := v.(string); return s }

// Only client-visible text parts are eligible. Tool arguments, tool results, system
// instructions, assistant reasoning and media must not reach the rolling store.
func visible(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	var b strings.Builder
	for _, item := range array(v) {
		p := object(item)
		if p["thought"] == true {
			continue
		}
		switch str(p["type"]) {
		case "", "text", "input_text", "output_text":
			b.WriteString(str(p["text"]))
		}
	}
	return b.String()
}

func responseText(v any) string {
	m := object(v)
	if choices := array(m["choices"]); len(choices) > 0 {
		c := object(choices[0])
		if d := object(c["delta"]); d != nil {
			return visible(d["content"])
		}
		if msg := object(c["message"]); msg != nil {
			return visible(msg["content"])
		}
		return str(c["text"])
	}
	if c := array(m["candidates"]); len(c) > 0 {
		return visible(object(object(c[0])["content"])["parts"])
	}
	switch str(m["type"]) {
	case "content_block_start":
		return visible([]any{m["content_block"]})
	case "content_block_delta":
		d := object(m["delta"])
		if d["type"] == "text_delta" {
			return str(d["text"])
		}
		return ""
	case "response.output_text.delta":
		return str(m["delta"])
	}
	if out := array(m["output"]); out != nil {
		var b strings.Builder
		for _, item := range out {
			p := object(item)
			if p["role"] == "assistant" {
				b.WriteString(visible(p["content"]))
			}
		}
		return b.String()
	}
	return visible(m["content"])
}

func scrubText(s string, budget int) (string, bool) {
	if s == "" {
		return "", false
	}
	s, _ = clean(s, 0).(string)
	if len(s) <= budget {
		return s, false
	}
	for budget > 0 && !utf8.RuneStart(s[budget]) {
		budget--
	}
	return s[:budget], true
}
func extractConversation(r *capture) (conversation, string) {
	c := conversation{Messages: []message{}, Partial: r.Partial || r.Interrupted || r.input == nil}
	if r.input == nil {
		c.Reasons = append(c.Reasons, "request_unavailable")
	}
	if r.Partial {
		c.Reasons = append(c.Reasons, "response_capture_limit")
	}
	if r.Interrupted {
		c.Reasons = append(c.Reasons, "response_interrupted")
	}
	req := object(decode(r.input))
	// Bound the total visible request to the existing captured request limit.
	budget := bodyLimit
	stopped := false
	stop := func(reason string) {
		stopped = true
		c.Partial = true
		c.Reasons = append(c.Reasons, reason)
	}
	add := func(role, text string) {
		if role == "model" {
			role = "assistant"
		}
		if stopped || (role != "user" && role != "assistant") || text == "" {
			return
		}
		if len(c.Messages) >= 128 {
			stop("message_limit")
			return
		}
		if budget == 0 {
			stop("request_text_limit")
			return
		}
		t, cut := scrubText(text, budget)
		if cut {
			// A UTF-8 boundary can leave spare bytes. Keep a contiguous prefix
			// instead of filling the gap with later, shorter messages.
			stop("request_text_limit")
		}
		if t != "" {
			budget -= len(t)
			c.Messages = append(c.Messages, message{role, t})
		}
	}
	for _, field := range []string{"messages", "input", "contents"} {
		if stopped {
			break
		}
		if field == "input" {
			add("user", str(req[field]))
		}
		for _, item := range array(req[field]) {
			if stopped {
				break
			}
			p := object(item)
			role := str(p["role"])
			if field == "contents" {
				if role == "" {
					role = "user"
				}
				add(role, visible(p["parts"]))
			} else {
				add(role, visible(p["content"]))
			}
		}
	}
	add("user", str(req["prompt"]))
	var reply strings.Builder
	if r.Stream {
		for line := range bytes.SplitSeq(r.output, []byte{'\n'}) {
			data, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
			if !ok {
				continue
			}
			raw := bytes.TrimSpace(data)
			if !json.Valid(raw) {
				continue
			}
			frame := object(decode(raw))
			reply.WriteString(responseText(frame))
			if reply.Len() == 0 && frame["type"] == "response.completed" {
				reply.WriteString(responseText(frame["response"]))
			}
		}
	} else {
		reply.WriteString(responseText(decode(r.output)))
	}
	var cut bool
	c.Reply, cut = scrubText(reply.String(), replyLimit)
	c.Partial = c.Partial || cut
	if cut {
		c.Reasons = append(c.Reasons, "response_text_limit")
	}
	model, _ := scrubText(str(req["model"]), 128)
	return c, model
}
