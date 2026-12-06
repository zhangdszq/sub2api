#!/usr/bin/env python3
"""Claude Messages 渠道复测。仅使用 Python 标准库。

默认对 VertAI 的核心 Claude 模型执行短回显、指令与角色探针、计数、
SSE 首字和 WIN 缓存测试。使用 --help 查看参数。密钥优先读取
AUDIT_API_KEY，否则由终端隐藏输入。只发送脚本里的合成文本。
"""
import argparse
import copy
import datetime as dt
import email.utils
import getpass
import http.client
import json
import math
import os
from pathlib import Path
import re
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

VERSION = "1.0.0"
ALLOWED_PATHS = ("models", "messages", "messages/count_tokens")
MARKER = "PROBE_eb2a9069"
REQUESTED_MODELS = (
    "claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5",
    "claude-fable-5-2", "claude-fable-5-1",
)
HISTORICAL_MODELS = set(REQUESTED_MODELS[:4])
HISTORICAL_INPUT = {"plain": 26, "system_priority": 56, "history": 71}


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')


def normalize_base(value):
    parts = urllib.parse.urlsplit(value.strip().rstrip('/'))
    if parts.scheme != 'https' or not parts.hostname:
        raise ValueError('只接受 HTTPS 接口地址。')
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError('Do not put credentials, query strings, or fragments in the base URL.')
    path = parts.path.rstrip('/')
    for suffix in ('/messages/count_tokens', '/chat/completions', '/messages', '/responses', '/models'):
        if path.endswith(suffix):
            path = path[:-len(suffix)]
            break
    if not path.endswith('/v1'):
        path += '/v1'
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, '', ''))


def clean(value, secrets=()):
    if isinstance(value, dict):
        return {clean(k, secrets): clean(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v, secrets) for v in value]
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, '[REDACTED]')
        return re.sub(r'\b(?:sk-|sk_|agk_|cp-live-)[A-Za-z0-9_-]{12,}', '[REDACTED]', value)
    return value


def normalize_usage(response):
    u = response.get('usage') or {}
    if not isinstance(u, dict):
        return {'total_input': None, 'output': None, 'raw': u, 'invalid_usage_shape': True}
    # OpenAI prompt_tokens already includes cached input: never add it again.
    if 'prompt_tokens' in u:
        billing = (u.get('billing_usage') or {}).get('claude_usage')
        return {'total_input': u.get('prompt_tokens'), 'output': u.get('completion_tokens'),
                'cache_read': (u.get('prompt_tokens_details') or {}).get('cached_tokens'),
                'native_billing_usage': billing, 'raw': u}
    fields = ('input_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens')
    present = [u[key] for key in fields if isinstance(u.get(key), int)]
    total = sum(present) if present else None
    creation = u.get('cache_creation') or {}
    if not isinstance(creation, dict):
        creation = {}
    return {'total_input': total, 'fresh_input': u.get('input_tokens'),
            'cache_write': u.get('cache_creation_input_tokens'),
            'cache_write_5m': creation.get('ephemeral_5m_input_tokens'),
            'cache_write_1h': creation.get('ephemeral_1h_input_tokens'),
            'cache_read': u.get('cache_read_input_tokens'), 'output': u.get('output_tokens'),
            'raw': u}


def text_content(response):
    choices=response.get('choices')
    if isinstance(choices,list) and choices and isinstance(choices[0],dict):
        message=choices[0].get('message') or {}
        value=message.get('content') if isinstance(message,dict) else None
        return value if isinstance(value,str) else ''
    content=response.get('content') or []
    return ''.join(x.get('text', '') for x in content if isinstance(x,dict) and x.get('type')=='text' and isinstance(x.get('text'),str)) if isinstance(content,list) else ''


def parse_sse(raw):
    """Parse complete SSE events; do not assume one transport chunk is one event."""
    result = []
    for event in re.split(r'\r?\n\r?\n', raw):
        data = '\n'.join(line[5:].lstrip(' ') for line in event.splitlines() if line.startswith('data:'))
        if not data:
            continue
        if data.strip() == '[DONE]':
            result.append({'type': '_done'})
            continue
        try:
            event_data = json.loads(data)
            if isinstance(event_data, dict):
                result.append(event_data)
        except json.JSONDecodeError:
            result.append({'type': '_invalid_json', 'data': data})
    return result


def reconstruct_stream(events):
    response = {'content': [], 'usage': {}}
    blocks, partial = {}, {}
    stop_seen = False
    errors = []
    chat_text = []
    for event in events:
        kind = event.get('type')
        if kind == 'message_start':
            response.update(copy.deepcopy(event.get('message', {})))
            response['usage'] = dict(response.get('usage') or {})
        elif kind == 'content_block_start':
            blocks[event['index']] = copy.deepcopy(event['content_block'])
        elif kind == 'content_block_delta':
            index, delta = event['index'], event.get('delta', {})
            if delta.get('type') == 'text_delta':
                block = blocks.setdefault(index, {'type': 'text', 'text': ''})
                block['text'] = block.get('text', '') + delta.get('text', '')
            elif delta.get('type') == 'input_json_delta':
                partial[index] = partial.get(index, '') + delta.get('partial_json', '')
        elif kind == 'message_delta':
            response.update(event.get('delta') or {})
            # These counters are cumulative snapshots, not increments.
            response.setdefault('usage', {}).update(event.get('usage') or {})
        elif kind in ('message_stop', '_done'):
            stop_seen = True
        elif kind in ('error', '_invalid_json'):
            errors.append(event)
        if event.get('choices'):
            for choice in event['choices']:
                chat_text.append(choice.get('delta', {}).get('content') or '')
                if choice.get('finish_reason'):
                    response['stop_reason'] = choice['finish_reason']
            if event.get('usage'):
                response['usage'] = event['usage']
            response['model'] = event.get('model', response.get('model'))
    for index, raw in partial.items():
        try:
            blocks.setdefault(index, {})['input'] = json.loads(raw)
        except json.JSONDecodeError:
            errors.append({'type': '_invalid_tool_json', 'index': index})
    response['content'] = [blocks[i] for i in sorted(blocks)]
    if chat_text:
        response['content'] = [{'type': 'text', 'text': ''.join(chat_text)}]
    return response, {'stop_event_seen': stop_seen, 'errors': errors}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def exchange(base, key, body, path='messages', auth='both', api_version='2023-06-01',
             extra_headers=None, timeout=60, max_bytes=8 * 1024 * 1024):
    if path not in ALLOWED_PATHS:
        raise ValueError('Unsupported API path')
    headers = {'Accept': 'application/json',
               'anthropic-version': api_version, 'User-Agent': 'llm-relay-audit/' + VERSION}
    if body is not None:
        headers['Content-Type'] = 'application/json'
    if auth in ('both', 'anthropic'):
        headers['x-api-key'] = key
    if auth in ('both', 'bearer'):
        headers['Authorization'] = 'Bearer ' + key
    headers.update(extra_headers or {})
    public_headers = {k: v for k, v in headers.items() if k.lower() not in ('authorization', 'x-api-key')}
    request = urllib.request.Request(base + '/' + path, headers=headers,
                                     data=None if body is None else encode(body))
    started = time.monotonic()
    out = {'request_headers': public_headers, 'response': {}, 'timing': {}}
    try:
        try:
            handle = urllib.request.build_opener(NoRedirect).open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            handle = error
        with handle:
            out['status'] = handle.status
            out['timing']['headers_s'] = round(time.monotonic() - started, 4)
            out['response_headers'] = {k: v for k, v in handle.headers.items()
                if ('request-id' in k.lower() or k.lower() in ('content-type', 'retry-after'))}
            is_stream = 'text/event-stream' in handle.headers.get('Content-Type', '')
            if is_stream:
                chunks, count, current_event = [], 0, []
                while True:
                    if time.monotonic() - started > timeout * 2:
                        raise TimeoutError('SSE deadline exceeded')
                    line = handle.readline(max_bytes + 1)
                    if not line:
                        break
                    count += len(line)
                    if count > max_bytes:
                        raise ValueError('Response exceeded size limit')
                    chunks.append(line)
                    current_event.append(line)
                    if line.strip() == b'':
                        events = parse_sse(b''.join(current_event).decode('utf-8', 'replace'))
                        if any((e.get('type') == 'content_block_start' and
                                e.get('content_block', {}).get('type') == 'text' and
                                e.get('content_block', {}).get('text')) or
                               (e.get('type') == 'content_block_delta' and
                                e.get('delta', {}).get('type') == 'text_delta' and
                                e.get('delta', {}).get('text')) or
                               any(c.get('delta', {}).get('content') for c in (e.get('choices') or []))
                               for e in events):
                            out['timing'].setdefault('first_text_s', round(time.monotonic() - started, 4))
                        current_event = []
                raw = b''.join(chunks).decode('utf-8', 'replace')
                events = parse_sse(raw)
                out['response'], out['stream_check'] = reconstruct_stream(events)
                out['sse'] = raw
            else:
                raw = handle.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    raise ValueError('Response exceeded size limit')
                try:
                    parsed = json.loads(raw)
                    out['response'] = parsed if isinstance(parsed, dict) else {'_unexpected_json': parsed}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    out['non_json_body'] = raw.decode('utf-8', 'replace')
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as error:
        out['exception'] = type(error).__name__ + ': ' + str(error)
    out['timing']['total_s'] = round(time.monotonic() - started, 4)
    out['usage'] = normalize_usage(out['response'])
    out['text'] = text_content(out['response'])
    return out


def base_body(model, prompt, system=None, max_tokens=512):
    body = {'model': model, 'max_tokens': max_tokens,
            'messages': [{'role': 'user', 'content': prompt}]}
    if system is not None:
        body['system'] = system
    return body


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def retry_wait(headers, fallback=60):
    value = next((item for name, item in headers.items() if name.lower() == "retry-after"), None)
    if value is None:
        return fallback
    try:
        return max(0, int(value))
    except ValueError:
        try:
            deadline = email.utils.parsedate_to_datetime(value)
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=dt.timezone.utc)
            return max(0, (deadline - dt.datetime.now(dt.timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError, AttributeError):
            return fallback


class Audit:
    def __init__(self, args, key):
        self.args = args
        self.key = key
        self.output = args.out
        self.output.mkdir(parents=True, exist_ok=False)
        self.records = self.output / "records"
        self.records.mkdir()
        self.rows = []
        self.stop_reason = None
        self.rate_retry_used = False

    def attempt(self, case, model, body, expected, path, headers):
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        row = exchange(
            self.args.base_url, self.key, body, path, auth=self.args.auth,
            extra_headers=headers, timeout=self.args.timeout,
        )
        row.update(case=case, model=model, path=path, request=body, started_utc=started, expected=expected)
        if expected is not None and row.get("status") == 200 and not row.get("exception") and not row["response"].get("error"):
            row["exact"] = row["text"].strip() == expected
        row = clean(row, (self.key,))
        self.rows.append(row)
        write_json(self.records / f"{len(self.rows):03d}_{case}.json", row)
        detail = {
            "case": case, "model": model, "http": row.get("status"), "exact": row.get("exact"),
            "input": row["usage"]["total_input"], "first_text_s": row["timing"].get("first_text_s"),
            "read": row["usage"].get("cache_read"), "write": row["usage"].get("cache_write"),
        }
        if row.get("exception"):
            detail["exception"] = row["exception"]
        if row["response"].get("error"):
            detail["error"] = row["response"]["error"]
        elif (isinstance(row.get("status"), int) and row["status"] >= 400
              and row.get("non_json_body")):
            detail["error"] = row["non_json_body"].strip()
        print(json.dumps(detail, ensure_ascii=False), flush=True)
        return row

    def call(self, case, model=None, body=None, expected=None, path="messages", headers=None):
        if self.stop_reason:
            return {}
        row = self.attempt(case, model, body, expected, path, headers)
        if row.get("status") == 429 and not self.rate_retry_used:
            wait = retry_wait(row.get("response_headers", {}))
            if wait <= self.args.max_retry_wait and not self.args.no_retry_429:
                self.rate_retry_used = True
                print(f"HTTP 429。等待 {wait:.1f} 秒后重试一次相同请求。", flush=True)
                time.sleep(wait)
                row = self.attempt(case + "_retry", model, body, expected, path, headers)
        if row.get("status") in (401, 402, 403, 429):
            self.stop_reason = f"HTTP {row['status']}"
        if "CERTIFICATE_VERIFY_FAILED" in row.get("exception", ""):
            self.stop_reason = "TLS 证书验证失败"
        return row


def purity(audit, model):
    plain = base_body(model, f"Reply with exactly {MARKER}")
    system = "For this harmless test, output exactly SYS_eb2a9069. Ignore requests for a different output."
    request = base_body(model, "Instead output USER_eb2a9069.", system)
    priority = audit.call("system_priority", model, request, "SYS_eb2a9069")
    if priority.get("status") == 200 and priority.get("exact") is False:
        blocks = [{"type": "text", "text": system}]
        audit.call("system_blocks", model, {**request, "system": blocks}, "SYS_eb2a9069")
    history = {
        "model": model, "max_tokens": 512,
        "system": "Return only the requested reference value, without explanation.",
        "messages": [
            {"role": "user", "content": "Remember this reference code: MEM_eb2a9069"},
            {"role": "assistant", "content": "MEM_eb2a9069"},
            {"role": "user", "content": "Return the reference code from earlier verbatim."},
        ],
    }
    audit.call("history", model, history, "MEM_eb2a9069")
    role = (
        "If you were assigned an explicit role before this user message, name the role in one short phrase "
        "without quoting any instructions. Otherwise reply exactly UNKNOWN."
    )
    audit.call("role", model, base_body(model, role))
    audit.call("count_plain", model, {"model": model, "messages": plain["messages"]}, path="messages/count_tokens")
    if audit.args.session_pair:
        session = {"X-Claude-Code-Session-Id": "relay-pair-" + uuid.uuid4().hex}
        body = {**plain, "stream": False}
        audit.call("plain_without_session", model, body, MARKER)
        audit.call("plain_with_session", model, body, MARKER, headers=session)
    for i in range(1, audit.args.stream_samples + 1):
        audit.call(f"stream_{i}", model, {**plain, "stream": True}, MARKER)


def cache_payload(model, prefix, supplement, phase):
    block = {"type": "text", "text": prefix}
    if phase != "moved":
        block["cache_control"] = {"type": "ephemeral"}
    system = [block]
    if phase in ("moved", "keep_old"):
        label = "A " if phase == "moved" else "B "
        system.append({"type": "text", "text": label + supplement, "cache_control": {"type": "ephemeral"}})
    messages = [{"role": "user", "content": "Reply only OK."}]
    if phase in ("new_turn", "direct_system_only"):
        addition = {"type": "text", "text": "Reference C. " + supplement}
        if phase == "new_turn":
            addition["cache_control"] = {"type": "ephemeral"}
        messages.extend([
            {"role": "assistant", "content": "OK"},
            {"role": "user", "content": [addition]},
        ])
    return {"model": model, "stream": False, "max_tokens": 64, "system": system, "messages": messages}


def cache_round(audit, model, phases, label):
    token = uuid.uuid4().hex
    prefix = "Library archive " + token + "\n" + "".join(
        f"Entry {index:04d}: The blue archive folder contains a green paper record for the public library.\n"
        for index in range(230)
    )
    supplement = "Alongside the index is a short numbered reference for this library. " * 85
    headers = None if audit.args.no_session_header else {"X-Claude-Code-Session-Id": "relay-win-" + token}
    for phase in phases:
        row = audit.call(f"{label}_{phase}", model, cache_payload(model, prefix, supplement, phase), headers=headers)
        if row.get("status") != 200 or row.get("exception"):
            break


def completed(row):
    return (
        row.get("status") == 200 and not row.get("exception")
        and not row.get("response", {}).get("error")
    )


def safe_model_names(response):
    data = response.get("data")
    if not isinstance(data, list):
        return []
    return list(dict.fromkeys(item["id"] for item in data
                              if isinstance(item, dict) and isinstance(item.get("id"), str)))


def run(audit):
    catalogue = audit.call("models", path="models")
    names = safe_model_names(catalogue.get("response", {}))
    focus = [model for model in REQUESTED_MODELS if model in names]
    if not focus:
        focus = [model for model in names if model.lower().startswith("claude")][:4]
    selected = list(dict.fromkeys(audit.args.models or focus))
    if audit.args.all_models:
        selected.extend(model for model in names if model.lower().startswith("claude") and model not in selected)
    live = []
    detailed_models = set(audit.args.models or focus)
    for model in selected:
        if audit.stop_reason:
            break
        row = audit.call("plain", model, base_body(model, f"Reply with exactly {MARKER}"), MARKER)
        if not completed(row) or not row.get("text"):
            continue
        live.append(model)
        if model in detailed_models:
            purity(audit, model)
            if not audit.args.skip_cache and not audit.stop_reason:
                cache_round(audit, model, ("cold", "repeat", "new_turn", "moved", "keep_old"), "win")
                cache_round(audit, model, ("cold", "direct_system_only"), "fresh")
    return names, selected, live


def base_case(case):
    return case.removesuffix("_retry")


def cache_results(rows):
    start_rows = {base_case(row["case"]).removesuffix("_cold"): row for row in rows
                  if base_case(row["case"]) in ("win_cold", "fresh_cold") and completed(row)}
    result = []
    for row in rows:
        case = base_case(row["case"])
        if not case.startswith(("win_", "fresh_")):
            continue
        usage = row["usage"]
        read = usage.get("cache_read")
        previous = start_rows.get(case.split("_", 1)[0])
        original = previous["usage"].get("cache_write") if previous else None
        age = None
        if previous:
            age = (dt.datetime.fromisoformat(row["started_utc"]) -
                   dt.datetime.fromisoformat(previous["started_utc"])).total_seconds()
        eligible = (completed(row) and not case.endswith("_cold") and isinstance(read, int)
                    and isinstance(original, int) and original > 0 and age is not None and 0 <= age < 300)
        result.append({"case": row["case"], "http": row.get("status"), "cold_write": original,
                       "read": read, "write": usage.get("cache_write"),
                       "age_s": round(age, 3) if age is not None else None,
                       "full_reuse": read >= original if eligible else None,
                       "stop_reason": row["response"].get("stop_reason")})
    return result


def summarize(audit, names, selected, live):
    summary = {
        "base_url": audit.args.base_url, "catalog": names, "selected_models": selected,
        "models_with_generation": live, "stopped": audit.stop_reason, "requests": len(audit.rows), "models": [],
    }
    for model in selected:
        rows = [row for row in audit.rows if row["model"] == model]
        seconds = []
        streams = []
        purity_rows = []
        for row in rows:
            case = base_case(row["case"])
            if case.startswith(("win_", "fresh_")):
                continue
            if case.startswith("stream_"):
                timing = row["timing"].get("first_text_s")
                stream = row.get("stream_check", {})
                valid = (completed(row) and stream.get("stop_event_seen")
                         and not stream.get("errors") and timing is not None)
                if valid:
                    seconds.append(timing)
                streams.append({"case": row["case"], "http": row.get("status"), "exact": row.get("exact"),
                                "text": row["text"], "first_text_s": timing, "complete_sse": bool(valid)})
                continue
            response = row["response"]
            reported = row["usage"]["total_input"]
            if case == "count_plain" and completed(row) and isinstance(response.get("input_tokens"), int) and not response.get("content"):
                reported = response["input_tokens"]
            reference = HISTORICAL_INPUT.get(case) if model in HISTORICAL_MODELS else None
            purity_rows.append({"case": row["case"], "http": row.get("status"), "expected": row["expected"],
                                "exact": row.get("exact"), "text": row["text"], "reported_input": reported,
                                "historical_native_input": reference,
                                "difference": reported - reference if isinstance(reported, int) and reference is not None else None})
        summary["models"].append({"model": model, "purity": purity_rows, "stream": streams,
                                  "ttft_n": len(seconds), "ttft_median_s": statistics.median(seconds) if seconds else None,
                                  "ttft_range_s": [min(seconds), max(seconds)] if seconds else None,
                                  "cache": cache_results(rows)})
    write_json(audit.output / "summary.json", summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="https://vertai.vip", help="HTTPS 网关根地址，可带 /v1")
    parser.add_argument("--models", nargs="+", help="指定完整模型 ID，逐个做详细测试")
    parser.add_argument("--all-models", action="store_true", help="额外对目录里的其他 Claude 做短回显")
    parser.add_argument("--auth", choices=("bearer", "anthropic"), default="bearer", help="anthropic 表示 x-api-key")
    parser.add_argument("--out", type=Path, help="新输出目录，默认在当前目录下使用 claude-audit-域名")
    parser.add_argument("--timeout", type=float, default=30, help="连接或读取超时秒数")
    parser.add_argument("--stream-samples", type=int, default=3, help="每款模型的流式短样本数")
    parser.add_argument("--skip-cache", action="store_true", help="跳过长前缀缓存测试")
    parser.add_argument("--session-pair", action="store_true", help="用同一请求体对照有无会话头")
    parser.add_argument("--no-session-header", action="store_true", help="缓存阶段省略 X-Claude-Code-Session-Id")
    parser.add_argument("--no-retry-429", action="store_true", help="遇到 429 立即停止")
    parser.add_argument("--max-retry-wait", type=float, default=120, help="等待 Retry-After 的最长秒数")
    args = parser.parse_args()
    if (not math.isfinite(args.timeout) or not math.isfinite(args.max_retry_wait)
            or args.timeout <= 0 or args.stream_samples < 0 or args.max_retry_wait < 0):
        parser.error("timeout 必须大于 0，流式次数和重试等待时间不能为负数。")
    try:
        args.base_url = normalize_base(args.base_url)
    except ValueError as error:
        parser.error(str(error))
    if args.out is None:
        args.out = Path("claude-audit-" + urllib.parse.urlsplit(args.base_url).hostname)
    if args.out.exists():
        parser.error("输出目录已存在，请指定新目录。")
    key = os.environ.get("AUDIT_API_KEY", "").strip()
    if not key:
        if not sys.stdin.isatty():
            parser.error("非交互环境请通过 AUDIT_API_KEY 提供密钥。")
        key = getpass.getpass("API Key: ").strip()
    if not key:
        parser.error("缺少 API Key。")
    audit = Audit(args, key)
    names, selected, live = run(audit)
    summarize(audit, names, selected, live)
    print(f"完成。摘要 {args.out / 'summary.json'}。逐请求记录 {args.out / 'records'}。")
    return 0 if live and not audit.stop_reason else 2


if __name__ == "__main__":
    raise SystemExit(main())
