#!/usr/bin/env python3
"""Inspect a one-hour encrypted replay from the control host."""
import argparse
import base64
import gzip
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

config = Path("/run/anytoken-replay/trial.json")


def redis(*args):
    env = dict(os.environ, REDISCLI_AUTH=os.environ.get("REDIS_PASSWORD", ""))
    cmd = ["redis-cli", "--raw", "-h", os.environ["REDIS_HOST"], "-p",
           os.environ.get("REDIS_PORT", "6379"), "-n", "0", *args]
    result = subprocess.run(cmd, env=env, check=True, capture_output=True, timeout=6)
    data = result.stdout.removesuffix(b"\n")
    if data.startswith((b"ERR ", b"NOAUTH ", b"WRONGPASS ", b"NOPERM ")):
        sys.exit("Redis lookup failed")
    return data


def upstream_for_trace(trace):
    if len(trace) > 128:
        return ""
    sql = ("SELECT upstream_request_id FROM enterprise_api_traces WHERE trace_id="
           "CONVERT(UNHEX('" + trace.encode().hex() + "') USING utf8mb4) LIMIT 1")
    cmd = ["mysql", "--batch", "--skip-column-names", "-h", os.environ["MYSQL_HOST"],
           "-P", os.environ.get("MYSQL_PORT", "3306"), "-u", os.environ["MYSQL_USER"],
           os.environ["MYSQL_DB"], "-e", sql]
    env = dict(os.environ, MYSQL_PWD=os.environ["MYSQL_PASSWORD"])
    return subprocess.run(cmd, env=env, capture_output=True, check=True, timeout=5).stdout.decode().strip()


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--status", action="store_true", help="only inspect key counts, expiry and latest record structure")
    group.add_argument("trace", nargs="?", help="Trace ID or upstream request ID")
    args = parser.parse_args()
    if not config.exists():
        sys.exit("No active or retained trial configuration")
    cfg = json.loads(config.read_text())
    prefix = "{anytoken:replay:" + str(cfg["start"]) + "}:"
    if args.status:
        cursor = "0"
        records = []
        while True:
            cursor_bytes, *batch = redis("SCAN", cursor, "MATCH", prefix + "*", "COUNT", "200").splitlines()
            cursor = cursor_bytes.decode()
            records.extend(k.decode() for k in batch if len(k.decode().removeprefix(prefix)) == 36)
            if cursor == "0":
                break
        result = {"start": cfg["start"], "stop": cfg["start"] + 3600, "now": int(time.time()),
                  "records": len(set(records)), "budget_charged_bytes": int(redis("GET", prefix+"budget") or 0)}
        if records:
            # Check an actual encrypted payload without displaying tenant content.
            for key in records[-8:]:
                blob = redis("GET", key)
                if not blob:
                    continue
                rec = decrypt(cfg, key, blob)
                result["verified"] = {"ttl_seconds": int(redis("TTL", key)), "stream": rec["stream"],
                                      "http_status": rec["status"], "request_parsed": isinstance(rec["request"], dict),
                                      "response_parsed": isinstance(rec["response"], (dict, list)),
                                      "forward_observed": rec["forward_observed"]}
                break
        print(json.dumps(result)); return
    trace = args.trace
    short = trace.removeprefix("client:").removeprefix("local:")
    key = prefix + short
    blob = redis("GET", key) if len(short) == 36 else b""
    if not blob:
        candidates = [trace, upstream_for_trace(trace)]
        for candidate in filter(None, candidates):
            alias = redis("GET", prefix+"up:"+hashlib.sha256(candidate.encode()).hexdigest())
            if alias:
                key = prefix + alias.decode()
                blob = redis("GET", key)
                if blob:
                    break
    if not blob:
        sys.exit("Record expired, skipped or uncorrelated")
    print(json.dumps(decrypt(cfg, key, blob), ensure_ascii=False, indent=2))


def decrypt(cfg, key, blob):
    raw = AESGCM(base64.b64decode(cfg["key"])).decrypt(blob[:12], blob[12:], key.encode())
    return json.loads(gzip.decompress(raw))


if __name__ == "__main__":
    main()
