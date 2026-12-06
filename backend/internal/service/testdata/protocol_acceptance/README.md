# Native Messages protocol fixture

`claude_messages_audit.py` is the unmodified customer-provided audit script already
used for the 2026-12-06 regression. SHA-256:
`d8e1ac0cf32dabe2a7916c69de2e1a16a333373651fa50210fb9dfbf90d5cf81`.

`TestProtocolPreservationOriginalPythonAudit` runs it against a temporary HTTPS
server backed by the real GatewayService forwarding paths and a deterministic
in-process upstream fixture. The temporary server certificate is explicitly
trusted via SSL_CERT_FILE; TLS verification is not disabled.

The fixture's text, token counts, cache reads, signatures and compaction blocks
are synthetic. This tests request/response preservation and script compatibility;
it does not establish provider inference quality, actual tokenization, cache hits,
cryptographic signature validity, or server-side compaction support. The six-model
fixture catalogue exercises five detailed core models plus the all-models path.
No external network, live credentials, database, or production setting is used.

Run from backend:

    go test -tags unit ./internal/service -run '^TestProtocolPreservation' -count=1

Python 3 is required for the original-script test. It reports an explicit skip if
Python is absent. The other forwarding tests do not require Python.
