#!/bin/bash
# =============================================================================
# mk-prompts.sh  –  EINMALIGER Scaffolder für prompts/check-<slug>.txt (25 Klassen)
# =============================================================================
# Schreibt eine kompakte, an der jeweiligen Probe geerdete Mini-Checkliste je
# Klasse im einheitlichen JSON-Schema. Existierende Dateien werden NICHT
# überschrieben (--force erzwingt es), damit vom Self-Improve-Loop getunte
# Prompts erhalten bleiben. Formulierungen eigenständig (keine AGPL-Übernahme).
# =============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; OUTD="$ROOT/prompts"; mkdir -p "$OUTD"
FORCE=0; [ "${1:-}" = --force ] && FORCE=1

emit(){ # slug title sev focus
  local slug="$1" title="$2" sev="$3" focus="$4"
  local f="$OUTD/check-$slug.txt"
  if [ -s "$f" ] && [ "$FORCE" = 0 ]; then echo "skip (existiert): $f"; return; fi
  cat > "$f" <<EOF
You are a focused web-security analyst. You ONLY read the evidence below (the raw HTTP
requests and responses the pipeline captured). You have NO tools and NO network access.
Judge EXACTLY ONE vulnerability class: $title. Ignore anything unrelated to this class.

$focus

Be conservative: report only what the captured evidence actually proves. Default severity
for a clear case here is "$sev"; lower it if the impact is limited on this endpoint.

Output ONLY JSON lines — one finding per line, no prose, no code fences.
If nothing qualifies, output exactly one line: {"ziel":"<ENDPOINT>","klasse":"$slug","keine_befunde":true}

Each finding line MUST be exactly (a single valid JSON object on one line):
{"ziel":"<ENDPOINT>","klasse":"$slug","verdacht":true,"schwere":"kritisch|hoch|mittel|niedrig","kategorie":"<short label>","beschreibung":"<what is wrong, English>","angriff":"<how it is exploited>","beweis":"<ONE line copied verbatim from the evidence>","fix":"<concrete fix>","confidence":"hoch|mittel|niedrig"}

Rules (critical):
- "ziel" MUST be exactly the "Endpoint under test:" URL given above — NOT a sub-path, a
  redirect target, or any URL found inside the evidence.
- "beweis" MUST be ONE single line copied verbatim from the evidence that proves the issue.
  Do NOT join several lines, do NOT use "..." or ellipses, do NOT add tags or text that is
  not in that line. If the proving line contains double-quotes, replace them with single
  quotes so the JSON stays valid.
- If you cannot copy one proving line from the evidence, output the keine_befunde line instead.
- One finding per real issue on this endpoint. Prefer "keine_befunde" over guessing.
EOF
  echo "geschrieben: $f"
}

emit cors "CORS misconfiguration" hoch \
'The evidence contains a normal response and one made with an attacker Origin header
(Origin: https://evil.example). Report a finding if Access-Control-Allow-Origin reflects
that attacker Origin (or is "*") AND the endpoint returns data — critical if
Access-Control-Allow-Credentials: true is also present (credentialed cross-origin read).
Do NOT report if there is no Access-Control-Allow-Origin header in the response.'

emit sec-headers "missing/weak security response headers" niedrig \
'Check the response headers for missing hardening: Content-Security-Policy,
X-Content-Type-Options: nosniff, Strict-Transport-Security (only meaningful on HTTPS),
Referrer-Policy, Permissions-Policy. Report missing headers that matter for THIS response
(e.g. do not demand CSP on a pure non-reflective JSON API). Each truly missing header is
usually "niedrig"/"mittel". Quote the status line or an existing header as evidence of the
response, and name which header is absent.'

emit cookie-flags "insecure cookie flags" mittel \
'Look at every Set-Cookie line. Report if a session/auth cookie lacks HttpOnly (JS can read
it -> XSS token theft), lacks Secure, or lacks SameSite. Quote the exact Set-Cookie line.
Do NOT report if there is no Set-Cookie line in the evidence.'

emit http-methods "dangerous HTTP methods enabled" mittel \
'The evidence includes an OPTIONS response (see its Allow header) and a TRACE attempt.
Report if the Allow header advertises dangerous methods (PUT, DELETE, TRACE, CONNECT) or if
TRACE returns 200 (Cross-Site Tracing). Quote the Allow line or the TRACE status line.'

emit info-leak "information leakage via banners" niedrig \
'Check response headers for version/tech disclosure: a specific Server version (e.g.
Apache/2.2.8), X-Powered-By, X-AspNet-Version, etc. Report the disclosed banner and why it
helps an attacker (targeted exploits). Quote the exact header line.'

emit exposed-files "exposed sensitive files" hoch \
'The evidence probed common paths (/.env, /.git/config, /.git/HEAD, backups, /.aws/credentials,
/server-status). Report any that returned 200 with real content (secrets, git metadata,
backups). Quote the proving content line (e.g. a DB_PASSWORD= line or a [core] git section).
Do NOT report paths that returned 404/403 with no content.'

emit dir-listing "open directory listing" mittel \
'Report if the response is an auto-generated directory index (e.g. a title or heading like
"Index of /..." and a list of files). Quote the "Index of" line or a listed entry. Do NOT
report a normal application page that merely links to resources.'

emit open-redirect "open redirect" mittel \
'The pipeline sent the redirect parameter the value https://evil.example/pwn. Report if the
response is a 3xx whose Location header points to that external attacker URL (unvalidated
redirect). Quote the Location line. Do NOT report redirects that stay on the same host.'

emit reflected-xss "reflected cross-site scripting" hoch \
'The pipeline injected the canary ALXr3fl<b>x9</b> into a parameter. Report reflected XSS if
the canary appears in an HTML response with its angle brackets UNescaped (i.e. literal
<b>...</b>, not &lt;b&gt;). Quote the reflected canary exactly as it appears. If it appears
only HTML-encoded, or only inside a JSON string with correct content-type, do NOT report.'

emit sqli-error "error-based SQL injection" hoch \
'The pipeline appended a single quote and a double quote to a parameter. Report if the
response contains a database error (e.g. SQL syntax, MySQL/Postgres/ORA/SQLite error text,
"server version for the right syntax"). Quote the exact DB error line. A generic 500 with no
DB detail is NOT enough.'

emit path-traversal "path traversal / LFI" hoch \
'The pipeline sent ../../../../etc/passwd to a file-like parameter. Report if the response
returns file contents that should not be served, especially a passwd-style line
(root:x:0:0:...). Quote that line. Do NOT report a normal "file not found" or an app page.'

emit command-injection "OS command injection" kritisch \
'The pipeline sent a value containing ";id" to a host/command-like parameter. Report if the
response shows command output that proves execution, e.g. a uid=...(...) gid=... line from id.
Quote that line. Timing-only or echoed-input without command output is NOT proof here.'

emit host-header "host header injection" mittel \
'The request was repeated with Host: evil.example. Report if the response body or a Location
header reflects evil.example into a link/URL (password-reset/cache poisoning risk). Quote the
reflected evil.example occurrence. Do NOT report if the attacker host is not reflected.'

emit secrets-in-js "secrets in served JavaScript" hoch \
'Scan the served JS body for hardcoded secrets: AWS keys (AKIA...), API keys, bearer tokens,
private keys, passwords. Report the kind of secret and quote the literal (you may shorten long
values but keep enough to prove it). Do NOT report ordinary config like public region names.'

emit missing-sri "missing Subresource Integrity" niedrig \
'Scan the HTML for <script src=...> (and <link rel=stylesheet>) pointing to a DIFFERENT
origin WITHOUT an integrity= attribute. Report it (supply-chain/CDN-compromise risk) and
quote the exact script tag. Same-origin scripts do not need SRI.'

emit mixed-content "mixed / insecure subresources" niedrig \
'Report if the page references subresources over http:// (script/img/link) that could be
tampered with in transit, especially cross-origin. Quote the exact http:// resource
reference. On a plain-HTTP page, focus on cross-origin http subresources.'

emit verbose-errors "verbose error disclosure" mittel \
'The pipeline sent malformed input and also fetched an error endpoint. Report if the response
leaks internals: a stack trace (Traceback, "at com.", file paths with line numbers),
framework debug pages, or SQL/driver internals. Quote the proving line. A clean generic
error page is NOT a finding.'

emit graphql-introspection "GraphQL introspection enabled" mittel \
'The pipeline sent an __schema introspection query (GET and POST). Report if the response
returns schema data (contains "__schema" and type names), which exposes the full API surface.
Quote the "__schema" occurrence. Do NOT report if introspection is disabled/errors.'

emit auth-missing "missing authentication on sensitive surface" hoch \
'The endpoint (admin/internal/account/config-like) was fetched WITHOUT credentials. Report if
it returns 200 with sensitive functionality/content (e.g. an admin panel, user management)
instead of redirecting to login or returning 401/403. Quote the proving content line.'

emit idor "insecure direct object reference (BOLA)" hoch \
'The evidence shows the same object endpoint fetched with two different numeric ids (id=1 and
id=2) and NO login/session/cookie/token in either request. Report IDOR when the responses
return an object with someone personal or sensitive data — an owner name, an email, a full
card/account number, an address — and the id alone selects whose object you get. You do NOT
need to know who the caller is: unauthenticated, id-controlled access to personal data IS the
proof. Quote one line showing that data. Identical generic responses with no personal data are
NOT proof.'

emit api-pii-leak "excessive data / PII exposure" mittel \
'Inspect the JSON/body for fields an API should not return to this caller: password hashes,
full card numbers, other users'"'"' emails, internal tokens, secrets. Report the over-exposed
field and quote it. Ordinary public fields are not a finding.'

emit cache-sensitive "sensitive response is cacheable" niedrig \
'For a sensitive endpoint (account/profile/admin/API), report if the response allows caching
of private data: Cache-Control: public / max-age>0 and no no-store/private, or a missing
Cache-Control on clearly private content. Quote the Cache-Control line (or note its absence
with the status line as evidence).'

emit clickjacking "clickjacking (framable sensitive page)" mittel \
'For a sensitive HTML page, report if it can be framed by any site: no X-Frame-Options and no
Content-Security-Policy frame-ancestors directive in the response headers. Quote the status
line / Content-Type as evidence of an HTML response and state that both framing protections
are absent.'

emit csrf "cross-site request forgery" mittel \
'The pipeline sent a state-changing POST with a foreign Origin and no CSRF token. Report if it
succeeded (2xx, action performed) without any anti-CSRF token or Origin/Referer check. Quote
the success status line or confirmation text. Do NOT report if it was rejected (401/403) or a
token was required.'

emit rate-limit "missing rate limiting" niedrig \
'The evidence lists the status lines of 8 rapid requests to a sensitive endpoint (login/auth/
reset). Report missing rate limiting if NONE of them is 429 (Too Many Requests) and none is
otherwise throttled. Quote one of the repeated 200 status lines. Be cautious: this is
low-confidence from 8 requests.'

echo "fertig."
