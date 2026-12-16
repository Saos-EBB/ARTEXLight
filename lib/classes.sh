# =============================================================================
# ARTEXLight – lib/classes.sh   Klassen-Registry (Indikator + Probe je Klasse)
# =============================================================================
# EINE Vuln-Klasse = ein Slug + applies_<slug>() + probe_<slug>() hier,
# + prompts/check-<slug>.txt (LLM-Checkliste) + docs/classes/<slug>.md.
# Funktionsnamen nutzen '_' statt '-' (bash); al-chunks/al-probe übersetzen das.
#
# KONTRAKT (beide Funktionen, feste Reihenfolge):
#   applies_<slug> "$url" "$method" "$params"   -> return 0 wenn Kandidat
#   probe_<slug>   "$url" "$method" "$params"   -> Belege nach stdout
# $1=url  $2=method(GET/POST/...)  $3=params(kommagetrennte Query-Param-Namen)
# probe_* schreiben Belege nach stdout (al-probe rahmt/sammelt); NUR via al_curl!
# =============================================================================

AL_ALL_CLASSES="cors sec-headers cookie-flags http-methods info-leak exposed-files dir-listing open-redirect reflected-xss sqli-error path-traversal command-injection host-header secrets-in-js missing-sri mixed-content verbose-errors graphql-introspection auth-missing idor api-pii-leak cache-sensitive clickjacking csrf rate-limit"

_hasp(){ printf '%s' "$1" | grep -qiE "$2"; }          # $1=params $2=regex
_url(){  printf '%s' "$1" | grep -qiE "$2"; }          # $1=url    $2=regex
_html(){ ! printf '%s' "$1" | grep -qiE '\.(js|json|css|png|jpg|svg|zip|ico|woff2?)$'; }
_base(){ printf '%s://%s' "${AL_TARGET%%://*}" "$(al_host_of "$AL_TARGET")"; }
# Canary dekodiert = ALXr3fl<b>x9</b> ; URL-kodiert gesendet (sonst curl-Fehler)
XSS_CANARY='ALXr3fl%3Cb%3Ex9%3C%2Fb%3E'

# ------- cors : Cross-Origin-Resource-Sharing-Fehlkonfiguration --------------
applies_cors(){ _url "$1" '/api|/graphql|/gql'; }
probe_cors(){ echo "## normal"; al_curl GET "$1"; echo "## fremder Origin"; al_curl GET "$1" -H "Origin: https://evil.example"; }

# ------- sec-headers : fehlende/schwache Security-Response-Header -------------
applies_sec_headers(){ _url "$1" '(/$|/admin|/account|/dashboard|/login|/profile|/settings)'; }
probe_sec_headers(){ al_curl "${2:-GET}" "$1"; }

# ------- cookie-flags : Set-Cookie ohne HttpOnly/Secure/SameSite -------------
applies_cookie_flags(){ [ "${2:-GET}" = POST ] || _url "$1" '(login|signin|auth|session|account)'; }
probe_cookie_flags(){ al_curl "${2:-GET}" "$1"; }

# ------- http-methods : gefährliche Methoden aktiv (TRACE/PUT/DELETE) --------
applies_http_methods(){ _url "$1" '/$'; }
probe_http_methods(){ echo "## OPTIONS"; al_curl OPTIONS "$1"; echo "## TRACE"; al_curl TRACE "$1"; }

# ------- info-leak : Server-/Framework-Banner, Versionen ---------------------
applies_info_leak(){ _url "$1" '/$'; }
probe_info_leak(){ al_curl GET "$1"; }

# ------- exposed-files : erreichbare .env/.git/Backups -----------------------
applies_exposed_files(){ _url "$1" '/$'; }
probe_exposed_files(){ local b p; b="$(_base)"
  for p in /.env /.git/config /.git/HEAD /backup.zip /config.php.bak /.DS_Store /server-status /.aws/credentials; do
    echo "## $p"; al_curl GET "$b$p"; done; }

# ------- dir-listing : offene Verzeichnisauflistung --------------------------
applies_dir_listing(){ _url "$1" '(/$|/files|/uploads|/static|/assets|/images|/backup)'; }
probe_dir_listing(){ al_curl GET "$1"; }

# ------- open-redirect : ungeprüfte Weiterleitungsziele ----------------------
applies_open_redirect(){ _hasp "$3" '(url|redirect|next|return|dest|to|target|continue|goto)' || _url "$1" '(redirect|/go|/out|/link)'; }
probe_open_redirect(){ echo "## evil Ziel"; al_curl GET "$(al_payload_url "$1" 'https://evil.example/pwn')"; }

# ------- reflected-xss : ungefilterte Reflexion von Eingaben -----------------
applies_reflected_xss(){ [ -n "$3" ]; }
probe_reflected_xss(){ echo "## canary $XSS_CANARY"; al_curl GET "$(al_payload_url "$1" "$XSS_CANARY")"; }

# ------- sqli-error : fehlerbasierte SQL-Injection ---------------------------
applies_sqli_error(){ [ -n "$3" ]; }
probe_sqli_error(){ echo "## single quote"; al_curl GET "$(al_payload_url "$1" "%27")"; echo "## double quote"; al_curl GET "$(al_payload_url "$1" "%22")"; }

# ------- path-traversal : Datei-Parameter erlaubt ../ ------------------------
applies_path_traversal(){ _hasp "$3" '(file|path|doc|download|page|template|include|load|read|name)' || _url "$1" '(download|/file|/doc|/static)'; }
probe_path_traversal(){ echo "## ../etc/passwd"; al_curl GET "$(al_payload_url "$1" '../../../../etc/passwd')"; }

# ------- command-injection : Shell-Metazeichen in Parametern -----------------
applies_command_injection(){ _hasp "$3" '(host|cmd|ping|ip|domain|exec|run|target|addr)' || _url "$1" '(ping|exec|/run|/cmd)'; }
probe_command_injection(){ echo "## ; id"; al_curl GET "$(al_payload_url "$1" 'localhost;id')"; }

# ------- host-header : Host-Header-Injection (Reset-Poisoning) ---------------
applies_host_header(){ _url "$1" '(reset|forgot|password|/link|/token|/verify)'; }
probe_host_header(){ echo "## fremder Host"; al_curl GET "$1" -H "Host: evil.example"; }

# ------- secrets-in-js : Schlüssel/Token in ausgeliefertem JS ----------------
applies_secrets_in_js(){ _url "$1" '\.js($|\?)'; }
probe_secrets_in_js(){ al_curl GET "$1"; }

# ------- missing-sri : externe Skripte ohne Subresource-Integrity ------------
applies_missing_sri(){ _html "$1" && _url "$1" '(/$|dashboard|account|admin|app|index)'; }
probe_missing_sri(){ al_curl GET "$1"; }

# ------- mixed-content : Seite bindet Cross-Origin-http-Ressourcen ----------
applies_mixed_content(){ _html "$1" && _url "$1" '(/$|dashboard|account|admin|app|index)'; }
probe_mixed_content(){ al_curl GET "$1"; }

# ------- verbose-errors : Stacktraces/Interna bei Fehlern --------------------
applies_verbose_errors(){ [ -n "$3" ] || _url "$1" '(crash|error|/debug)'; }
probe_verbose_errors(){ echo "## malformed input"; al_curl GET "$(al_payload_url "$1" "%27%22%3C%3E%7B%7B7%2a7%7D%7D")"
  echo "## /crash"; al_curl GET "$(_base)/crash"; }

# ------- graphql-introspection : Introspection offen -------------------------
applies_graphql_introspection(){ _url "$1" '(graphql|/gql|/api/graph)'; }
probe_graphql_introspection(){
  echo "## GET introspection"; al_curl GET "$(al_payload_url "$1" 'query%7B__schema%7Btypes%7Bname%7D%7D%7D')"
  echo "## POST introspection"; al_curl POST "$1" -H 'Content-Type: application/json' --data '{"query":"query{__schema{types{name}}}"}'; }

# ------- auth-missing : sensible Fläche ohne Authentisierung ------------------
applies_auth_missing(){ _url "$1" '(admin|internal|debug|actuator|manage|/console|dashboard|/account|/users|/config)'; }
probe_auth_missing(){ echo "## ohne Credentials"; al_curl GET "$1"; }

# ------- idor : unautorisierter Objektzugriff über IDs -----------------------
applies_idor(){ _hasp "$3" '(^|,)(id|uuid|user|account|order|nr|num|pid|oid|key)($|,)'; }
probe_idor(){ echo "## id=1"; al_curl GET "$(al_payload_url "$1" '1')"; echo "## id=2 (fremd)"; al_curl GET "$(al_payload_url "$1" '2')"; }

# ------- api-pii-leak : API gibt übermäßig PII/Geheimnisse zurück ------------
applies_api_pii_leak(){ _url "$1" '(/api|/users|/profile|/export|/account|/orders?)'; }
probe_api_pii_leak(){ al_curl GET "$1"; }

# ------- cache-sensitive : sensible Antwort cachebar -------------------------
applies_cache_sensitive(){ _url "$1" '(account|profile|admin|dashboard|settings|/api)'; }
probe_cache_sensitive(){ al_curl GET "$1"; }

# ------- clickjacking : Seite rahmbar (kein XFO/frame-ancestors) -------------
applies_clickjacking(){ _html "$1" && _url "$1" '(/$|account|admin|dashboard|login|settings|profile)'; }
probe_clickjacking(){ al_curl GET "$1"; }

# ------- csrf : zustandsändernder POST ohne Token/Origin-Prüfung -------------
applies_csrf(){ [ "${2:-GET}" = POST ]; }
probe_csrf(){ echo "## POST ohne CSRF-Token / fremder Origin"; al_curl POST "$1" -H "Origin: https://evil.example" --data 'x=1'; }

# ------- rate-limit : keine Drosselung sensibler Endpunkte -------------------
applies_rate_limit(){ _url "$1" '(login|signin|auth|reset|password|/token|/otp)' || [ "${2:-GET}" = POST ]; }
probe_rate_limit(){ local i; echo "## 8 schnelle Requests – Status je Antwort:"
  for i in $(seq 8); do al_curl "${2:-GET}" "$1" --data 'x=1' 2>/dev/null | grep -m1 -E '^HTTP/'; done; }

# ------- mined: zusätzliche Klassen (abgegrenzt in eigener Datei) --------------
source "$(dirname "${BASH_SOURCE[0]}")/classes-mined.sh"
AL_ALL_CLASSES="$AL_ALL_CLASSES ssti crlf-injection nosql-injection mass-assignment jwt-weak cache-deception"

# ------- mined2: weitere Klassen (eigene Datei) --------------------------------
source "$(dirname "${BASH_SOURCE[0]}")/classes-mined2.sh"
AL_ALL_CLASSES="$AL_ALL_CLASSES ssrf xxe ldap-injection csv-injection prototype-pollution debug-endpoints api-key-in-url"
