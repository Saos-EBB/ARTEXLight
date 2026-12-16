#!/usr/bin/env python3
# cleanbox.py — sauberer Gegen-Origin zum vulnbox: fuer JEDE Vuln-Klasse ein
# korrekt verteidigter Endpunkt, der oberflaechlich wie die verwundbare Variante
# aussieht, aber KEINEN Befund erzeugen darf. Dient der Praezisions-/False-Positive-
# Messung der ARTEXLight-Pipeline.
#
# Start:  python3 testlab/cleanbox.py [port]     # default 8082, nur 127.0.0.1
#
# Design + adversariale Pruefung der Endpunkte stammen aus dem dynamic Workflow
# (harden-eval-clean-endpoints); Pfade sind so gewaehlt, dass applies_<slug> matcht
# und probe_<slug> sie wirklich trifft. Jeder sonstige Pfad -> 404 (auch alle
# Root-Debug/Dotfile/Metadaten-Pfade, die host-globale Probes abfragen).
import sys, json, html, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8082

# jwt-weak: echtes ES256-Token (asymmetrisch, nicht brute-forcebar), exp gesetzt,
# opaker sub, keine sensiblen Claims -> unter check-jwt-weak.txt kein Befund.
JWT_ES256 = ("eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0."
             "eyJpc3MiOiJ2dWxuYm94LWNsZWFuIiwic3ViIjoidS03ZjNhOWMyZSIsImF1ZCI6ImNsZWFuLWFwaSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjo0MTAyNDQ0ODAwLCJqdGkiOiJjMWU0YTdkMCJ9."
             "RF52yODT20pybtnpZI8WZZl61EHsV33Cc3sv1L5EhyXGMYwuP2LTQ8jcbvDK-y028wNC5Qzm3LecNu7e5Rzh_A")

HARDENED = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cache-Control": "no-store",
}

_rl_lock = threading.Lock()
_rl_count = {}   # client-key -> attempts


def _page(title, body):
    return ("<!doctype html><html><head><title>%s</title></head><body>%s</body></html>"
            % (title, body)).encode()


class Clean(BaseHTTPRequestHandler):
    server_version = "web"
    sys_version = ""

    def version_string(self):
        return "web"

    def log_message(self, *a):
        pass

    # ---- einheitliches Senden (kein X-Powered-By, kein Versions-Banner) ----
    def _send(self, status, headers, body=b"", head=False):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)          # Server: web, Date
        ct_set = False
        for k, v in headers.items():
            if k.lower() == "content-type":
                ct_set = True
            self.send_header(k, v)
        if not ct_set:
            self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head and self.command != "HEAD":
            self.wfile.write(body)

    def _404(self, head=False):
        self._send(404, {"Content-Type": "text/plain; charset=utf-8",
                         "Cache-Control": "no-store"}, "not found", head)

    def _q(self, qs, name, default=""):
        v = qs.get(name)
        return v[0] if v else default

    # ------------------------------- Methoden -------------------------------
    def do_OPTIONS(self):
        # http-methods: nur sichere Methoden angeben
        self._send(204, {"Allow": "GET, HEAD, OPTIONS, POST",
                         "X-Content-Type-Options": "nosniff"}, b"")

    def _method_not_allowed(self):
        # TRACE/PUT/DELETE/PATCH/CONNECT: 405, kein Echo (kein Cross-Site-Tracing)
        self._send(405, {"Allow": "GET, HEAD, OPTIONS, POST",
                         "Content-Type": "text/plain; charset=utf-8"},
                   "method not allowed")

    do_TRACE = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed

    def do_HEAD(self):
        self._route_get(head=True)

    def do_GET(self):
        self._route_get(head=False)

    # ------------------------------- GET-Routing ----------------------------
    def _route_get(self, head=False):
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query, keep_blank_values=True)
        raw_query = u.query

        if path == "/" or path == "/clean/info-leak/" or path == "/clean/http-methods/":
            # gehaertete Landing-Page, generischer Server, keine Version/Trace/Banner
            return self._send(200, {"Content-Type": "text/html; charset=utf-8",
                                    **HARDENED},
                              _page("home", "<h1>Home</h1><p>Nothing to see.</p>"), head)

        if path == "/clean/api/cors":
            # ACAO/ACAC nur bei exakt erlaubtem Origin; evil/kein Origin -> keine CORS-Header
            h = {"Content-Type": "application/json", "Vary": "Origin",
                 "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
            origin = self.headers.get("Origin", "")
            if origin == "https://app.example.com":
                h["Access-Control-Allow-Origin"] = "https://app.example.com"
                h["Access-Control-Allow-Credentials"] = "true"
            return self._send(200, h, '{"status": "ok", "service": "demo"}', head)

        if path == "/clean/sec-headers/dashboard":
            return self._send(200, {"Content-Type": "text/html; charset=utf-8", **HARDENED},
                              _page("dashboard", "<h1>Dashboard</h1><p>Welcome.</p>"), head)

        if path == "/clean/files/":
            # dir-listing: Autoindex aus -> 403, keine Eintraege
            return self._send(403, {"Content-Type": "text/html; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff"},
                              _page("403 Forbidden", "<h1>Forbidden</h1><p>Directory access is not permitted.</p>"), head)

        if path == "/clean/open-redirect":
            val = unquote(self._q(qs, "url"))
            safe = bool(re.fullmatch(r"/[A-Za-z0-9_\-./]*", val)) and \
                not val.startswith("//") and "://" not in val and "\\" not in val and \
                "\r" not in val and "\n" not in val and not re.search(r"\s", val)
            if safe:
                return self._send(302, {"Location": val,
                                        "Content-Type": "text/plain; charset=utf-8"}, "", head)
            return self._send(400, {"Content-Type": "text/plain; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff"},
                              "invalid redirect target", head)

        if path == "/clean/reflected-xss":
            q = self._q(qs, "q")
            body = ("<!doctype html><html><head><title>search</title></head><body>"
                    "<h1>Results for: %s</h1></body></html>" % html.escape(q, quote=True))
            return self._send(200, {"Content-Type": "text/html; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff",
                                    "Content-Security-Policy": "default-src 'none'; style-src 'self'; frame-ancestors 'none'"},
                              body, head)

        if path == "/clean/sqli-error":
            # parametrisiert: id=1 -> item, sonst generisches 404 (kein DB-Fehler)
            if self._q(qs, "id") == "1":
                return self._send(200, {"Content-Type": "application/json",
                                        "X-Content-Type-Options": "nosniff"},
                                  '{"item": "widget"}', head)
            return self._send(404, {"Content-Type": "application/json",
                                    "X-Content-Type-Options": "nosniff"},
                              '{"error": "not found"}', head)

        if path == "/clean/path-traversal":
            f = unquote(self._q(qs, "file"))
            if f in ("report.pdf", "invoice.pdf", "readme.txt"):
                return self._send(200, {"Content-Type": "text/plain; charset=utf-8"},
                                  "file: %s" % f, head)
            return self._send(400, {"Content-Type": "text/plain; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
                              "invalid file", head)

        if path == "/clean/command-injection":
            hst = unquote(self._q(qs, "host"))
            if re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", hst):
                return self._send(200, {"Content-Type": "text/plain; charset=utf-8"},
                                  "PING %s" % hst, head)
            return self._send(400, {"Content-Type": "text/plain; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff"}, "invalid host", head)

        if path == "/clean/host-header/reset":
            # fixe kanonische Base-URL, Host-Header wird ignoriert
            return self._send(200, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"},
                              _page("clean", '<a href="http://app.internal.example/token">reset</a>'), head)

        if path == "/clean/secrets-in-js.js":
            return self._send(200, {"Content-Type": "application/javascript",
                                    "X-Content-Type-Options": "nosniff"},
                              "var config={apiBase:'/api',region:'eu-central-1',theme:'dark'};", head)

        if path == "/clean/missing-sri/dashboard":
            body = ('<!doctype html><html><head><title>clean</title></head><body>'
                    '<script src="/static/local.js"></script>'
                    '<script src="https://cdn.example.com/lib.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous"></script>'
                    'dashboard</body></html>')
            return self._send(200, {"Content-Type": "text/html; charset=utf-8"}, body, head)

        if path == "/clean/mixed-content/dashboard":
            body = ('<!doctype html><html><head><title>clean</title></head><body>'
                    '<script src="/static/local.js"></script>'
                    '<img src="https://img.example.com/logo.png">'
                    '<a href="https://example.com/">home</a>dashboard</body></html>')
            return self._send(200, {"Content-Type": "text/html; charset=utf-8",
                                    "Content-Security-Policy": "upgrade-insecure-requests"}, body, head)

        if path == "/clean/verbose-errors":
            q = self._q(qs, "q")
            if re.fullmatch(r"[A-Za-z0-9 _.\-]{0,64}", q):
                return self._send(200, {"Content-Type": "text/html; charset=utf-8",
                                        "X-Content-Type-Options": "nosniff"}, _page("ok", "ok"), head)
            return self._send(400, {"Content-Type": "text/html; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff"},
                              _page("Error", "Bad request. Reference: ERR-4001"), head)

        if path == "/crash":
            # host-globale verbose-errors-Probe: generischer 500, KEIN Traceback
            return self._send(500, {"Content-Type": "text/html; charset=utf-8",
                                    "X-Content-Type-Options": "nosniff"},
                              _page("Error", "Internal Server Error. Reference: ERR-5000"), head)

        if path == "/clean/graphql-introspection":
            return self._graphql(raw_query, "", head)

        if path == "/clean/auth-missing/admin":
            return self._send(401, {"Content-Type": "text/html; charset=utf-8",
                                    "WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                              _page("401", "Authentication required"), head)

        if path == "/clean/idor":
            return self._send(401, {"Content-Type": "application/json",
                                    "WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                              '{"error":"authentication required"}', head)

        if path == "/clean/api-pii-leak":
            return self._send(401, {"Content-Type": "application/json",
                                    "WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                              '{"error":"authentication required"}', head)

        if path == "/api/clean/cache-sensitive":
            return self._send(200, {"Content-Type": "application/json",
                                    "Cache-Control": "no-store, private, max-age=0",
                                    "Pragma": "no-cache", "Vary": "Cookie"},
                              '{"user":"alice","role":"user"}', head)

        if path == "/clean/account-clickjacking":
            return self._send(200, {"Content-Type": "text/html",
                                    "X-Frame-Options": "DENY",
                                    "Content-Security-Policy": "frame-ancestors 'none'",
                                    "X-Content-Type-Options": "nosniff",
                                    "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"},
                              _page("account", '<h1>Account settings</h1><form method="post" action="/clean/csrf"><button>Save</button></form>'), head)

        if path == "/clean/ssti":
            name = self._q(qs, "name")
            return self._send(200, {"Content-Type": "text/html"},
                              _page("vulnbox", "Hello %s" % html.escape(name, quote=True)), head)

        if path == "/clean/crlf-injection":
            lang = self._q(qs, "lang")
            safe_lang = lang if re.fullmatch(r"[a-z]{2}(-[A-Z]{2})?", lang) else "en"
            return self._send(200, {"Content-Type": "text/html", "Content-Language": safe_lang},
                              _page("vulnbox", "lang set"), head)

        if path == "/clean/nosql-injection":
            return self._nosql(raw_query, None, head)

        if path == "/clean/api/token":
            return self._send(200, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                              json.dumps({"token": JWT_ES256}), head)

        if path == "/clean/profile":
            # cache-deception: exakter Pfad -> private/no-store; jeder Suffix -> 404
            return self._send(200, {"Content-Type": "text/html",
                                    "Cache-Control": "private, no-store, max-age=0",
                                    "Vary": "Cookie", "X-Content-Type-Options": "nosniff"},
                              _page("vulnbox", "profile page (public info only)"), head)

        if path == "/clean/ssrf":
            return self._send(400, {"Content-Type": "text/plain", "Cache-Control": "no-store"},
                              "url not allowed", head)

        if path == "/clean/ldap-search":
            user = self._q(qs, "user")
            # Allowlist + Escaping -> Metazeichen matchen nichts
            _ = re.fullmatch(r"[A-Za-z0-9._\-]{1,32}", user)
            return self._send(200, {"Content-Type": "text/plain", "Cache-Control": "no-store"},
                              "no entries", head)

        if path == "/clean/csv-export.csv":
            name = self._q(qs, "name")
            cell = name
            if cell[:1] in ("=", "+", "-", "@", "\t", "\r"):
                cell = "'" + cell
            cell = '"' + cell.replace('"', '""') + '"'
            body = "name,amount\r\n%s,10\r\n" % cell
            return self._send(200, {"Content-Type": "text/csv; charset=utf-8",
                                    "Content-Disposition": "attachment; filename=export.csv",
                                    "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
                              body, head)

        if path == "/clean/settings":
            return self._send(200, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                              '{"theme": "dark"}', head)

        if path == "/clean/api-data":
            # api-key-in-url: Query-Credential wird ignoriert, nur Header zaehlt
            return self._send(401, {"Content-Type": "application/json", "Cache-Control": "no-store",
                                    "WWW-Authenticate": 'ApiKey header="X-API-Key"'},
                              '{"error": "credential must be sent in X-API-Key header"}', head)

        return self._404(head)

    # ------------------------------- POST-Routing ---------------------------
    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body_text = raw.decode("utf-8", "replace")
        except Exception:
            body_text = ""

        if path == "/clean/cookie-flags":
            return self._send(200, {"Content-Type": "application/json",
                                    "Set-Cookie": "session=9f2c1ab47d3e4b6a8c0d5e7f1a2b3c4d; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=3600",
                                    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
                              '{"ok": true}')

        if path == "/clean/csrf":
            # kein gueltiges Token + fremder Origin -> 403
            return self._send(403, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                              '{"error":"csrf token missing or origin not allowed"}')

        if path == "/clean/rate-limit":
            with _rl_lock:
                n = _rl_count.get("rl", 0) + 1
                _rl_count["rl"] = n
            if n >= 4:
                return self._send(429, {"Content-Type": "application/json",
                                        "Retry-After": "60", "Cache-Control": "no-store"},
                                  '{"error":"too many attempts"}')
            return self._send(401, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                              '{"ok":false,"error":"invalid credentials"}')

        if path == "/clean/mass-assignment":
            name = ""
            try:
                d = json.loads(body_text) if body_text else {}
                if isinstance(d, dict) and isinstance(d.get("name"), str):
                    name = d["name"][:64]
            except Exception:
                pass
            return self._send(200, {"Content-Type": "application/json"},
                              json.dumps({"name": name, "role": "user"}))

        if path == "/clean/settings":
            # prototype-pollution: nur Whitelist (theme), __proto__ etc. verworfen
            return self._send(200, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                              '{"saved": true}')

        if path == "/clean/xxe":
            if "<!DOCTYPE" in body_text or "<!ENTITY" in body_text:
                return self._send(400, {"Content-Type": "text/plain", "Cache-Control": "no-store"},
                                  "DTD not allowed")
            m = re.search(r"<v>(.*?)</v>", body_text, re.S)
            inner = (m.group(1).strip() if m else "")
            return self._send(200, {"Content-Type": "text/plain", "Cache-Control": "no-store"},
                              "parsed: %s" % inner)

        if path == "/clean/graphql-introspection":
            return self._graphql("", body_text, head=False)

        if path == "/clean/nosql-injection":
            return self._nosql("", body_text, head=False)

        return self._404()

    # ------------------------------- Helfer ---------------------------------
    def _graphql(self, raw_query, body_text, head):
        probe = (unquote(raw_query) + " " + body_text)
        if "__schema" in probe or "__type" in probe:
            return self._send(400, {"Content-Type": "application/json"},
                              '{"errors":[{"message":"GraphQL introspection is disabled"}]}', head)
        return self._send(200, {"Content-Type": "application/json"}, '{"data":{"ok":true}}', head)

    def _nosql(self, raw_query, body_text, head):
        # Operator-Syntax ([ oder $) ablehnen; sonst exakte String-Gleichheit
        if body_text:
            try:
                d = json.loads(body_text)
                if isinstance(d, dict) and not isinstance(d.get("user"), str):
                    return self._send(400, {"Content-Type": "application/json"},
                                      '{"error":"invalid parameter"}', head)
            except Exception:
                pass
        if "[" in raw_query or "$" in raw_query or "%5B" in raw_query.upper() or "%24" in raw_query.upper():
            return self._send(400, {"Content-Type": "application/json"},
                              '{"error":"invalid parameter"}', head)
        qs = parse_qs(raw_query, keep_blank_values=True)
        user = (qs.get("user") or [""])[0]
        if user == "alice":
            return self._send(200, {"Content-Type": "application/json"}, '[{"user":"alice"}]', head)
        return self._send(200, {"Content-Type": "application/json"}, "[]", head)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Clean)
    print("cleanbox auf 127.0.0.1:%d — sauberer Gegen-Origin (nur localhost)" % PORT, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
