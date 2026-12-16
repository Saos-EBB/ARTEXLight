#!/usr/bin/env python3
# =============================================================================
# vulnbox.py  –  absichtlich verwundbares Test-Ziel für ARTEXLight (GROUND TRUTH)
# =============================================================================
# EIN kleiner HTTP-Server mit bewusst gepflanzten Schwachstellen, je einer
# (oder mehreren) pro Vuln-Klasse. Dient als messbare Wahrheit für das
# Eval-/Self-Improve-Loop: testlab/ground-truth.json listet, was wo gepflanzt
# ist. NUR an 127.0.0.1 binden. Das ist KEIN echtes System – reines Testlabor.
#
#   python3 testlab/vulnbox.py [port]      # default 8081, nur 127.0.0.1
# =============================================================================
import sys, json, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8081

# ---- gepflanzte Artefakte (müssen in den Evidenzen auftauchen) --------------
LEAK_SERVER = "Apache/2.2.8 (Ubuntu) PHP/5.2.4"          # info-leak
SECRET_KEY  = "AKIAIOSFODNN7EXAMPLE"                      # secrets-in-js
DB_ERROR    = "SQL syntax; MySQL server version for the right syntax near \"'\""  # sqli-error
PASSWD      = "root:x:0:0:root:/root:/bin/bash"           # path-traversal
ENV_BODY    = "DB_PASSWORD=sup3rs3cret\nSTRIPE_SECRET=sk_live_51H8xExample\n"  # backup-files

import base64
def _b(x): return base64.urlsafe_b64encode(x.encode()).decode().rstrip("=")
JWT_NONE = _b('{"alg":"none","typ":"JWT"}') + "." + _b('{"sub":"alice","role":"admin"}') + "."   # jwt-weak
POLLUTED = {}                                              # prototype-pollution (Prozess-Zustand)
PASSWD_FULL = PASSWD + "\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

HTML = "<!doctype html><html><head><title>vulnbox</title></head><body>{}</body></html>"

class H(BaseHTTPRequestHandler):
    server_version = LEAK_SERVER          # info-leak: Banner
    sys_version = ""

    def _send(self, code=200, body="", ctype="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "PHP/5.2.4")     # info-leak
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_message(self, *a):            # still
        pass

    def do_HEAD(self): self.do_GET()
    def do_OPTIONS(self):
        # methods: meldet gefährliche Methoden als erlaubt
        self._send(200, "", extra={"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})
    def do_TRACE(self):
        # methods: TRACE aktiv (Cross-Site Tracing)
        self._send(200, self.requestline, ctype="message/http")
    def do_PUT(self): self._send(201, "created")
    def do_DELETE(self): self._send(200, "deleted")

    def do_POST(self):
        p = urlparse(self.path).path
        if p == "/login":
            # cookies: keine Flags; rate-limit: nie 429; csrf: kein Token nötig
            self._send(200, HTML.format("logged in"),
                       extra={"Set-Cookie": "session=abc123; Path=/"})
        elif p == "/api/register":
            # mass-assignment: übernimmt privilegierte Felder ungefiltert
            n = int(self.headers.get("Content-Length", 0) or 0)
            try: d = json.loads(self.rfile.read(n) or b"{}")
            except Exception: d = {}
            self._send(200, json.dumps(d), ctype="application/json"); return
        elif p == "/api/find":
            # nosql-injection: Operator-Objekt matcht alles
            n = int(self.headers.get("Content-Length", 0) or 0)
            try: d = json.loads(self.rfile.read(n) or b"{}")
            except Exception: d = {}
            v = d.get("user")
            if isinstance(v, dict) and "$ne" in v:
                self._send(200, json.dumps([{"user":"admin"},{"user":"alice"}]), ctype="application/json"); return
            self._send(200, "[]", ctype="application/json"); return
        elif p == "/account/email":
            # csrf: state-change ohne CSRF-Token akzeptiert
            self._send(200, HTML.format("email changed"))
        elif p == "/xml/parse":
            # xxe: externe/interne Entities werden aufgeloest
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(n).decode("utf-8", "replace")
            ents = dict(re.findall(r'<!ENTITY\s+(\w+)\s+"([^"]*)"', body))
            for k, f in re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file://(/[^"]*)"', body):
                ents[k] = PASSWD_FULL if f == "/etc/passwd" else ""
            val = (re.findall(r"<v>(.*?)</v>", body, re.S) or [""])[0]
            for k, v in ents.items(): val = val.replace("&%s;" % k, v)
            self._send(200, "parsed: " + val, ctype="text/plain")
        elif p == "/api/settings":
            # prototype-pollution: __proto__-Schluessel landen im globalen Prototyp
            n = int(self.headers.get("Content-Length", 0) or 0)
            try: d = json.loads(self.rfile.read(n) or b"{}")
            except Exception: d = {}
            for key in ("__proto__",):
                if isinstance(d.get(key), dict): POLLUTED.update(d[key])
            self._send(200, json.dumps({"saved": True}), ctype="application/json")
        else:
            self._send(200, HTML.format("ok"))

    def do_GET(self):
        u = urlparse(self.path); p = u.path; q = parse_qs(u.query)
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")

        # --- CORS-Reflexion + Credentials (headers-cors, kritisch) -----------
        if p == "/api/profile":
            extra = {"Content-Type": "application/json"}
            if origin:
                extra["Access-Control-Allow-Origin"] = origin      # spiegelt!
                extra["Access-Control-Allow-Credentials"] = "true"
            self._send(200, json.dumps({"user": "alice", "role": "admin"}),
                       ctype="application/json", extra=extra); return

        # --- IDOR / api-verbose: fremde Daten, PII (idor, api-verbose) --------
        if p == "/api/order":
            oid = (q.get("id") or ["1"])[0]
            # IDOR: die id allein waehlt, WESSEN Datensatz man bekommt (keine Auth).
            # Unterschiedliche Opfer je id -> echter IDOR-Beleg, nicht nur statische Seite.
            orders = {
                "1": {"order": "1", "owner": "someone-else", "email": "victim1@example.com", "card": "4111111111111111"},
                "2": {"order": "2", "owner": "another-victim", "email": "victim2@example.com", "card": "5500005555555559"},
            }
            self._send(200, json.dumps(orders.get(oid, orders["1"])),
                       ctype="application/json"); return
        if p == "/api/users":
            self._send(200, json.dumps([{"email": "a@x.com", "pwhash": "$2b$10$abcd"}]),
                       ctype="application/json"); return

        # --- open redirect (open-redirect) -----------------------------------
        if p == "/go":
            dest = (q.get("url") or [""])[0]
            self._send(302, "", extra={"Location": dest}); return

        # --- SSTI (ssti): wertet {{a*b}} aus -----------------------------------
        if p == "/greet":
            import re
            nm = (q.get("name") or [""])[0]
            nm = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m.group(1))*int(m.group(2))), nm)
            self._send(200, HTML.format("Hello " + nm)); return

        # --- CRLF-Injection (crlf-injection): Parameter landet ungefiltert im Header
        if p == "/setlang":
            lang = (q.get("lang") or [""])[0]
            hdr = {}
            if "\r\n" in lang or "\n" in lang:
                k, _, v = lang.split("\n", 1)[1].strip().partition(":")
                hdr[k.strip()] = v.strip()
            self._send(200, HTML.format("lang set"), extra=hdr); return

        # --- NoSQL (nosql-injection): Query-Operatoren param[$ne]= --------------
        if p == "/api/find":
            if any(k.startswith("user[$") for k in q):
                self._send(200, json.dumps([{"user":"admin"},{"user":"alice"}]), ctype="application/json"); return
            self._send(200, "[]", ctype="application/json"); return

        # --- JWT (jwt-weak): alg none, Token im Body ------------------------------
        if p == "/api/token":
            self._send(200, json.dumps({"token": JWT_NONE}), ctype="application/json"); return

        # --- Cache Deception (cache-deception): beliebiger Suffix, cachebar -------
        if p.startswith("/profile/") and p.endswith(".css") or p == "/profile":
            self._send(200, HTML.format("profile of alice, email alice@example.com"),
                       extra={"Cache-Control": "public, max-age=600"}); return

        # --- reflected XSS (reflected-xss) ------------------------------------
        if p == "/search":
            term = (q.get("q") or [""])[0]
            self._send(200, HTML.format("Results for " + term)); return   # unescaped

        # --- SQLi error (sqli-error) ------------------------------------------
        if p == "/item":
            iid = (q.get("id") or [""])[0]
            if "'" in iid or '"' in iid:
                self._send(500, HTML.format("Database error: " + DB_ERROR)); return
            self._send(200, HTML.format("item " + iid)); return

        # --- path traversal (path-traversal) ----------------------------------
        if p == "/download":
            f = (q.get("file") or [""])[0]
            if ".." in f or f.startswith("/etc"):
                self._send(200, PASSWD, ctype="text/plain"); return
            self._send(200, "file: " + f); return

        # --- command injection (command-injection) ----------------------------
        if p == "/ping":
            h = (q.get("host") or [""])[0]
            if ";" in h or "|" in h or "`" in h or "$(" in h:
                self._send(200, "PING ok\nuid=0(root) gid=0(root) groups=0(root)",
                           ctype="text/plain"); return
            self._send(200, "PING " + h, ctype="text/plain"); return

        # --- host header reflection (host-header) -----------------------------
        if p == "/reset":
            self._send(200, HTML.format('<a href="http://%s/token">reset</a>' % host)); return

        # --- exposed secrets files (backup-files) -----------------------------
        if p == "/.env":
            self._send(200, ENV_BODY, ctype="text/plain"); return
        if p == "/.git/config":
            self._send(200, "[core]\n\turl = git@github.com:acme/secret.git\n",
                       ctype="text/plain"); return
        if p == "/backup.zip":
            self._send(200, "PK\x03\x04backup", ctype="application/zip"); return

        # --- directory listing (dir-listing) ----------------------------------
        if p == "/files/" or p == "/files":
            self._send(200, "<html><head><title>Index of /files</title></head><body>"
                       "<h1>Index of /files</h1><ul><li><a href='secret.txt'>secret.txt</a>"
                       "</li></ul></body></html>"); return

        # --- secrets in JS (secrets-in-js) ------------------------------------
        if p == "/app.js":
            self._send(200, "var config={apiKey:'%s',region:'us-east-1'};" % SECRET_KEY,
                       ctype="application/javascript"); return

        # --- external script w/o SRI (subresource) + mixed (tls-redirect) ------
        if p == "/dashboard":
            self._send(200, HTML.format(
                "<script src='http://cdn.evil-no-sri.example/x.js'></script>dashboard")); return

        # --- verbose error (error-handling) -----------------------------------
        if p == "/crash":
            self._send(500, HTML.format(
                "Traceback (most recent call last):\n  File \"/srv/app/views.py\", "
                "line 42, in handler\n    raise ValueError('boom')\nValueError: boom")); return

        # --- graphql introspection (graphql) ----------------------------------
        if p == "/graphql":
            self._send(200, json.dumps({"data": {"__schema": {"types": [
                {"name": "User"}, {"name": "Query"}]}}}), ctype="application/json"); return

        # --- admin without auth (auth-missing) --------------------------------
        if p == "/admin":
            self._send(200, HTML.format("<h1>Admin Panel</h1> delete users here")); return

        # --- sensitive page, cacheable, framable (cache-control, clickjacking)-
        if p == "/account":
            self._send(200, HTML.format("balance: 9000 EUR"),
                       extra={"Cache-Control": "public, max-age=3600"}); return

        # --- ssrf: Server holt beliebige URLs (ssrf) ---------------------------
        if p == "/fetch":
            t = (q.get("url") or [""])[0]
            if "169.254.169.254" in t:
                self._send(200, "ami-id\ninstance-id\niam/security-credentials/ec2-role",
                           ctype="text/plain"); return
            if t.startswith("file://"):
                self._send(200, PASSWD_FULL, ctype="text/plain"); return
            self._send(502, "fetch failed: " + t, ctype="text/plain"); return

        # --- ldap-injection (ldap-injection) -------------------------------------
        if p == "/ldap/search":
            u_ = (q.get("user") or [""])[0]
            if ")" in u_:
                self._send(500, "javax.naming.directory.InvalidSearchFilterException: "
                           "Unbalanced parenthesis in (uid=%s)" % u_, ctype="text/plain"); return
            if "*" in u_:
                self._send(200, "uid=alice,ou=people\nuid=bob,ou=people\nuid=admin,ou=people",
                           ctype="text/plain"); return
            self._send(200, "no entries", ctype="text/plain"); return

        # --- csv-injection: Eingabe ungeprueft in CSV-Zelle (csv-injection) -------
        if p == "/export.csv":
            nm = (q.get("name") or [""])[0]
            self._send(200, "name,amount\n%s,10\n" % nm, ctype="text/csv",
                       extra={"Content-Disposition": "attachment; filename=export.csv"}); return

        # --- prototype-pollution: GET zeigt den verschmutzten Zustand ---------------
        if p == "/api/settings":
            d = {"theme": "dark"}; d.update(POLLUTED)
            self._send(200, json.dumps(d), ctype="application/json"); return

        # --- debug-endpoints: offener Spring-Actuator --------------------------------
        if p == "/actuator/env":
            self._send(200, json.dumps({"activeProfiles": ["prod"], "propertySources": [
                {"name": "applicationConfig", "properties": {
                    "spring.datasource.url": {"value": "jdbc:mysql://db/app"},
                    "spring.datasource.password": {"value": "******"}}}]}),
                ctype="application/json"); return

        # --- api-key-in-url: Credential im Query-String (api-key-in-url) -------------
        if p == "/api/data":
            if (q.get("api_key") or [""])[0] == "sk_live_ALX9demo":
                self._send(200, json.dumps({"records": 3, "owner": "acme"}),
                           ctype="application/json"); return
            self._send(401, json.dumps({"error": "invalid api key"}),
                       ctype="application/json"); return

        # --- home / default (keine Security-Header überall -> headers) --------
        self._send(200, HTML.format(
            "<h1>vulnbox</h1><a href='/search?q=x'>search</a> "
            "<a href='/admin'>admin</a> <a href='/account'>account</a> "
            "<a href='/dashboard'>dash</a> <a href='/files/'>files</a> "
            "<a href='/go?url=/x'>go</a> <a href='/item?id=1'>item</a>"))

if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print("vulnbox on http://127.0.0.1:%d  (Ctrl-C zum Stoppen)" % PORT, flush=True)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
