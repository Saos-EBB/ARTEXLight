# Vuln-Klassen von ARTEXLight

ARTEXLight prüft eine Webanwendung per Black-Box mit 25 Vuln-Klassen; jede besteht aus einer Probe in `lib/classes.sh`, einer LLM-Checkliste in `prompts/` und einer gepflanzten Lücke im Testlabor. Die Tabelle nennt je Klasse die Default-Schwere und den Pfad der `testlab/vulnbox.py`, an dem die Lücke liegt; Details stehen in der jeweiligen `<slug>.md`.

| Slug | Titel | Schwere | vulnbox-Pfad |
|---|---|---|---|
| `cors` | CORS-Fehlkonfiguration | hoch | `/api/profile` |
| `sec-headers` | Fehlende oder schwache Security-Header | niedrig | `/` |
| `cookie-flags` | Unsichere Cookie-Flags | mittel | `/login` |
| `http-methods` | Gefährliche HTTP-Methoden aktiv | mittel | `/` |
| `info-leak` | Informationen in Server-Bannern | niedrig | `/` |
| `exposed-files` | Erreichbare sensible Dateien | hoch | `/` |
| `dir-listing` | Offene Verzeichnisauflistung | mittel | `/files/` |
| `open-redirect` | Offene Weiterleitung | mittel | `/go` |
| `reflected-xss` | Reflektiertes Cross-Site-Scripting | hoch | `/search` |
| `sqli-error` | Fehlerbasierte SQL-Injection | hoch | `/item` |
| `path-traversal` | Path Traversal / Local File Inclusion | hoch | `/download` |
| `command-injection` | OS-Command-Injection | kritisch | `/ping` |
| `host-header` | Host-Header-Injection | mittel | `/reset` |
| `secrets-in-js` | Geheimnisse in ausgeliefertem JavaScript | hoch | `/app.js` |
| `missing-sri` | Fehlende Subresource-Integrity | niedrig | `/dashboard` |
| `mixed-content` | Gemischte/unsichere Subressourcen | niedrig | `/dashboard` |
| `verbose-errors` | Ausführliche Fehlermeldungen | mittel | `/crash` |
| `graphql-introspection` | Offene GraphQL-Introspection | mittel | `/graphql` |
| `auth-missing` | Fehlende Authentisierung | hoch | `/admin` |
| `idor` | Unsichere direkte Objektreferenz (BOLA) | hoch | `/api/order` |
| `api-pii-leak` | Übermäßige Datenfreigabe / PII-Leak | mittel | `/api/users` |
| `cache-sensitive` | Cachebare sensible Antworten | niedrig | `/account` |
| `clickjacking` | Clickjacking (rahmbare sensible Seite) | mittel | `/account` |
| `csrf` | Cross-Site-Request-Forgery | mittel | `/account/email` |
| `rate-limit` | Fehlende Ratenbegrenzung | niedrig | `/login` |

<!-- mined: web-vulns-extra -->
| `ssti` | Server-Side Template Injection | hoch | `/greet` |
| `crlf-injection` | CRLF-/Header-Injection | hoch | `/setlang` |
| `nosql-injection` | NoSQL-Injection | hoch | `/api/find` |
| `mass-assignment` | Mass Assignment (privilegierte Felder) | hoch | `/api/register` |
| `jwt-weak` | Schwaches JWT (alg=none) | kritisch | `/api/token` |
| `cache-deception` | Web Cache Deception | hoch | `/profile` |
<!-- mined: web-vulns-extra2 -->
| `ssrf` | Server-Side Request Forgery | hoch | `/fetch` |
| `xxe` | XML External Entity Injection | hoch | `/xml/parse` |
| `ldap-injection` | LDAP-Injection | hoch | `/ldap/search` |
| `csv-injection` | CSV-/Formel-Injection | niedrig | `/export.csv` |
| `prototype-pollution` | Server-seitige Prototype Pollution | mittel | `/api/settings` |
| `debug-endpoints` | Offene Debug-/Management-Endpunkte | hoch | `/actuator/env` |
| `api-key-in-url` | Zugangsdaten im Query-String | mittel | `/api/data` |
