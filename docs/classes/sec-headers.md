# sec-headers — Fehlende oder schwache Security-Header

**Was es ist**: Moderne Browser bieten Schutzmechanismen (CSP, nosniff, HSTS, Referrer-Policy, Permissions-Policy), die der Server per Antwortheader einschalten muss. Fehlen sie, fällt die Verteidigungstiefe weg: XSS lässt sich leichter ausnutzen, MIME-Sniffing und Downgrade-Angriffe werden möglich. Für sich allein ist das selten kritisch, verschärft aber andere Lücken.

**Wie ARTEXLight testet**: Wird für Pfade ausgelöst, die auf `/` enden oder `/admin`, `/account`, `/dashboard`, `/login`, `/profile`, `/settings` enthalten. Die Probe schickt einen einzigen Request mit der übergebenen Methode (Standard GET) und erfasst Statuszeile und alle Antwortheader.

**Was als Fund zählt**: Das LLM prüft die Header auf CSP, `X-Content-Type-Options: nosniff`, HSTS (nur auf HTTPS sinnvoll), Referrer-Policy und Permissions-Policy. Gemeldet wird nur, was für genau diese Antwort relevant ist (z. B. keine CSP-Forderung an eine reine JSON-API). Beleg ist die Statuszeile oder ein vorhandener Header plus die Benennung des fehlenden Headers.

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/`, Signatur keine Signatur im Beleg (`probe_gradable=false`): erkennbar nur an der Abwesenheit von CSP, X-Frame-Options, X-Content-Type-Options und HSTS auf `/`.. Die Startseite `/` (und alle Antworten) kommen ohne jeden Security-Header; `_send` setzt nur Content-Type, Content-Length und `X-Powered-By`.

**Härtung**:
- Standard-Header zentral im Webserver oder Reverse Proxy setzen (CSP, nosniff, HSTS, Referrer-Policy).
- CSP zunächst im Report-Only-Modus einführen und dann verschärfen.
