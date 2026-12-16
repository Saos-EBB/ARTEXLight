# clickjacking — Clickjacking (rahmbare sensible Seite)

**Was es ist**: Kann eine sensible Seite von fremden Seiten in einen Frame eingebettet werden, lassen sich Nutzer mit einer unsichtbaren Überlagerung zu Klicks auf ihr eigenes Konto verleiten (z. B. Bestätigen einer Aktion). Der Schutz dagegen sind Antwortheader, die das Rahmen verbieten.

**Wie ARTEXLight testet**: Wird nur für HTML-nahe URLs (nicht `.js`, `.json`, `.css`, Bilder usw.) ausgelöst, die auf `/` enden oder `account`, `admin`, `dashboard`, `login`, `settings`, `profile` enthalten. Die Probe schickt einen einzigen GET und erfasst die Antwortheader.

**Was als Fund zählt**: Eine HTML-Antwort ohne `X-Frame-Options` und ohne `Content-Security-Policy` mit `frame-ancestors`. Zitiert werden Statuszeile/Content-Type als Beleg für HTML, dazu die Feststellung, dass beide Schutzmechanismen fehlen.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/account`, Signatur keine Signatur im Beleg (`probe_gradable=false`): nur an fehlendem `X-Frame-Options` bzw. `frame-ancestors` erkennbar.. `/account` kommt ohne X-Frame-Options und ohne frame-ancestors-Direktive zurück.

**Härtung**:
- `Content-Security-Policy: frame-ancestors 'none'` (oder 'self') setzen.
- Zusätzlich `X-Frame-Options: DENY`/`SAMEORIGIN` für ältere Browser.
