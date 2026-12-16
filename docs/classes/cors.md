# cors — CORS-Fehlkonfiguration

**Was es ist**: Der Server erlaubt per Cross-Origin-Resource-Sharing fremden Webseiten, seine Antworten im Browser eines Opfers zu lesen. Spiegelt er einfach den mitgeschickten Origin zurück (oder sendet `*`), kann eine Angreiferseite mit den Cookies des Opfers Daten abgreifen. Zusammen mit `Access-Control-Allow-Credentials: true` ist das ein vollständiger Cross-Origin-Datenabfluss.

**Wie ARTEXLight testet**: Wird nur für URLs mit `/api`, `/graphql` oder `/gql` ausgelöst. Die Probe schickt zwei GET-Requests auf dieselbe URL: erst normal (`## normal`), dann mit dem Header `Origin: https://evil.example` (`## fremder Origin`). Verglichen werden die CORS-Antwortheader beider Antworten.

**Was als Fund zählt**: `Access-Control-Allow-Origin` spiegelt `https://evil.example` (oder ist `*`) und der Endpunkt liefert Daten. Kritisch, wenn zusätzlich `Access-Control-Allow-Credentials: true` gesetzt ist. Fehlt der ACAO-Header ganz, gibt es keinen Fund.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/api/profile`, Signatur `Access-Control-Allow-Origin: https://evil.example`. Die Route `/api/profile` antwortet mit JSON (`user: alice, role: admin`) und setzt bei jedem vorhandenen Origin-Header `Access-Control-Allow-Origin: <Origin>` plus `Access-Control-Allow-Credentials: true`.

**Härtung**:
- Erlaubte Origins in einer festen Allowlist führen und nie ungeprüft spiegeln.
- `Access-Control-Allow-Credentials` nur für vertrauenswürdige Origins setzen; kein `*` bei sensiblen Daten.
