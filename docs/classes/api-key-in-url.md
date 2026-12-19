# api-key-in-url — Zugangsdaten im Query-String

**Was es ist**: API-Schlüssel oder Tokens stehen in der URL. URLs landen in Server-Logs, Proxy-Logs, im Browserverlauf und im Referer-Header. Der Schlüssel ist damit faktisch an viele Stellen verteilt.

**Wie ARTEXLight testet**: Greift bei Parametern wie `api_key`, `apikey`, `access_token`, `token`, `secret` oder `sig`. Die Probe ruft die URL wie gefunden und einmal ohne Query auf.

**Was als Fund zählt**: Der Request mit dem Credential in der URL wird akzeptiert, der ohne abgelehnt oder anders beantwortet.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/api/data`, Signatur `api_key=sk_live_ALX9demo`.

**Härtung**:
- Credentials nur im Header (`Authorization`) annehmen.
- Bereits geloggte Schlüssel rotieren.
