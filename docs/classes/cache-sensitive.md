# cache-sensitive — Cachebare sensible Antworten

**Was es ist**: Erlaubt eine Antwort mit privaten Daten das Caching (öffentlich oder lange `max-age`), können Browser-, Proxy- oder CDN-Caches sie an andere Nutzer ausliefern oder lokal auf geteilten Geräten liegen lassen. Dadurch gelangen Kontodaten an Unbefugte.

**Wie ARTEXLight testet**: Wird für URLs mit `account`, `profile`, `admin`, `dashboard`, `settings`, `/api` ausgelöst. Die Probe schickt einen einzigen GET und erfasst die Antwortheader, vor allem `Cache-Control`.

**Was als Fund zählt**: `Cache-Control: public` oder `max-age>0` ohne `no-store`/`private`, oder ein fehlendes Cache-Control bei klar privatem Inhalt; zitiert wird die Cache-Control-Zeile (bzw. bei Fehlen die Statuszeile mit Hinweis auf die Abwesenheit).

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/account`, Signatur `Cache-Control: public, max-age=3600`. `/account` liefert `balance: 9000 EUR` mit dem Header `Cache-Control: public, max-age=3600`.

**Härtung**:
- Für private Antworten `Cache-Control: no-store` (oder mindestens `private, no-cache`) setzen.
- Authentisierte Bereiche vom CDN-/Proxy-Caching ausnehmen.
