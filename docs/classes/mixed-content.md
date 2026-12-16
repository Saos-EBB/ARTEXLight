# mixed-content — Gemischte/unsichere Subressourcen

**Was es ist**: Lädt eine Seite Skripte, Bilder oder Styles über unverschlüsseltes `http://`, können Angreifer im Netzwerk diese Ressourcen verändern. Besonders bei fremden Origins und aktiven Inhalten wie Skripten bedeutet das Codeeinschleusung in die Seite.

**Wie ARTEXLight testet**: Wird nur für HTML-nahe URLs (nicht `.js`, `.json`, `.css`, Bilder usw.) ausgelöst, die auf `/` enden oder `dashboard`, `account`, `admin`, `app`, `index` enthalten. Die Probe holt die Seite mit einem einzigen GET; das LLM liest den Quelltext nach `http://`-Referenzen.

**Was als Fund zählt**: Die Seite referenziert Subressourcen (script/img/link) über `http://`, besonders cross-origin; die Referenz wird exakt zitiert. Auf einer reinen HTTP-Seite zählen vor allem Cross-Origin-http-Ressourcen.

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/dashboard`, Signatur `http://cdn.evil-no-sri.example`. `/dashboard` lädt `http://cdn.evil-no-sri.example/x.js` (dasselbe Tag wie bei missing-sri).

**Härtung**:
- Alle Ressourcen über HTTPS laden bzw. protokollrelative/relative URLs verwenden.
- `Content-Security-Policy: upgrade-insecure-requests` und HSTS aktivieren.
