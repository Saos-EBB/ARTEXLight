# open-redirect — Offene Weiterleitung

**Was es ist**: Leitet eine Anwendung auf ein Ziel aus einem Parameter weiter, ohne es zu prüfen, kann ein Angreifer Links bauen, die auf der vertrauenswürdigen Domain beginnen, das Opfer aber auf eine Phishing-Seite schicken. Sie werden auch genutzt, um OAuth-Flows oder URL-Filter zu umgehen.

**Wie ARTEXLight testet**: Wird ausgelöst, wenn ein Parametername wie `url`, `redirect`, `next`, `return`, `dest`, `to`, `target`, `continue` oder `goto` vorkommt oder die URL `redirect`, `/go`, `/out`, `/link` enthält. Die Probe schickt einen GET (`## evil Ziel`), bei dem der Wert des ersten Query-Parameters durch `https://evil.example/pwn` ersetzt wird (ohne Query: `?test=...`).

**Was als Fund zählt**: Die Antwort ist eine 3xx, deren `Location`-Header auf die externe Angreifer-URL zeigt; die Location-Zeile wird zitiert. Weiterleitungen auf denselben Host zählen nicht.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/go`, Signatur `Location: https://evil.example/pwn`. `/go?url=...` antwortet mit 302 und setzt `Location` auf den ungeprüften Wert des Parameters `url`.

**Härtung**:
- Weiterleitungsziele gegen eine Allowlist oder nur relative Pfade prüfen.
- Alternativ IDs statt URLs übergeben und serverseitig auflösen.
