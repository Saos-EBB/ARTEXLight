# reflected-xss — Reflektiertes Cross-Site-Scripting

**Was es ist**: Gibt eine Seite Eingaben ungefiltert im HTML wieder, kann ein Angreifer per präpariertem Link eigenen Skriptcode im Browser des Opfers ausführen. Damit lassen sich Sessions stehlen, Aktionen im Namen des Nutzers auslösen oder Inhalte verändern.

**Wie ARTEXLight testet**: Wird ausgelöst, sobald die URL mindestens einen Parameter hat. Die Probe sendet einen GET (`## canary ...`), bei dem der erste Query-Parameter den Canary `ALXr3fl<b>x9</b>` erhält (URL-kodiert gesendet, damit curl nicht scheitert). Der Canary ist harmlos, verrät aber, ob spitze Klammern durchkommen.

**Was als Fund zählt**: Der Canary taucht in einer HTML-Antwort mit unmaskierten spitzen Klammern auf (literal `<b>...</b>`, nicht `&lt;b&gt;`) und wird exakt zitiert. Nur HTML-kodiert oder nur in einem JSON-String mit korrektem Content-Type: kein Fund.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/search`, Signatur `ALXr3fl<b>x9</b>`. `/search?q=...` antwortet mit `Results for ` + dem ungeprüften Wert von `q` im HTML-Body.

**Härtung**:
- Ausgaben kontextgerecht kodieren (HTML-Escaping) oder ein Template-System mit Auto-Escaping nutzen.
- Zusätzlich eine restriktive CSP setzen.
