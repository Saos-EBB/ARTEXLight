# crlf-injection — CRLF-/Header-Injection

**Was es ist**: Ein Parameter landet ungefiltert in einem HTTP-Response-Header. Mit Wagenrücklauf und Zeilenvorschub (`%0d%0a`) kann ein Angreifer eigene Header setzen, Cookies unterschieben oder die Antwort aufspalten.

**Wie ARTEXLight testet**: Greift bei Parametern wie `lang`, `locale`, `redirect`, `next` oder `callback` und bei Pfaden mit `setlang` oder `redirect`. Die Probe sendet `de%0d%0aX-Alx-Injected:%20yes`.

**Was als Fund zählt**: `X-Alx-Injected: yes` steht als eigene Zeile in den Response-Headern. Taucht der Wert nur im Body oder kodiert auf, gibt es keinen Fund.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/setlang`, Signatur `X-Alx-Injected: yes`.

**Härtung**:
- Zeilenumbrüche in allen Werten ablehnen, die in Header wandern.
- Header nur über Framework-Funktionen setzen, die das selbst prüfen.
