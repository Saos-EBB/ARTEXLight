# http-methods — Gefährliche HTTP-Methoden aktiv

**Was es ist**: Methoden wie PUT und DELETE erlauben, Ressourcen auf dem Server zu schreiben oder zu löschen, TRACE spiegelt den Request zurück und ermöglicht Cross-Site-Tracing (Diebstahl von Headern wie Cookies). Wenn der Server solche Methoden anbietet, ohne sie zu brauchen, vergrößert er seine Angriffsfläche unnötig.

**Wie ARTEXLight testet**: Wird für URLs ausgelöst, die auf `/` enden. Die Probe schickt zwei Requests: `OPTIONS` auf die URL (`## OPTIONS`, um den `Allow`-Header zu lesen) und `TRACE` auf dieselbe URL (`## TRACE`).

**Was als Fund zählt**: Der `Allow`-Header nennt gefährliche Methoden (PUT, DELETE, TRACE, CONNECT) oder TRACE liefert Status 200. Zitiert wird die Allow-Zeile oder die TRACE-Statuszeile.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/`, Signatur `PUT, DELETE, TRACE` (im Allow-Header). `do_OPTIONS` antwortet mit `Allow: GET, POST, PUT, DELETE, TRACE, OPTIONS`; `do_TRACE` gibt 200 und die Request-Zeile zurück, `do_PUT`/`do_DELETE` quittieren ohne Prüfung.

**Härtung**:
- Nicht benötigte Methoden (TRACE, PUT, DELETE, CONNECT) am Webserver deaktivieren.
- Methoden pro Route per Allowlist beschränken und mit Authentisierung absichern.
