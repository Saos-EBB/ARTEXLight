# command-injection — OS-Command-Injection

**Was es ist**: Baut eine Anwendung Shell-Befehle aus Nutzereingaben zusammen, kann ein Angreifer mit Metazeichen wie `;`, `|` oder Backticks eigene Befehle anhängen. Das führt zur Codeausführung auf dem Server mit den Rechten des Dienstes und damit meist zur vollständigen Übernahme.

**Wie ARTEXLight testet**: Wird ausgelöst bei Parameternamen wie `host`, `cmd`, `ping`, `ip`, `domain`, `exec`, `run`, `target`, `addr` oder URLs mit `ping`, `exec`, `/run`, `/cmd`. Die Probe schickt einen GET (`## ; id`), bei dem der erste Query-Parameter den Wert `localhost;id` erhält.

**Was als Fund zählt**: Die Antwort zeigt Befehlsausgabe, die die Ausführung belegt, etwa eine Zeile `uid=...(...) gid=...` von `id`; sie wird zitiert. Nur gespiegelte Eingabe oder reine Zeitunterschiede reichen nicht.

**Schwere**: kritisch

**Im Testlabor gepflanzt**: Pfad `/ping`, Signatur `uid=0(root)`. `/ping?host=...` antwortet bei `;`, `|`, Backtick oder `$(` im Wert mit `PING ok` und `uid=0(root) gid=0(root) groups=0(root)`.

**Härtung**:
- Keine Shell-Aufrufe mit Nutzereingaben; stattdessen Bibliotheks-APIs oder Argumentlisten ohne Shell verwenden.
- Eingaben strikt validieren (z. B. nur gültige Hostnamen/IPs) und den Prozess mit minimalen Rechten betreiben.
