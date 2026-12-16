# path-traversal — Path Traversal / Local File Inclusion

**Was es ist**: Wird ein Dateiname aus Nutzereingabe ungeprüft zu einem Pfad zusammengesetzt, lässt sich mit `../` aus dem vorgesehenen Ordner ausbrechen. Angreifer lesen dann beliebige Dateien wie Konfigurationen, Schlüssel oder Systemdateien. Das ist oft der erste Schritt zu weiterer Kompromittierung.

**Wie ARTEXLight testet**: Wird ausgelöst bei Parameternamen wie `file`, `path`, `doc`, `download`, `page`, `template`, `include`, `load`, `read`, `name` oder URLs mit `download`, `/file`, `/doc`, `/static`. Die Probe schickt einen GET (`## ../etc/passwd`), bei dem der erste Query-Parameter den Wert `../../../../etc/passwd` bekommt.

**Was als Fund zählt**: Die Antwort enthält Dateiinhalt, der nicht ausgeliefert werden dürfte, vor allem eine passwd-Zeile wie `root:x:0:0:...`, die zitiert wird. "Datei nicht gefunden" oder eine normale App-Seite zählt nicht.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/download`, Signatur `root:x:0:0`. `/download?file=...` gibt bei `..` im Wert oder Präfix `/etc` den Inhalt `root:x:0:0:root:/root:/bin/bash` als text/plain zurück.

**Härtung**:
- Dateinamen gegen eine Allowlist prüfen oder auf einen Basisnamen reduzieren.
- Den aufgelösten Pfad kanonisieren und prüfen, dass er im erlaubten Verzeichnis bleibt.
