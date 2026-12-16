# dir-listing — Offene Verzeichnisauflistung

**Was es ist**: Ist die automatische Verzeichnisauflistung aktiv, zeigt der Server den Inhalt eines Ordners als Dateiliste an. Angreifer finden so Backups, interne Dokumente oder Dateien, die nirgends verlinkt sind. Das erleichtert die Aufklärung und führt oft direkt zu Datenabfluss.

**Wie ARTEXLight testet**: Wird für URLs ausgelöst, die auf `/` enden oder `/files`, `/uploads`, `/static`, `/assets`, `/images`, `/backup` enthalten. Die Probe schickt einen einzigen GET auf die URL und erfasst die Antwort.

**Was als Fund zählt**: Die Antwort ist ein automatisch erzeugter Verzeichnisindex, z. B. mit Titel oder Überschrift "Index of /..." und einer Dateiliste; zitiert wird die "Index of"-Zeile oder ein Eintrag. Normale Anwendungsseiten, die nur auf Ressourcen verlinken, zählen nicht.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/files/`, Signatur `Index of /files`. `/files/` (und `/files`) liefert eine HTML-Seite mit Titel und `<h1>Index of /files</h1>` sowie einem Link auf `secret.txt`.

**Härtung**:
- Autoindex am Webserver abschalten (z. B. `Options -Indexes`, `autoindex off`).
- Eine Index-Datei oder ein 403 für Ordner ohne Seite ausliefern; keine sensiblen Dateien im Web-Root.
