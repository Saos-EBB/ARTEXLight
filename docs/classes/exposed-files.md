# exposed-files — Erreichbare sensible Dateien

**Was es ist**: Konfigurationsdateien, Git-Metadaten, Backups oder Cloud-Credentials im Web-Root werden häufig versehentlich mit ausgeliefert. Sie enthalten oft Passwörter, API-Schlüssel oder den kompletten Quellcode samt Historie. Ein einziger Abruf kann so zur Übernahme von Datenbank oder Cloud-Konto führen.

**Wie ARTEXLight testet**: Wird für URLs ausgelöst, die auf `/` enden. Die Probe ignoriert den Pfad der URL und schickt je einen GET an die Basis (Schema + Host des Ziels) plus diese Pfade: `/.env`, `/.git/config`, `/.git/HEAD`, `/backup.zip`, `/config.php.bak`, `/.DS_Store`, `/server-status`, `/.aws/credentials`. Jeder Abruf steht unter einer eigenen Überschrift `## <pfad>`.

**Was als Fund zählt**: Ein Pfad antwortet 200 mit echtem Inhalt (Geheimnisse, Git-Metadaten, Backup), und das LLM zitiert die belegende Zeile, z. B. `DB_PASSWORD=` oder einen `[core]`-Abschnitt. 404/403 ohne Inhalt zählen nicht.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/`, Signatur `DB_PASSWORD=sup3rs3cret`. `/.env` liefert `DB_PASSWORD=sup3rs3cret` und `STRIPE_SECRET=...`; zusätzlich antworten `/.git/config` (mit Remote-URL) und `/backup.zip` mit Inhalt.

**Härtung**:
- Dotfiles, Backups und VCS-Verzeichnisse nie im Web-Root ablegen oder per Server-Regel sperren.
- Geheimnisse aus Dateien in einen Secret-Store verlagern; ausgelaufene Schlüssel rotieren.
