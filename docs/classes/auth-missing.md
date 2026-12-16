# auth-missing — Fehlende Authentisierung

**Was es ist**: Administrative oder interne Bereiche, die ohne Anmeldung erreichbar sind, geben jedem Besucher Zugriff auf sensible Funktionen oder Daten. Das reicht vom Auslesen von Konfigurationen bis zur Verwaltung von Benutzern.

**Wie ARTEXLight testet**: Wird für URLs mit `admin`, `internal`, `debug`, `actuator`, `manage`, `/console`, `dashboard`, `/account`, `/users`, `/config` ausgelöst. Die Probe schickt einen einzigen GET ohne jegliche Credentials (`## ohne Credentials`).

**Was als Fund zählt**: Der Endpunkt antwortet ohne Anmeldung mit 200 und sensibler Funktion bzw. Inhalt (z. B. Admin-Panel, Benutzerverwaltung) statt Redirect auf Login oder 401/403; die belegende Inhaltszeile wird zitiert.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/admin`, Signatur `Admin Panel`. `/admin` liefert ohne Prüfung `<h1>Admin Panel</h1> delete users here`.

**Härtung**:
- Authentisierung und Autorisierung zentral per Middleware für alle geschützten Routen erzwingen.
- Admin- und Management-Schnittstellen zusätzlich netzseitig einschränken.
