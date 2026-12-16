# sqli-error — Fehlerbasierte SQL-Injection

**Was es ist**: Wird Nutzereingabe ungefiltert in eine SQL-Abfrage eingebaut, kann ein Angreifer die Abfrage verändern. Datenbankfehler in der Antwort bestätigen das und verraten Aufbau und Typ der Datenbank. Mögliche Folgen sind Auslesen, Manipulation oder Löschen von Daten bis hin zur Systemübernahme.

**Wie ARTEXLight testet**: Wird ausgelöst, sobald die URL mindestens einen Parameter hat. Die Probe schickt zwei GETs: im ersten wird der Wert des ersten Query-Parameters durch ein einzelnes Anführungszeichen `'` ersetzt (`## single quote`), im zweiten durch ein doppeltes `"` (`## double quote`).

**Was als Fund zählt**: Die Antwort enthält einen Datenbankfehlertext (SQL-Syntax, MySQL-/Postgres-/ORA-/SQLite-Meldung, "server version for the right syntax"); die Fehlerzeile wird wörtlich zitiert. Ein generischer 500er ohne DB-Details genügt nicht.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/item`, Signatur `MySQL server version`. `/item?id=...` liefert bei `'` oder `"` im Wert Status 500 mit `Database error: ... MySQL server version for the right syntax near ...`.

**Härtung**:
- Prepared Statements bzw. parametrisierte Abfragen statt String-Verkettung verwenden.
- Datenbankfehler nie an den Client ausgeben; DB-Konto mit minimalen Rechten betreiben.
