# mass-assignment — Mass Assignment (privilegierte Felder)

**Was es ist**: Die Anwendung übernimmt alle Felder aus dem Request-Body in ihr Datenobjekt. Schickt der Angreifer zusätzlich Felder wie `isAdmin` oder `role`, setzt er sich selbst Rechte, die nur der Server vergeben dürfte.

**Wie ARTEXLight testet**: Greift bei POST auf Pfade mit `register`, `signup`, `/users`, `account` oder `profile`. Die Probe postet `{"username":"alx-probe","isAdmin":true,"role":"admin"}`.

**Was als Fund zählt**: Die Antwort zeigt, dass `isAdmin` oder `role` übernommen wurden.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/api/register`, Signatur `"isAdmin": true`. Die Route gibt das gespeicherte Objekt ungefiltert zurück.

**Härtung**:
- Erlaubte Felder pro Endpunkt explizit auflisten (Allowlist, DTO).
- Rechte-Felder nie aus dem Request übernehmen.
