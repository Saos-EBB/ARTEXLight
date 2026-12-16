# api-pii-leak — Übermäßige Datenfreigabe / PII-Leak

**Was es ist**: API-Antworten liefern oft ganze Datenbankobjekte aus, obwohl der Aufrufer nur wenige Felder braucht. So gelangen Passwort-Hashes, volle Kartennummern, E-Mail-Adressen anderer Nutzer oder interne Tokens an den Client. Das ist ein Datenschutzproblem und erleichtert Folgeangriffe.

**Wie ARTEXLight testet**: Wird für URLs mit `/api`, `/users`, `/profile`, `/export`, `/account`, `/order(s)` ausgelöst. Die Probe schickt einen einzigen GET und erfasst die Antwort samt Body.

**Was als Fund zählt**: Im JSON/Body stehen Felder, die der Aufrufer nicht sehen sollte (Passwort-Hashes, volle Kartennummern, fremde E-Mails, interne Tokens, Geheimnisse); das überfreigegebene Feld wird zitiert. Gewöhnliche öffentliche Felder zählen nicht.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/api/users`, Signatur `pwhash`. `/api/users` liefert `[{"email": "a@x.com", "pwhash": "$2b$10$abcd"}]`.

**Härtung**:
- Antworten über explizite DTOs/Serializer mit Feld-Allowlist aufbauen.
- Sensible Felder (Hashes, Tokens, volle Kartendaten) nie ausliefern; Zugriff autorisieren.
