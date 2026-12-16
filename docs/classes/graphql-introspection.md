# graphql-introspection — Offene GraphQL-Introspection

**Was es ist**: Die Introspection-Funktion beschreibt das komplette Schema einer GraphQL-API mit Typen, Feldern und Mutationen. Ist sie in Produktion offen, erhalten Angreifer eine vollständige Landkarte der API und finden leichter versteckte oder ungeschützte Funktionen.

**Wie ARTEXLight testet**: Wird für URLs mit `graphql`, `/gql`, `/api/graph` ausgelöst. Die Probe schickt zwei Requests: einen GET, bei dem der erste Query-Parameter die URL-kodierte Abfrage `query{__schema{types{name}}}` erhält, und einen POST mit `Content-Type: application/json` und Body `{"query":"query{__schema{types{name}}}"}`.

**Was als Fund zählt**: Die Antwort enthält Schemadaten (`__schema` samt Typnamen); das Vorkommen von `__schema` wird zitiert. Ist Introspection deaktiviert oder gibt einen Fehler zurück, gibt es keinen Fund.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/graphql`, Signatur `__schema`. `/graphql` antwortet (auf GET) mit JSON `{"data":{"__schema":{"types":[{"name":"User"},{"name":"Query"}]}}}`.

**Härtung**:
- Introspection in Produktion deaktivieren.
- Das Schema nicht als Geheimnis verstehen, sondern Autorisierung auf Feldebene durchsetzen.
