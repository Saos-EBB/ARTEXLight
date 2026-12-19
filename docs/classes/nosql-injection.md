# nosql-injection — NoSQL-Injection

**Was es ist**: Dokumenten-Datenbanken wie MongoDB verstehen Abfrage-Operatoren (`$ne`, `$gt`, `$regex`). Reicht die Anwendung ein Objekt aus dem Request ungeprüft an die Abfrage weiter, ersetzt der Angreifer einen Wert durch einen Operator und hebelt so Filter oder Logins aus.

**Wie ARTEXLight testet**: Greift bei `/api/`-, `find`-, `query`- und `search`-Pfaden mit Parametern oder POST. Die Probe schickt `<param>[$ne]=alx` als GET und `{"<param>":{"$ne":null}}` als JSON-POST.

**Was als Fund zählt**: Die Operator-Anfrage liefert Datensätze, die ein normaler Wert nicht trifft, z. B. mehrere Benutzer oder einen Admin.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/api/find`, Signatur `"user": "admin"`. Die Route gibt bei `user[$ne]` bzw. `{"$ne":…}` alle Benutzer zurück.

**Härtung**:
- Eingaben auf den erwarteten Typ prüfen (String statt Objekt).
- Operatoren aus Nutzereingaben entfernen oder ein Schema-Validator vor der Abfrage.
