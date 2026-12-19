# ldap-injection — LDAP-Injection

**Was es ist**: Eingaben werden ungefiltert in einen LDAP-Suchfilter wie `(uid=<eingabe>)` eingesetzt. Mit `*`, `(` oder `)` verändert der Angreifer den Filter, listet fremde Einträge oder umgeht eine Anmeldung.

**Wie ARTEXLight testet**: Greift bei Pfaden mit `ldap`, `directory` oder `/people` und bei Parametern `uid`, `cn`, `dn` oder `filter`. Die Probe schickt `*` und `alx)(`.

**Was als Fund zählt**: Die Klammer löst einen Filter-Syntaxfehler aus, der die Abfrage verrät, oder die Wildcard listet Einträge, die ein normaler Wert nicht liefert.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/ldap/search`, Signatur `InvalidSearchFilterException`.

**Härtung**:
- Filter-Sonderzeichen nach RFC 4515 escapen.
- Suchfilter nur über Bibliotheksfunktionen mit Parametern bauen.
