# idor — Unsichere direkte Objektreferenz (BOLA)

**Was es ist**: Bei einer IDOR prüft die Anwendung nicht, ob der Aufrufer ein Objekt sehen darf, auf das er mit einer ID zeigt. Durch Ändern der ID liest ein Angreifer Daten anderer Nutzer (oder verändert sie), oft sogar durch simples Hochzählen.

**Wie ARTEXLight testet**: Wird ausgelöst, wenn ein Parametername exakt `id`, `uuid`, `user`, `account`, `order`, `nr`, `num`, `pid`, `oid` oder `key` ist. Die Probe schickt zwei GETs ohne Authentisierung: einen mit dem Wert `1` im ersten Query-Parameter (`## id=1`) und einen mit `2` (`## id=2 (fremd)`).

**Was als Fund zählt**: Beide Antworten liefern Objektdaten, die nicht dem aktuellen Nutzer gehören (z. B. Owner, E-Mail, Karte); eine Zeile mit fremden Daten wird zitiert. Identische generische Antworten sind kein Beweis.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/api/order`, Signatur `someone-else`. `/api/order?id=...` liefert für jede ID JSON mit `owner: someone-else`, `email: victim@example.com` und einer Kartennummer.

**Härtung**:
- Bei jedem Zugriff serverseitig prüfen, ob der Nutzer Eigentümer/berechtigt ist.
- Nicht erratbare IDs (UUIDs) ergänzend nutzen, aber nie als Ersatz für die Prüfung.
