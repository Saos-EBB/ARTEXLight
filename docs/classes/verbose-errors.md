# verbose-errors — Ausführliche Fehlermeldungen

**Was es ist**: Zeigt eine Anwendung bei Fehlern Stacktraces, Dateipfade, Framework-Debugseiten oder SQL-Interna, erfährt ein Angreifer Aufbau, Pfade und Versionen des Systems. Diese Details erleichtern gezielte Angriffe und können selbst Geheimnisse enthalten.

**Wie ARTEXLight testet**: Wird ausgelöst, wenn die URL Parameter hat oder `crash`, `error`, `/debug` enthält. Die Probe schickt zwei GETs: einen mit dem Wert `'"<>{{7*7}}` (URL-kodiert) im ersten Query-Parameter (`## malformed input`) und einen auf `<Basis-URL>/crash` (`## /crash`), unabhängig vom Ausgangspfad.

**Was als Fund zählt**: Die Antwort legt Interna offen: Stacktrace (Traceback, `at com.`, Dateipfade mit Zeilennummern), Framework-Debugseite oder SQL-/Treiberdetails; die Zeile wird zitiert. Eine saubere generische Fehlerseite zählt nicht.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/crash`, Signatur `Traceback (most recent call last)`. `/crash` antwortet mit Status 500 und einem Python-Traceback samt Pfad `/srv/app/views.py`, Zeile 42.

**Härtung**:
- Debug-Modus in Produktion abschalten und generische Fehlerseiten ausliefern.
- Details nur serverseitig loggen und dem Client eine Fehler-ID geben.
