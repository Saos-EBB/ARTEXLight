# csv-injection — CSV-/Formel-Injection

**Was es ist**: Ein Export schreibt Nutzereingaben ungeschützt in eine CSV-Datei. Beginnt ein Wert mit `=`, `+`, `-` oder `@`, führt die Tabellenkalkulation ihn beim Öffnen als Formel aus, z. B. als Link zu einer fremden Seite.

**Wie ARTEXLight testet**: Greift bei `.csv`- und `export`-Pfaden. Die Probe setzt den ersten Parameter auf `=HYPERLINK("https://evil.example","x")`.

**Was als Fund zählt**: Die Formel steht unverändert am Anfang einer Zelle im Export.

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/export.csv`, Signatur `=HYPERLINK`.

**Härtung**:
- Zellen, die mit `= + - @` beginnen, mit `'` prefixen.
- Exportwerte konsequent in Anführungszeichen setzen.
