# ssrf — Server-Side Request Forgery

**Was es ist**: Der Server ruft eine URL ab, die der Client vorgibt. Damit erreicht der Angreifer interne Dienste, Cloud-Metadaten mit Zugangsdaten oder lokale Dateien, die von außen nicht erreichbar sind.

**Wie ARTEXLight testet**: Greift bei Parametern wie `url`, `src`, `link`, `image` oder `webhook` und bei Pfaden mit `fetch`, `proxy`, `preview` oder `import`. Die Probe setzt den Parameter auf `http://169.254.169.254/latest/meta-data/` und auf `file:///etc/passwd`.

**Was als Fund zählt**: Die Antwort enthält Inhalte, die nur aus dem Abruf stammen können, z. B. `ami-id` oder `root:x:0:0`.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/fetch`, Signatur `ami-id`.

**Härtung**:
- Ziele auf eine feste Allowlist beschränken, Schemata außer http(s) verbieten.
- Interne und Link-Local-Adressen nach der DNS-Auflösung blocken.
