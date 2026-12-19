# debug-endpoints — Offene Debug-/Management-Endpunkte

**Was es ist**: Werkzeuge wie Spring Actuator, Go pprof, Symfony Profiler oder `phpinfo` liefern interne Daten: Konfiguration, Umgebungsvariablen, Speicherabbilder. Sind sie ohne Schutz erreichbar, verraten sie Zugangsdaten und Interna.

**Wie ARTEXLight testet**: Läuft einmal auf der Wurzel `/` und fragt bekannte Pfade ab: `/actuator`, `/actuator/env`, `/actuator/health`, `/debug/vars`, `/debug/pprof/`, `/_profiler`, `/phpinfo.php`, `/__debug__/`.

**Was als Fund zählt**: Ein Pfad antwortet mit 200 und echten internen Daten, z. B. `propertySources`, Umgebungswerten oder Dumps. 401/403/404 sind kein Fund.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Route `/actuator/env` (Ground Truth auf `/`, weil die Probe dort läuft), Signatur `propertySources`.

**Härtung**:
- Management-Endpunkte in Produktion abschalten oder auf ein internes Netz legen.
- Wo nötig: Authentisierung und nur die wirklich gebrauchten Endpunkte freigeben.
