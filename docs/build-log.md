# Build-Log

## 2026-12-19 — fix(classes): 13 erweiterte Klassen mit eigenen Proben
**Was:** Die 13 erweiterten Klassen (ssti bis api-key-in-url) haben neue, selbst geschriebene Proben direkt in `lib/classes.sh`. Die alten `classes-mined*.sh` sind weg, der Tree lädt wieder ohne Fehler. Probe-Recall gegen die vulnbox: 35/35.
**Nicht gebaut:** keine neue Helper-Datei, keine Änderung an den Testlabor-Routen, keine zusätzlichen Payload-Varianten über das hinaus, was die Signatur belegt.
