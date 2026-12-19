# Build-Log

## 2026-12-19 — chore(testlab): Seed-Kommentar an neue Klassennamen angepasst
**Was:** Kommentar in `testlab/seed-endpoints.txt` heißt jetzt „erweiterte Klassen“. Probe-Recall danach weiter 35/35.
**Nicht gebaut:** `docs/auswertung/` bleibt unverändert, das ist ein Protokoll des damaligen Stands.

## 2026-12-19 — docs: README EN/DE und MIT-Lizenz
**Was:** Neues `README.md` (EN) und `README.de.md` aus dem Entwurf, ehrlich zum Stand der 13 neuen Klassen (Proben grün, Modell-Lauf offen). `LICENSE` MIT. In `docs/auth-crawl.md` steht der Link auf myWebLib.
**Nicht gebaut:** keine Screenshots, keine Badges, keine englischen Klassen-Docs.

## 2026-12-19 — chore: Default-Backend llm, lokale Agenten-Dateien raus
**Was:** `AL_BACKEND` fällt ohne Angabe auf `llm` zurück, damit Außenstehende ohne den privaten pi-Agenten starten können. `.claude/` ist aus dem Repo und steht in `.gitignore`.
**Nicht gebaut:** keine Backend-Config-Datei, keine Auto-Erkennung des Backends.

## 2026-12-19 — docs(classes): Doku der 13 erweiterten Klassen
**Was:** `docs/classes/<slug>.md` für die 13 Klassen im Aufbau von `cors.md`, Index auf 38 Klassen, Herkunfts-Marker entfernt.
**Nicht gebaut:** keine neue Doku-Struktur, keine englische Fassung der Klassen-Docs.

## 2026-12-19 — feat(prompts): 13 LLM-Checklisten neu geschrieben
**Was:** `prompts/check-<slug>.txt` für die 13 erweiterten Klassen, im bestehenden JSON-Schema. Der Fokus-Absatz beschreibt jeweils genau, was die neue Probe liefert und was als Fund zählt.
**Nicht gebaut:** `mk-prompts.sh` nicht erweitert (einmaliger Scaffolder), kein LLM-Lauf (braucht das Modell, läuft getrennt).

## 2026-12-19 — fix(classes): 13 erweiterte Klassen mit eigenen Proben
**Was:** Die 13 erweiterten Klassen (ssti bis api-key-in-url) haben neue, selbst geschriebene Proben direkt in `lib/classes.sh`. Die alten `classes-mined*.sh` sind weg, der Tree lädt wieder ohne Fehler. Probe-Recall gegen die vulnbox: 35/35.
**Nicht gebaut:** keine neue Helper-Datei, keine Änderung an den Testlabor-Routen, keine zusätzlichen Payload-Varianten über das hinaus, was die Signatur belegt.
