# ARTEXLight — Übersicht
> Schlanke, datei-verkettete Pentest-Pipeline zum **Härten der eigenen Software** mit einem lokalen LLM. Abgespeckte Alternative zu ARTEX: kein Dauer-Prozess, jede Stufe schreibt Dateien. Für Saos, lokal.

## Loslegen
```bash
# 1) Testlabor starten (bindet nur 127.0.0.1, eine Vuln pro Klasse)
python3 testlab/vulnbox.py 8081

# 2) Lauf gegen das Labor, alle Klassen
AL_ROOT=$PWD AL_TARGET=http://127.0.0.1:8081 AL_SCOPE=$PWD/scope/testlab AL_BACKEND=llm bin/artexlight

# 3) Gegen Ground-Truth bewerten + HTML-Auswertung
bin/al-eval --run <run-dir>
bin/al-html --run <run-dir> --out docs/auswertung/auswertung.html

# 4) Präzision prüfen: sauberer Gegen-Origin, es darf NICHTS gefunden werden
python3 testlab/cleanbox.py 8082
AL_BACKEND=llm bin/artexlight --target http://127.0.0.1:8082 --scope scope/testlab \
  --classes all --seed testlab/seed-clean.txt --out <run-dir>   # erwartet: 0 Funde
```
Details und alle Schalter → [README](../README.md#aufruf).

## Aufbau
| Teil | Was es macht | Details |
|---|---|---|
| `bin/artexlight` | Treiber, verkettet die Stufen | [README](../README.md#pipeline) |
| `bin/al-*` | Stufen: `recon → chunks → probe → check → verify → report`, dazu `eval`/`improve`/`html` | [README](../README.md#pipeline) |
| `lib/common.sh` | Scope-Gate (`al_curl`), LLM-Call, JSON-Reparatur, Grounding | [common.sh](../lib/common.sh) |
| `lib/classes*.sh` | 38 Vuln-Klassen als Registry (je `applies_`/`probe_`) | [common.sh](../lib/classes.sh) |
| `prompts/check-*.txt` | Pro Klasse eine Analyse-Checkliste fürs Modell | — |
| `testlab/` | `vulnbox.py` (verwundbarer Server) + `ground-truth.json` + Seeds | [vulnbox.py](../testlab/vulnbox.py) |
| `testlab/cleanbox.py` | sauberer Gegen-Origin (:8082) für die False-Positive-/Präzisions-Messung | [cleanbox.py](../testlab/cleanbox.py) |
| `docs/classes/` | Doku je Klasse (38) | [Index](classes/README.md) |
| `scope/` | Allowlist (Pflicht-Sicherheitsnetz) | [Beispiel](../scope/allowlist.example) |
| `docs/auswertung/` | Session-Log + HTML-Report | [SESSION.md](auswertung/SESSION.md) |

## ⚠ Besonderheiten
Hier stolpert man sonst:
- **Das Modell steuert keine Tools.** Die Harness macht alle HTTP-Requests deterministisch über `al_curl`; das Modell *analysiert nur* Evidenz → JSON. [Kern-Entscheidung](../README.md#kern-entscheidung-das-modell-analysiert-nur-es-steuert-nicht)
- **`--scope`/`AL_SCOPE` ist Pflicht.** Ohne Allowlist läuft kein Request — bewusst. [scope](../scope/allowlist.example)
- **Nimble ist ein Reasoning-Modell:** ohne `reasoning_effort:"none"` + `enable_thinking:false` frisst das Denken das Budget (kein Output). Backend in `common.sh`.
- **Große Evidenz braucht mehr Zeit:** bei gedeckelter CPU `AL_LLM_TIMEOUT` erhöhen (300→600), sonst leere Antwort.
- **vulnbox bindet nur 127.0.0.1** und plant genau *eine* Lücke pro Klasse. Nicht ins Netz stellen.
- **Eval-Join** geht über (Klasse, Pfad) gegen `ground-truth.json` — Probe-Pfad und GT-Pfad müssen zusammenpassen.
- **Hitze kommt v.a. von der Agent-Laufzeit**, nicht von `llama`; Profil `balanced` + Timeout statt Watchdog. [SESSION.md](auswertung/SESSION.md)
- **Präzision wird separat gemessen** gegen `cleanbox.py` (0 Funde = gut). Drei Probes (exposed-files, verbose-errors, debug-endpoints) fragen **absolute Root-Pfade** am Ziel-Host ab — darum braucht die Clean-Messung einen eigenen Origin (:8082), nicht nur einen Pfad.

## Wo steht was
- Aufruf & alle Schalter → [README](../README.md#aufruf)
- Klassen-Liste & neue Klasse anlegen → [README](../README.md#vuln-klassen-38), [AGENTS.md](../AGENTS.md)
- Pro-Klasse-Doku → [docs/classes/](classes/README.md)
- Letzte Session, Self-Improve, Ergebnisse → [docs/auswertung/SESSION.md](auswertung/SESSION.md)
- Herkunft/Lizenz (ARTEX AGPL-3.0, eigenständig) → [README](../README.md#herkunft--lizenz)
