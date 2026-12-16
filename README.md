# ARTEXLight

Eine **abgespeckte, pipeline-basierte Alternative zu ARTEX** zum Härten der eigenen
Software mit einem **lokalen Qwen** (CPU, abgeschottete Sandbox, kein Netz nach außen).

## Warum
ARTEX komplett gegen eine Test-App zu fahren funktioniert, ist aber auf lokalem Qwen
(3-Bit, CPU, ~5 tok/s) unbrauchbar langsam: der monolithische Worker-Prompt liegt bei
**~19.000 Token** → allein das Einlesen dauert **~25 Minuten pro Turn**. ARTEXLight löst
die ARTEX-Workflows einzeln heraus und verpackt sie als **schlanke, datei-verkettete
Pipeline** – jeder Schritt mit **kleinem, fokussiertem Prompt** (~1,5–3k Token statt 19k),
also Sekunden statt Minuten. Muster und Analyse: `~/sandbox/artex-plan/04-pipeline-extraktion.md`,
Referenz-Stil: der Mode-2-Code-Review-Harness (`Qwen-sandbox-setup/mode2/codereview`).

## Kern-Entscheidung: das Modell analysiert nur, es steuert nicht
Der **Harness** macht alle HTTP-Requests deterministisch (scope-geprüft), das **Modell
bewertet nur** die gesammelten Request/Response-Belege gegen eine klassenspezifische
Mini-Checkliste und gibt JSON aus (`pi --no-tools`). Kein Tool-Loop fürs Modell → umgeht
das in Mode-1-Tests beobachtete „Qwen rambelt statt Tools zu callen", ist schneller und
sicherer (jeder Request geht durch das Scope-Gate).

## Pipeline
```
recon   (al-recon)   kein LLM   Endpunkte sammeln            -> recon/endpoints.tsv
chunks  (al-chunks)  kein LLM   1 Happen = 1 Endpunkt×Klasse -> happen/<klasse>__<hash>.txt
probe   (al-probe)   kein LLM   HTTP-Proben je Happen (curl) -> ergebnisse/<id>.evidence.txt
check   (al-check)   LLM        Belege gegen Checkliste      -> ergebnisse/<id>.answer.jsonl
verify  (al-verify)  LLM        Gegen-Check nur bei Verdacht -> ergebnisse/<id>.verified.jsonl
report  (al-report)  kein LLM   Dedupe+Anti-Hallu+Sortierung -> report.md + findings.json
```
Jede Stufe ist einzeln aufrufbar und **wiederaufsetzbar** (`fortschritt.tsv`).

## Aufruf
```bash
# in der Sandbox, gegen eine KOPIE der App im internen Netz:
bin/artexlight --target http://ziel:3000 --scope scope/allowlist --classes "headers"
```
`--scope` ist **Pflicht** (Sicherheitsnetz). Siehe `scope/allowlist.example`.

## Vuln-Klassen (v0.1)
- **`headers`** – HTTP-Security-Header + CORS-Fehlkonfiguration. **Voll implementiert**
  (deterministische Probe + Checkliste `prompts/check-headers.txt`).
- **`idor`, `injection`** – im Chunk-Indikator vorgesehen, aber **Probe/Prompt noch nicht
  gebaut** (v0.1 kalibriert bewusst erst EINE Klasse, wie im Plan). Neue Klasse hinzufügen:
  1) `prompts/check-<klasse>.txt`, 2) `gilt_fuer()` in `bin/al-chunks`, 3) Probe in `bin/al-probe`.

## Status
**v0.1 – Gerüst + Klasse `headers` end-to-end.** Logik (recon/chunks/probe/report) ist
syntaxgeprüft und trocken getestet; die **LLM-Schritte (check/verify) sind noch nicht gegen
echtes Qwen kalibriert** – das ist der nächste Schritt (an EINEM Endpunkt messen:
Unparsbar-/Fehlalarmquote, Beweis-Treue, Dauer je Happen), bevor man es auf die ganze App loslässt.

## Herkunft / Lizenz
Konzept aus einer Analyse von ARTEX (BaaRai/ARTEX, AGPL-3.0) abgeleitet, aber **eigenständig
und in eigenen Worten neu geschrieben** – keine ARTEX-Codeblöcke übernommen. Scanner-Binaries
und nuclei-Templates (MIT) können als Recon-Seed ergänzt werden. Betrieb nur gegen eigene
Systeme im Scope.
