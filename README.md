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
Mini-Checkliste und gibt JSON aus (ohne Tools). Kein Tool-Loop fürs Modell → umgeht
das in Mode-1-Tests beobachtete „Qwen rambelt statt Tools zu callen", ist schneller und
sicherer (jeder Request geht durch das Scope-Gate). LLM-Backend wählbar: `AL_BACKEND=pi`
(Sandbox-Router) oder `llm` (OpenAI-kompatibler Endpoint, z.B. host-`llama-server`).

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
# gegen eine KOPIE der eigenen App (oder das Testlabor), mit allen Klassen:
bin/artexlight --target http://ziel:3000 --scope scope/allowlist --classes all
```
`--scope` ist **Pflicht** (Sicherheitsnetz). Siehe `scope/allowlist.example`.

## Vuln-Klassen (38)
38 Klassen als modulare Registry in `lib/classes.sh` / `lib/classes-mined{,2}.sh`
(je `applies_<slug>()`+`probe_<slug>()`),
mit Checkliste `prompts/check-<slug>.txt` und Doku `docs/classes/<slug>.md`. Übersicht:
`docs/classes/README.md`. Die Slugs: cors, sec-headers, cookie-flags, http-methods,
info-leak, exposed-files, dir-listing, open-redirect, reflected-xss, sqli-error,
path-traversal, command-injection, host-header, secrets-in-js, missing-sri, mixed-content,
verbose-errors, graphql-introspection, auth-missing, idor, api-pii-leak, cache-sensitive,
clickjacking, csrf, rate-limit — plus gemint: ssti, crlf-injection, nosql-injection,
mass-assignment, jwt-weak, cache-deception, ssrf, xxe, ldap-injection, csv-injection,
prototype-pollution, debug-endpoints, api-key-in-url. **Neue Klasse** = 4 Dinge hinzufügen (siehe `AGENTS.md`).

## Testlabor & Self-Improve
`testlab/vulnbox.py` ist ein absichtlich verwundbares Ziel (nur 127.0.0.1) mit je einer
gepflanzten Lücke pro Klasse; `testlab/ground-truth.json` ist die Messwahrheit. So entsteht
ein messbares Eval:
```bash
python3 testlab/vulnbox.py 8081 &                 # Ziel starten
bin/artexlight --target http://127.0.0.1:8081 --scope scope/testlab \
               --seed testlab/seed-endpoints.txt --classes all --out /tmp/lauf
AL_OUT=/tmp/lauf bin/al-eval --label probelauf     # Recall / Geerdetheit / F1
```
`bin/al-improve` nutzt dieses Eval, um die Prompts iterativ zu verbessern (Evaluator-
Optimizer-Loop). Historie in `eval/history.tsv`.

## Status
Gegen das Testlabor (alle 25 Klassen, lokales Modell, Reasoning aus) **vollständig kalibriert**:
Proben-Recall **22/22**, Funde-Recall **25/25**, Geerdetheit **65/65 (0 Halluzinationen)**,
**F1 = 1.00**. Der Weg dahin über den Self-Improve-Loop (Evaluator `al-improve` + zentrale
Prompt-/Grounding-/JSON-Fixe): F1 0.81 → 0.89 → 0.98 → 1.00 (siehe `eval/history.tsv` und
`docs/auswertung/`). Zusätzlich gehärtet gegen **False Positives**: `testlab/cleanbox.py`
(:8082) bietet zu jeder Klasse einen korrekt verteidigten Gegen-Endpunkt (`testlab/seed-clean.txt`);
ein Lauf dagegen liefert **0 Funde** → Präzision 100 %. Anschließend die **13 geminten Klassen** (aus `mined/web-vulns-extra` +
`mined/web-vulns-extra2`) in `main` gemergt und einzeln auf grün gebracht → **38 Klassen**.

## Herkunft / Lizenz
Konzept aus einer Analyse von ARTEX (BaaRai/ARTEX, AGPL-3.0) abgeleitet, aber **eigenständig
und in eigenen Worten neu geschrieben** – keine ARTEX-Codeblöcke übernommen. Scanner-Binaries
und nuclei-Templates (MIT) können als Recon-Seed ergänzt werden. Betrieb nur gegen eigene
Systeme im Scope.
