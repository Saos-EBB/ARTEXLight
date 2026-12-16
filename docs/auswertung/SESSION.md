# ARTEXLight — Session-Auswertung

Laufende Dokumentation dieser Bau-Session (16.12.2026). Wird am Ende als HTML gerendert.

## Ziel (Saos' Auftrag)
Eine abgespeckte, geradlinige ARTEX-Alternative zum **Härten der eigenen Software** mit
einem lokalen LLM — „weniger Bloat, straight-forward". Konkret: **25 funktionierende
Pipelines** im „ich zerlege den Code"-Stil, jede mit Doku (wie sie funktioniert, was sie
testet); ein **Self-Improve-Loop mit Subagents** (Evaluator-Optimizer, wie in Anthropics
„Building effective agents"); Subagents **minen andere ARTEX-Repos** nach Pipelines und
legen Branches an; am Ende eine HTML-Auswertung.

## Architektur-Entscheidung (die zentrale)
Das Modell **steuert nicht** — der Harness macht alle HTTP-Requests deterministisch und
scope-geprüft (`al_curl`), das Modell **bewertet nur** die erfassten Belege gegen eine
winzige klassenspezifische Checkliste und gibt JSON aus. Das umgeht genau das Problem, an
dem Mode 1 (voller ARTEX, ~19k-Token-Prompt) auf dem lokalen CPU-Modell scheiterte:
„Modell rambelt/callt keine Tools" und ~25 Min Prompt-Ingestion pro Turn. Ergebnis: kleine
Prompts (~1,5–3k Token), Sekunden statt Minuten, und ein hartes Sicherheitsnetz (Scope-Gate).

## Pipeline
`al-recon → al-chunks → al-probe (deterministisch) → al-check (LLM) → al-verify (LLM) → al-report`
+ `al-eval` (misst gegen Ground-Truth) + `al-improve` (Self-Improve-Loop-Evaluator).
Datei-verkettet, wiederaufsetzbar, jede Stufe einzeln lauffähig.

## Die 25 Klassen (auf main)
Registry in `lib/classes.sh` (je `applies_`/`probe_`), Checklisten `prompts/check-<slug>.txt`,
Docs `docs/classes/<slug>.md`. Slugs: cors, sec-headers, cookie-flags, http-methods,
info-leak, exposed-files, dir-listing, open-redirect, reflected-xss, sqli-error,
path-traversal, command-injection, host-header, secrets-in-js, missing-sri, mixed-content,
verbose-errors, graphql-introspection, auth-missing, idor, api-pii-leak, cache-sensitive,
clickjacking, csrf, rate-limit.

## Testlabor & Messmethode
`testlab/vulnbox.py` = absichtlich verwundbares Ziel (nur 127.0.0.1), je eine gepflanzte
Lücke pro Klasse; `testlab/ground-truth.json` = Messwahrheit. `al-eval` misst:
- **Proben-Recall**: hat der (LLM-freie) Harness die Signatur der gepflanzten Lücke erfasst?
- **Funde-Recall**: hat das LLM die Primär-Lücke je Klasse als Fund gemeldet?
- **Geerdetheit**: steht der zitierte Beweis wirklich in der Evidence? (Anti-Halluzination;
  alphanumerischer Vergleich, robust gegen Quote-/Escape-Artefakte des Modells.)

## Zwischenstände / Messungen
- **Deterministische Proben: 22/22** gepflanzte Signaturen erfasst (alle probe_gradable-Klassen).
- **LLM-Backend**: host-`llama-server` (Nimble-9B-Q8, OpenAI-kompatibel, 127.0.0.1:8099).
  Befund: Nimble ist ein Reasoning-Modell → ohne `reasoning_effort=none` verbraucht das Denken
  das ganze Token-Budget (263s, kein Output). Mit Reasoning aus: saubere JSON-Funde, ~26s/Happen.
- **Fixe unterwegs**: al-probe gegen Einzel-Probe-Fehler abgehärtet (ein curl-Fehler brach vorher
  den ganzen Lauf ab); XSS-Canary URL-kodiert; robuste JSON-Extraktion (`al_extract_json`);
  Groundedness alphanumerisch (Modell liefert `beweis` manchmal als Array).
- **Baseline-Lauf (alle 95 Happen, LLM, Reasoning aus)**: 59 Funde, 0 unparsbar.
  **Funde-Recall 18/25 (72%)**, **Geerdet 55/59 (93%)**, 4 halluziniert, **F1 0.81**,
  33 grounded Bonus-Funde außerhalb der GT-Primärliste. Verpasste Primär-Lücken (7):
  api-pii-leak@/api/users, csrf@/account/email, dir-listing@/files/, exposed-files@/,
  host-header@/reset, idor@/api/order, open-redirect@/go.
- **Thermik**: acpitz stieg am Baseline-Ende kurz auf 85°C; Thermo-Wächter stoppte
  `llama-server` automatisch (SIGSTOP), Temp fiel sofort. Danach auf 8 Threads reduziert
  und Schwelle auf STOP 78/CONT 68 (Polling 8s) gesenkt → bleibt klar unter 85°C.
- **Self-Improve-Loop**: Diagnose der 7+ Problem-Klassen mit `al-improve` (Grund je Klasse),
  dann Optimizer-Subagents schärfen die Prompts, Re-Messung behält/verwirft. _läuft._

## Subagents
- **Doku-Sub** (sonnet): 25 Klassen-Docs + Index in `docs/classes/`. ✓
- **Mining-Sub** (sonnet): andere ARTEX-/Pentest-Repos gesichtet (BaaRai/ARTEX & Forks,
  nuclei-templates als Ideengeber), **6 neue Klassen** destilliert und als Branch
  `mined/web-vulns-extra` gepusht: ssti, crlf-injection, nosql-injection, mass-assignment,
  jwt-weak, cache-deception. Proben nutzen `al_curl` (scope-sicher), eigene Formulierung
  (AGPL beachtet). Reviewed, bereit zum Merge nach Freigabe. ✓

## Lizenz / Sicherheit
Konzepte aus ARTEX (AGPL-3.0) nur in eigenen Worten destilliert, kein Code 1:1. vulnbox nur
127.0.0.1. Scope-Allowlist Pflicht für jeden Lauf. Repo privat (Saos-EBB/ARTEXLight).
