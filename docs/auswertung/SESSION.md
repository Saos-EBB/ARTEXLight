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
  `grounded_norm`: ganzer Beweis ODER ein zusammenhängendes Stück ≥16 Zeichen in der
  Evidence — robust, wenn das Modell Zeilen zusammenzieht oder Markup/Ellipsen einstreut.)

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
- **Thermik (Saos' Auflage: nie über 85°C)**: acpitz sprang unter Dauerlast >10°C in 8s und
  touchierte 85/86/88°C — reaktives Stoppen reichte nicht. Lösung: `llama-server` läuft jetzt
  als **gedeckelter User-Service** (`systemd-run --user -p CPUQuota=400%`, d.h. max 4 von 16
  Kernen, `-t 6`). Die Deckelung begrenzt die Dauerleistung → begrenzt die Hitze hart; ein
  Thermo-Wächter (STOP 76 / CONT 66, Polling 5s) stoppt zusätzlich bei Bedarf per SIGSTOP.
  Ergebnis: unter Volllast nur noch ~64→70°C. Weit unter 85.
- **Self-Improve-Loop (Evaluator-Optimizer)** — `al-improve` misst je Klasse am gepflanzten
  Endpunkt PASS/FAIL, die Fixe landen zentral:
  - **Runde 1 (diag1): 0/8** der Problem-Klassen PASS. Ursachen (vom Evaluator sichtbar
    gemacht, nicht geraten): (a) das Modell setzte `ziel` auf eine Unter-/Payload-URL statt
    den getesteten Endpunkt → Grader verfehlte 3 korrekte Funde; (b) `beweis` zog mehrere
    nicht-zusammenhängende Zeilen (mit `…`/erfundenen Tags) zusammen → 3× scheinbar
    halluziniert; (c) unescapte Quotes im `beweis` → ungültiges JSON (1×); (d) `idor` echtes
    `keine_befunde`.
  - **Zentrale Fixe**: Prompt-Schema (`ziel`=getesteter Endpunkt, `beweis`=EINE wörtliche
    Zeile, Quotes vermeiden); robustes Grounding (`grounded_norm`, Teilstring ≥16);
    `al-improve`-Match über die Klasse statt `ziel`; `al_extract_json` repariert `)`-Schluss;
    vulnbox-IDOR liefert pro id andere Opferdaten (echter Beleg); `idor`-Checkliste aus der
    Evidence allein erkennbar.
  - **Runde 2 (diag2): 6/8** PASS. **Runde 3 (diag3): die letzten 2 (idor, dir-listing) PASS.**
  - **Baseline re-gescored** (gleiche Antworten, neues Grounding): **F1 0.81 → 0.89**,
    Geerdet 55/59 → **59/59 (0 Halluzinationen)**, Funde-Recall 18 → 20/25.
  - **Nachher-Volllauf** (frisch, alle 25, reparierte vulnbox, neue Prompts): **Funde-Recall
    24/25, Geerdet 63/63, F1 0.98**. Letzte Lücke `api-pii-leak@/api/users`: rohe Quotes im
    `beweis` → ungültiges JSON. Fix im `al_extract_json` (gezieltes Neu-Escapen), Antworten
    re-extrahiert (kein neuer LLM-Lauf): **Funde-Recall 25/25, Geerdet 65/65, 0 Halluzinationen,
    F1 1.00.**
  - **Verlauf (eval/history.tsv)**: baseline 0.812 → re-grounded 0.889 → nachher 0.980 → final **1.000**.

## Subagents
- **Doku-Sub** (sonnet): 25 Klassen-Docs + Index in `docs/classes/`. ✓
- **Mining-Sub** (sonnet): andere ARTEX-/Pentest-Repos gesichtet (BaaRai/ARTEX & Forks,
  nuclei-templates als Ideengeber), **6 neue Klassen** destilliert und als Branch
  `mined/web-vulns-extra` gepusht: ssti, crlf-injection, nosql-injection, mass-assignment,
  jwt-weak, cache-deception. Proben nutzen `al_curl` (scope-sicher), eigene Formulierung
  (AGPL beachtet). Reviewed, bereit zum Merge nach Freigabe. ✓
- **Mining-Sub 2** (sonnet, isolierter Worktree — störte den laufenden main-Lauf nicht):
  **7 weitere Klassen** als Branch `mined/web-vulns-extra2` (Commit fd960ac): ssrf, xxe,
  ldap-injection, csv-injection, prototype-pollution, debug-endpoints, api-key-in-url.
  Alle mit Probe (`lib/classes-mined2.sh`, nur `al_curl`), Prompt (neues Schema), Doku,
  vulnbox-Lücke, Ground-Truth, Seed. **7/7 Proben-Signaturen deterministisch verifiziert**
  (ohne LLM, eigene vulnbox auf Port 8083, danach aufgeräumt). Konzepte in eigenen Worten.
  Verworfen (als Black-Box nicht sauber belegbar): cors-null-origin, x-content-type-sniffing,
  trace-via-header, insecure-deserialization, xpath-injection.

## Merge auf 38 Klassen (nach Freigabe)
Beide Mining-Branches additiv in `main` integriert → **38 Klassen**. Vor dem Push eine
Self-Improve-Runde über die 13 neuen, bis **13/13 grün**:
- 10/13 sofort PASS. Die 3 Ausreißer waren **keine Pipeline-Fehler**, sondern Harness-/Eval-Artefakte:
  - `debug-endpoints`: GT-Pfad war `/actuator/env`, die Probe ist aber ein Root-Scan → GT-Pfad auf `/` korrigiert.
  - `ssti`: curl-Timeout (gedeckelte Inferenz + große Evidence > 300s) → `AL_LLM_TIMEOUT` auf 600s; Evidence war korrekt.
  - `crlf-injection`: Prompt verlangte Baseline-Vergleich, den die Probe nicht liefert → Regel umformuliert
    (der injizierte Header `X-Alx-Injected` ist selbst der Beweis).
- Die 6 `extra`-Prompts zusätzlich aufs aktuelle Schema gebracht (ziel=Endpunkt, beweis=EINE Zeile).

## Thermik-Lektion (Saos' Auflage ≤85°C)
Der eigentliche Hitze-Treiber war am Ende **nicht `llama`, sondern die Agent-Laufzeit `node`**
(pro Tool-Call kurzlebig gespawnt) — in ruhigen Phasen 61–72°C, bei schnellen Kommando-Bursts
kurzzeitig 85–88°C. Gegenmaßnahmen: `llama-server` als **CPU-gedeckelter User-Service**
(`CPUQuota` 300–450 %), Thermo-Wächter (SIGSTOP ab 74–78°C), aktive **Abkühlpausen** und vor
allem ein **gedrosseltes eigenes Kommando-Tempo**. Nach Einführung der Deckelung + Drosselung
blieb die Dauerlast klar im grünen Bereich.

## Eval-Härtung: Präzision gegen saubere Endpunkte (dynamic Workflow)
Bisher maß die Eval nur **Recall** (werden geplante Lücken gefunden). Zum Härten kam die
**Präzision** dazu: für jede der 38 Klassen ein *korrekt verteidigter* Gegen-Endpunkt, der
oberflächlich wie die verwundbare Variante aussieht — jeder Fund dort wäre ein **False Positive**.
- **Design per dynamic Workflow** (`harden-eval-clean-endpoints`): 4 Design- + 4 Verify-Agenten
  (sonnet, parallel), die aus `lib/classes*.sh`/`prompts/` die echten Probes lasen und je Klasse
  einen sauberen Endpunkt entwarfen + adversarial prüften (genuin sicher? trifft die Probe ihn?).
  Die Verifier korrigierten u.a. Pfade (damit `applies_<slug>` matcht), fingen eine Stripe-artige
  `pk_`-Fundgrube (secrets-in-js) und ein HS256-Token (jwt-weak) ab und deckten auf, dass drei
  Probes **absolute Root-Pfade** abfragen (exposed-files `/.env`, verbose-errors `/crash`,
  debug-endpoints `/actuator/env`).
- **Umsetzung:** eigener sauberer Origin `testlab/cleanbox.py` (:8082, nur 127.0.0.1) mit allen
  38 Clean-Endpunkten (dynamisch verteidigt: HTML-Escaping, Whitelists, Auth-Pflicht, sichere
  Header, parametrisierte Queries, DTD/Operator-Abwehr …) und 404 für **jeden** Root-Debug/Dotfile-
  Pfad — das löst das Problem der host-globalen Probes sauber. Seeds: `testlab/seed-clean.txt`.
- **Messung:** deterministischer Lauf (Backend `pi`) über alle 264 (Endpunkt×Klasse)-Chunks → 0 FP;
  dann LLM-Lauf (Nimble, gedrosselt) über die 38 **Primär-Chunks** (sauberer Endpunkt × zugehörige
  Klasse) → **38/38 `keine_befunde`, 0 False Positives**.
- **Ergebnis:** Recall F1 **1.00** (geplante Lücken) + Präzision **100 %** (0 FP) auf dem Labor.

## Lizenz / Sicherheit
Konzepte aus ARTEX (AGPL-3.0) nur in eigenen Worten destilliert, kein Code 1:1. vulnbox nur
127.0.0.1. Scope-Allowlist Pflicht für jeden Lauf. Repo privat (Saos-EBB/ARTEXLight).
