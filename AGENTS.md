# AGENTS.md – ARTEXLight

Schlanke Black-Box-Pentest-Pipeline für ein lokales LLM. Bash-Stufen + Python-Report.
Eine abgespeckte ARTEX-Alternative: statt eines ~19k-Token-Monolith-Prompts viele
winzige, fokussierte Checks (eine Vuln-Klasse pro Prompt).

## Architektur (wichtig, nicht aufweichen)
- **Datei-verkettet, kein Prozess hält Zustand**: jede Stufe liest/schreibt Dateien in `$AL_OUT`.
- **Das Modell STEUERT NICHT.** Der Harness macht alle HTTP-Requests DETERMINISTISCH
  (`al_curl`, scope-geprüft); das Modell (`al_analyse`, ohne Tools) bewertet NUR die
  erfassten Request/Response-Belege und gibt JSON aus. Diese Trennung ist bewusst
  (Mode-1 scheiterte daran, dass das Modell keine Tools callte / rambelte).
- **Scope-Gate ist Pflicht und das einzige Sicherheitsnetz** (ersetzt ARTEX' Target-Gate):
  `al_in_scope` in `lib/common.sh`, Allowlist via `--scope`. Jeder ausgehende Request MUSS
  durch `al_curl`. Nie direkt `curl` in einer Stufe/Probe.

## Pipeline-Stufen (bin/, einzeln lauffähig, wiederaufsetzbar)
`al-recon` (Endpunkte) → `al-chunks` (1 Happen = Endpunkt×Klasse) → `al-probe`
(deterministische Proben → Evidence) → `al-check` (LLM bewertet Evidence → Funde-JSON)
→ `al-verify` (LLM-Gegencheck nur bei Verdacht) → `al-report` (Dedupe+Anti-Hallu+report.md).
`bin/artexlight` ist der Treiber. `bin/al-eval` misst gegen eine Ground-Truth,
`bin/al-improve` tunt Prompts gegen das Eval (Self-Improve-Loop).

## Klassen-Registry (so kommen neue Klassen rein)
Eine Vuln-Klasse = ein Slug + VIER Dinge:
1. `applies_<slug>()` + `probe_<slug>()` in `lib/classes.sh`
   (Kontrakt `$1=url $2=method $3=params`; probe schreibt Belege nach stdout, nur via `al_curl`).
2. `prompts/check-<slug>.txt` – kompakte LLM-Checkliste, festes JSON-Schema (unten).
3. `docs/classes/<slug>.md` – deutsche Doku.
4. optional: gepflanzte Lücke in `testlab/vulnbox.py` + Eintrag `testlab/ground-truth.json`.
`al-chunks`/`al-probe` dispatchen automatisch (Slug→Funktion, `-`→`_`). `AL_ALL_CLASSES`
in `lib/classes.sh` listet alle Slugs; `--classes all` nimmt sie. Scaffolder: `testlab/mk-prompts.sh`.

## LLM-Backend
`AL_BACKEND=pi` (Sandbox-Router, Default) oder `llm` (OpenAI-Endpoint `AL_LLM_URL`,
Default host-llama-server `127.0.0.1:8099`). Reasoning-Modelle: `AL_LLM_REASONING=none`
schaltet Denken ab (schnell; sonst frisst Reasoning das Budget). `al_extract_json`
repariert fehlende Klammern/Arrays; Groundedness wird alphanumerisch und
teilstring-basiert geprüft (`grounded_norm`: ganzer Beweis ODER ein zusammenhängendes
Stück ≥16 Zeichen in der Evidence) – robust, wenn das Modell Zeilen zusammenzieht
oder Markup/Ellipsen einstreut.

## JSON-Schema der Funde (muss `al-report`/`al-verify` passen)
`{"ziel","klasse","verdacht":true,"schwere","kategorie","beschreibung","angriff","beweis","fix","confidence"}`
oder Leer-Zeile `{"ziel","klasse","keine_befunde":true}`. `ziel` MUSS exakt der getestete
Endpunkt sein (das „Endpoint under test:"-URL), nicht eine Unter-/Payload-URL aus der
Evidence. `beweis` MUSS EINE zusammenhängende Zeile wörtlich aus der Evidence sein
(keine Ellipsen, keine zusammengezogenen Zeilen; rohe Quotes durch einfache ersetzen).

## Testlabor & Eval (Self-Improve)
`testlab/vulnbox.py` = absichtlich verwundbares Ziel (nur 127.0.0.1), je eine gepflanzte
Lücke pro Klasse; `testlab/ground-truth.json` = Messwahrheit (Signatur je Lücke).
`al-eval`: Proben-Recall (hat der Harness die Signatur erfasst) + Funde-Recall (Primär-
Lücken gefunden) + Geerdetheit (Beweis steht wirklich in der Evidence = Anti-Halluzination).

## Env-Vertrag
`AL_ROOT, AL_OUT, AL_TARGET, AL_SCOPE, AL_CLASSES, AL_SEED, AL_MAXCHUNKS, AL_NOVERIFY,
AL_BACKEND, AL_LLM_URL, AL_LLM_MODEL, AL_LLM_REASONING, AL_LLM_MAXTOK, AL_LLM_TEMP`.
Authentifizierter Crawl (optional): `AL_COOKIE` (Cookie-String od. Jar-Datei) und
`AL_HEADERS` (Zusatz-Header, einer je Zeile) – `al_curl` hängt sie global an JEDEN
Request, Werte bleiben aus der Evidence. Treiber: `--cookie`, `--header` (wiederholbar).
Siehe `docs/auth-crawl.md`.

## Regeln
- JSON strikt einzeilig. Prompts klein halten (~1,5–3k Token) – das ist der Sinn.
- Nur gegen Ziele in der Allowlist. Nichts committen, was Lauf-Artefakte/echte Scopes enthält.
- Konzepte aus ARTEX (AGPL) nur in eigenen Worten destillieren, nie 1:1 kopieren.
