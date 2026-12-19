[🇬🇧 English](README.md) · 🇩🇪 Deutsch

# ARTEXLight

Ein schlanker, datei-verketteter Web-Security-Checker für **lokale LLMs**. Ein deterministischer Harness schickt alle Requests; das Modell bewertet nur die erfassten Belege. Gebaut zum Härten **meiner eigenen Software**.

> **Nur für autorisierte Tests.** Nur gegen Systeme einsetzen, die dir gehören oder für die du eine ausdrückliche schriftliche Erlaubnis hast, am besten gegen eine Kopie. Jeder Request läuft durch eine Pflicht-Allowlist; nichts außerhalb wird je kontaktiert. Das ist ein Werkzeug zum Härten und Erkennen, keine Angriffsanleitung.

## Warum / Was ich gebaut habe / Der schwere Teil / Als Nächstes

- **Warum:** Der volle ARTEX-Agent (AGPL-3.0, Go) gegen eine Test-App auf einem lokalen quantisierten Modell (CPU, rund 5 Tok/s, gemessen in meiner Sandbox, siehe `docs/auswertung/SESSION.md`) war unbrauchbar. Sein monolithischer Worker-Prompt hat etwa 19.000 Token; allein das Einlesen dauerte rund 25 Minuten pro Turn. Im ersten Modus („Modell steuert“) rambelte das Modell außerdem, statt Tools aufzurufen.
- **Was ich gebaut habe:** eine schlanke, datei-verkettete Pipeline in Bash. Der Harness macht jeden HTTP-Request deterministisch über eine einzige scope-geprüfte Funktion (`al_curl`). Das Modell bekommt keine Tools: pro Endpunkt x Vuln-Klasse erhält es einen kleinen Checklisten-Prompt (ca. 1,5 bis 3k Token) plus die erfassten Request/Response-Belege und antwortet mit einer JSON-Zeile. 38 Vuln-Klassen, je mit eigener Probe, eigenem Prompt und eigener Doku.
- **Der schwere Teil:** ein kleines lokales Modell dazu zu bringen, *korrekte, belegte* Funde zu liefern. Die ersten Läufe (nur deterministisch bzw. in Scheiben) lagen bei F1 0,00 bis 0,07. Die volle Baseline kam auf F1 0,81, aber mit 4 halluzinierten Funden. Ich habe ein Eval mit Ground-Truth gebaut (ein absichtlich verwundbares Labor mit je einer gepflanzten Lücke pro Klasse, dazu ein sauberes Gegenstück, das null Funde liefern muss) und darauf einen Evaluator/Optimizer-Loop. Die Fixes waren Prompt-Regeln (`ziel`/`beweis` müssen exakt sein), JSON-Reparatur für kaputte Modell-Ausgaben und eine Geerdetheits-Prüfung, dass jeder zitierte Beweis wirklich in der Evidenz steht. Ergebnis auf den 25 Ursprungsklassen gegen das Labor: F1 von 0,00 auf 1,00, 25/25 gefunden, 65/65 Beweise geerdet, 0 False Positives am sauberen Ziel (`eval/history.tsv`, `docs/auswertung/`). Die 13 erweiterten Klassen (SSTI bis Zugangsdaten in der URL) habe ich später mit eigenen Proben, Prompts und Docs neu geschrieben; ihre Proben erfassen alle gepflanzten Lücken (Proben-Recall 35/35), ein kompletter Modell-Lauf darauf steht noch aus. Diese Zahlen messen mein eigenes Testlabor, keine realen Anwendungen.
- **Als Nächstes:** ein kompletter Modell-Lauf auf den 13 neu geschriebenen Klassen, mehr Klassen, ein authentifizierter Crawl gegen eine echte App (mein [myWebLib](https://github.com/Saos-EBB/myWebLib)) und weitere lokale Modelle.

## Funktionsweise

```
recon   (al-recon)   kein LLM  Endpunkte sammeln              -> recon/endpoints.tsv
chunks  (al-chunks)  kein LLM  1 Happen = Endpunkt x Klasse   -> happen/<klasse>__<hash>.txt
probe   (al-probe)   kein LLM  deterministische HTTP-Proben   -> ergebnisse/<id>.evidence.txt
check   (al-check)   LLM       Belege gegen Checkliste        -> ergebnisse/<id>.answer.jsonl
verify  (al-verify)  LLM       Gegen-Check nur bei Verdacht   -> ergebnisse/<id>.verified.jsonl
report  (al-report)  kein LLM  Dedupe + Anti-Halluzination   -> report.md + findings.json
```

Jede Stufe liest und schreibt Dateien in `$AL_OUT`, ist einzeln aufrufbar und setzt über `fortschritt.tsv` wieder auf. Kein Prozess hält Zustand.

## Features

- Das Modell steuert nicht. Alle Requests sind deterministisch und scope-geprüft; das Modell sieht nur Belege.
- Pflicht-Scope-Allowlist (`--scope`); die einzige Engstelle `al_curl` erzwingt sie.
- 38 Vuln-Klassen als Registry (`lib/classes.sh`): CORS, Security-Header, Cookie-Flags, Open Redirect, Reflected XSS, SQLi-Error, Path Traversal, Command Injection, SSRF, XXE, IDOR, JWT, SSTI, CSRF, Rate Limit u. a. (siehe `docs/classes/README.md`).
- Anti-Halluzination: Funde bleiben nur, wenn der zitierte Beweis in der Evidenz steht (alphanumerisch, teilstring-basiert).
- Eval-Harness und Self-Improve-Loop: Proben-Recall, Funde-Recall, Geerdetheit, F1 sowie ein Präzisionstest gegen einen sauberen Origin.
- Optionaler authentifizierter Crawl über `--cookie` und `--header` (Werte bleiben aus der Evidenz), siehe `docs/auth-crawl.md`.
- Backends: beliebiger OpenAI-kompatibler Endpunkt (`AL_BACKEND=llm`, Standard llama-server auf `127.0.0.1:8099`) oder ein Sandbox-Router (`pi`).

## Tech-Stack

Bash (Pipeline, Proben), Python 3 Standardbibliothek (Testlabor, Auswertung), curl, ein lokaler llama.cpp-Server mit einem Reasoning-fähigen Modell (Reasoning für Tempo per `AL_LLM_REASONING=none` aus).

## Schnellstart

```bash
# 1) Absichtlich verwundbares Testlabor starten (bindet nur an 127.0.0.1)
python3 testlab/vulnbox.py 8081 &

# 2) Lauf dagegen (braucht einen lokalen OpenAI-kompatiblen Server, siehe AL_LLM_URL)
AL_BACKEND=llm bin/artexlight --target http://127.0.0.1:8081 \
  --scope scope/testlab --seed testlab/seed-endpoints.txt \
  --classes all --out /tmp/run

# 3) Gegen die Ground-Truth auswerten
AL_OUT=/tmp/run bin/al-eval --label erster-lauf

# 4) Präzisionscheck: der saubere Origin muss 0 Funde liefern
python3 testlab/cleanbox.py 8082 &
AL_BACKEND=llm bin/artexlight --target http://127.0.0.1:8082 \
  --scope scope/testlab --seed testlab/seed-clean.txt --classes all --out /tmp/run-clean
```

`--scope <Datei>` ist Pflicht (`scope/allowlist.example` kopieren). Env-Vertrag: `AL_ROOT, AL_OUT, AL_TARGET, AL_SCOPE, AL_CLASSES, AL_SEED, AL_MAXCHUNKS, AL_NOVERIFY, AL_BACKEND, AL_LLM_URL, AL_LLM_MODEL, AL_LLM_REASONING, AL_LLM_MAXTOK, AL_LLM_TEMP`.

## Projektstruktur

```
bin/        Pipeline-Stufen (al-*), Treiber (artexlight), al-eval, al-improve, al-html
lib/        common.sh (Scope-Gate, LLM-Call, JSON-Reparatur, Grounding), classes.sh (Registry)
prompts/    ein kleiner Checklisten-Prompt pro Klasse
docs/       Klassen-Doku, authentifizierter Crawl, Auswertung
testlab/    vulnbox.py, cleanbox.py, ground-truth.json, Seeds
scope/      Allowlist-Beispiel
```

Neue Klasse = ein Slug plus vier Dinge: `applies_/probe_` in `lib/classes.sh`, `prompts/check-<slug>.txt`, `docs/classes/<slug>.md`, optional eine gepflanzte Lücke im Testlabor.

## Herkunft

Das Konzept wurde aus einer Analyse von ARTEX (AGPL-3.0) abgeleitet und von Grund auf in eigenen Worten und in einer anderen Sprache neu geschrieben; es ist kein ARTEX-Code enthalten.

## Wie es entstanden ist

Gebaut mit Claude Code als Helfer. Ich entscheide, prüfe und teste.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
