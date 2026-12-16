# AGENTS.md – ARTEXLight

Schlanke Pentest-Pipeline für lokales Qwen. Bash-Schritte + ein Python-Report + pi fürs Modell.

## Architektur (wichtig)
- **Datei-verkettet, kein Prozess hält Zustand**: jede Stufe liest/schreibt Dateien in `$AL_OUT`.
- **Das Modell steuert NICHT.** Der Harness macht alle HTTP-Requests (`al_curl`, scope-geprüft);
  das Modell (`al_pi_analyse`, `pi --no-tools`) bewertet nur Belege → JSON. Diese Trennung ist
  bewusst (Mode-1 scheiterte an „Modell callt keine Tools"). Nicht aufweichen.
- **Scope-Gate ist Pflicht und das einzige Sicherheitsnetz** (ARTEX' Target-Gate-Ersatz):
  `al_in_scope` in `lib/common.sh`, Allowlist-Datei via `--scope`. Jeder ausgehende Request
  MUSS durch `al_curl`. Nie direkt `curl` in einer Stufe.

## Dateien
- `bin/artexlight` – Treiber (parst Args, setzt `AL_*`-Env, ruft die Stufen).
- `bin/al-recon|al-chunks|al-probe|al-check|al-verify|al-report` – die Stufen (einzeln lauffähig).
- `lib/common.sh` – `al_in_scope`, `al_curl`, `al_pi_analyse`, Logging.
- `prompts/check-<klasse>.txt`, `prompts/verify.txt` – Mini-Prompts (klein halten!).
- `scope/allowlist.example` – Vorlage; echte `scope/allowlist` ist gitignored.

## Env-Vertrag zwischen den Stufen
`AL_ROOT, AL_OUT, AL_TARGET, AL_SCOPE, AL_CLASSES, AL_SEED, AL_MAXCHUNKS, AL_NOVERIFY`.

## Neue Vuln-Klasse hinzufügen
1. `prompts/check-<klasse>.txt` (kompakt, eine Klasse, JSON-Ausgabeformat wie bei `headers`).
2. `gilt_fuer()` in `bin/al-chunks` (Indikator, wann der Endpunkt Kandidat ist).
3. Probe in `bin/al-probe` (deterministische `al_curl`-Requests für die Klasse).
Danach an EINEM Endpunkt kalibrieren (Fehlalarm-/Unparsbarquote), erst dann breit laufen lassen.

## Regeln
- JSON-Ausgaben strikt einzeilig halten; `al-report` toleriert Prosa, zählt aber Unparsbares.
- Prompts klein halten (Ziel ~1,5–3k Token) – das ist der ganze Sinn gegenüber ARTEX.
- Nur gegen Ziele in der Allowlist. Nichts committen, was Lauf-Artefakte/echte Scopes enthält.
