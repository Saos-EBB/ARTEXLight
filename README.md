🇬🇧 English · [🇩🇪 Deutsch](README.de.md)

# ARTEXLight

A lean, file-chained web security checker for **local LLMs**. A deterministic harness sends all requests; the model only judges the captured evidence. Built to harden **my own software**.

> **Authorized use only.** Run it against systems you own or have explicit written permission to test, preferably against a copy. Every request goes through a mandatory scope allowlist; nothing outside it is ever contacted. This is a hardening and detection tool, not an attack guide.

## Why / What I built / The hard part / Next

- **Why:** Running the full ARTEX agent (AGPL-3.0, Go) against a test app on a local quantized model (CPU, about 5 tok/s, measured in my sandbox, see `docs/auswertung/SESSION.md`) was unusable. Its monolithic worker prompt is about 19,000 tokens, so ingesting it alone took about 25 minutes per turn. In my first mode ("model steers"), the model also kept rambling instead of calling tools.
- **What I built:** a slim, file-chained pipeline in Bash. The harness makes every HTTP request deterministically through one scope-checked function (`al_curl`). The model gets no tools: for each endpoint x vulnerability class it receives a small checklist prompt (about 1.5 to 3k tokens) plus the captured request/response evidence and answers with one JSON line. 38 vulnerability classes, each with its own probe, prompt and doc page.
- **The hard part:** making a small local model produce *correct, grounded* findings. The first deterministic-only and sliced runs scored F1 0.00 to 0.07. The full baseline reached F1 0.81 but with 4 hallucinated findings. I built an eval harness with ground truth (a deliberately vulnerable lab with one planted flaw per class, plus a clean counterpart that must yield zero findings) and an evaluator/optimizer loop on top. Fixes were prompt rules (`ziel`/`beweis` must be exact), JSON repair for malformed model output, and a groundedness check that every cited proof really appears in the evidence. Result on the 25 original classes against the lab: F1 0.00 to 1.00, 25/25 found, 65/65 proofs grounded, 0 false positives on the clean target (`eval/history.tsv`, `docs/auswertung/`). The 13 extended classes (SSTI to API keys in URLs) were rewritten later with their own probes, prompts and docs; their probes capture all planted flaws (probe recall 35/35), an end-to-end model run on them is still open. These numbers measure my own planted test lab, not real-world applications.
- **Next:** an end-to-end model run on the 13 rewritten classes, more classes, an authenticated crawl against a real app (my own [myWebLib](https://github.com/Saos-EBB/myWebLib)) and more local models.

## How it works

```
recon   (al-recon)   no LLM   collect endpoints          -> recon/endpoints.tsv
chunks  (al-chunks)  no LLM   1 chunk = endpoint x class -> happen/<class>__<hash>.txt
probe   (al-probe)   no LLM   deterministic HTTP probes  -> results/<id>.evidence.txt
check   (al-check)   LLM      judge evidence vs checklist -> results/<id>.answer.jsonl
verify  (al-verify)  LLM      second look, suspects only  -> results/<id>.verified.jsonl
report  (al-report)  no LLM   dedupe + anti-hallucination -> report.md + findings.json
```

Every stage reads and writes files in `$AL_OUT`, can be run on its own and resumes from `fortschritt.tsv`. No process holds state.

## Features

- The model does not steer. All requests are deterministic and scope-checked; the model sees evidence only.
- Mandatory scope allowlist (`--scope`); the single choke point `al_curl` enforces it.
- 38 vulnerability classes as a registry (`lib/classes.sh`): CORS, security headers, cookie flags, open redirect, reflected XSS, SQLi error, path traversal, command injection, SSRF, XXE, IDOR, JWT, SSTI, CSRF, rate limit, and more (see `docs/classes/README.md`).
- Anti-hallucination: findings are only kept if the quoted proof is found in the evidence (alphanumeric, substring based).
- Eval harness and self-improve loop: probe recall, finding recall, groundedness, F1, plus a precision test against a clean origin.
- Optional authenticated crawl via `--cookie` and `--header` (values stay out of the evidence), see `docs/auth-crawl.md`.
- Backends: any OpenAI-compatible endpoint (`AL_BACKEND=llm`, default llama-server on `127.0.0.1:8099`) or a sandbox router (`pi`).

## Tech stack

Bash (pipeline, probes), Python 3 standard library (test lab, evaluation), curl, a local llama.cpp server with a reasoning-capable model (reasoning switched off for speed via `AL_LLM_REASONING=none`).

## Quick start

```bash
# 1) Start the deliberately vulnerable test lab (binds to 127.0.0.1 only)
python3 testlab/vulnbox.py 8081 &

# 2) Run against it (needs a local OpenAI-compatible server, see AL_LLM_URL)
AL_BACKEND=llm bin/artexlight --target http://127.0.0.1:8081 \
  --scope scope/testlab --seed testlab/seed-endpoints.txt \
  --classes all --out /tmp/run

# 3) Evaluate against ground truth
AL_OUT=/tmp/run bin/al-eval --label first-run

# 4) Precision check: the clean origin must yield 0 findings
python3 testlab/cleanbox.py 8082 &
AL_BACKEND=llm bin/artexlight --target http://127.0.0.1:8082 \
  --scope scope/testlab --seed testlab/seed-clean.txt --classes all --out /tmp/run-clean
```

`--scope <file>` is mandatory (copy `scope/allowlist.example`). Environment contract: `AL_ROOT, AL_OUT, AL_TARGET, AL_SCOPE, AL_CLASSES, AL_SEED, AL_MAXCHUNKS, AL_NOVERIFY, AL_BACKEND, AL_LLM_URL, AL_LLM_MODEL, AL_LLM_REASONING, AL_LLM_MAXTOK, AL_LLM_TEMP`.

## Project layout

```
bin/        pipeline stages (al-*), driver (artexlight), al-eval, al-improve, al-html
lib/        common.sh (scope gate, LLM call, JSON repair, grounding), classes.sh (registry)
prompts/    one small checklist prompt per class
docs/       per-class docs, authenticated crawl, evaluation log
testlab/    vulnbox.py, cleanbox.py, ground-truth.json, seeds
scope/      allowlist example
```

Adding a class = a slug plus four things: `applies_/probe_` in `lib/classes.sh`, `prompts/check-<slug>.txt`, `docs/classes/<slug>.md`, optionally a planted flaw in the test lab.

## Origin

The concept was distilled from an analysis of ARTEX (AGPL-3.0) and rewritten from scratch in my own words and in a different language; no ARTEX code is included.

## How it was made

Built with Claude Code as a helper. I decide, review and test.

## License

MIT, see [LICENSE](LICENSE).
