# =============================================================================
# ARTEXLight – lib/common.sh  (gemeinsame Funktionen, wird ge-sourct)
# =============================================================================
# Kein eigenes set -e hier – die aufrufenden bin/* setzen das selbst.
# Erwartet: AL_OUT (Lauf-Verzeichnis), AL_SCOPE (Allowlist-Datei).
# =============================================================================

AL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

al_log()  { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
al_die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------- al_extract_json
# Zieht aus einer Modell-Textantwort die JSON-Fund-Zeilen (eine je Zeile).
# Tolerant: repariert fehlende schließende Klammern / Trailing-Komma, parst
# strikt (nur echtes JSON kommt durch), dedupliziert. <infile> -> <outfile>.
al_extract_json() {
  python3 -I - "$1" "$2" <<'PY'
import sys,json,re
inf,out=sys.argv[1],sys.argv[2]
txt=open(inf,encoding="utf-8",errors="replace").read()
def tryparse(s):
    variants=[s]
    if s.rstrip().endswith(")"):        # Modell schliesst Objekt manchmal mit ) statt }
        variants.append(s.rstrip()[:-1]+"}")
    # beweis enthaelt oft rohe (unescapte) Quotes aus JSON-Evidence -> ungueltiges JSON.
    # Festes Schema: beweis steht zwischen "beweis":" und ","fix": -> Wert neu escapen.
    m=re.search(r'("beweis":")(.*?)(",\s*"fix":)', s, re.S)
    if m:
        inner=m.group(2); esc=inner.replace("\\","\\\\").replace('"','\\"')
        if esc!=inner:
            variants.append(s[:m.start(2)]+esc+s[m.start(3):])
    for v in variants:
        cands=[v, v.rstrip(","), v+"}", v.rstrip(",")+"}", v+'"}', v+"}}"]
        ob,cb=v.count("{"),v.count("}")
        if ob>cb: cands.append(v+("}"*(ob-cb)))
        for c in cands:
            try: return json.loads(c)
            except Exception: pass
    return None
seen=set()
with open(out,"w") as f:
    for line in txt.splitlines():
        s=line.strip()
        if not s.startswith("{"): continue
        o=tryparse(s)
        if not isinstance(o,dict): continue
        c=json.dumps(o,ensure_ascii=False)
        if c in seen: continue
        seen.add(c); f.write(c+"\n")
PY
}

# ---------------------------------------------------------------- Scope-Gate
# DAS Sicherheitsnetz (ersetzt ARTEX' Target-Gate). Jeder ausgehende Request
# MUSS durch al_curl, und al_curl prüft den Host gegen die Allowlist.
# Allowlist-Datei: eine Zeile je erlaubtem Host bzw. host:port.
# '#'-Kommentare und Leerzeilen erlaubt. Exakter Host-Match (kein Teilstring),
# Port optional: steht in der Allowlist 'ziel' erlaubt das 'ziel' und 'ziel:PORT'.
al_host_of() {           # URL -> host[:port]
  local u="$1"; u="${u#*://}"; u="${u%%/*}"; u="${u%%\?*}"; printf '%s' "$u"
}
al_in_scope() {          # $1=URL  -> 0 wenn erlaubt
  [ -f "$AL_SCOPE" ] || return 1
  local host; host="$(al_host_of "$1")"
  local hostonly="${host%%:*}"
  local line
  while IFS= read -r line; do
    line="${line%%#*}"; line="$(printf '%s' "$line" | tr -d '[:space:]')"
    [ -z "$line" ] && continue
    [ "$host" = "$line" ] && return 0            # host:port exakt
    [ "$hostonly" = "$line" ] && return 0        # host ohne port
    [ "$hostonly" = "${line%%:*}" ] && return 0  # allowlist host:port, url host nackt
  done < "$AL_SCOPE"
  return 1
}

# ---------------------------------------------------------------- al_payload_url
# Setzt den Wert des ERSTEN Query-Parameters auf <value> (bzw. hängt ?test= an).
# Für Injection-Proben (sqli/xss/traversal/redirect/cmdinj) gegen den jeweils
# relevanten Parameter des Endpunkts.
al_payload_url() {
  local url="$1" val="$2"
  if [[ "$url" == *\?* ]]; then
    local base="${url%%\?*}" qs="${url#*\?}" first rest="" name
    first="${qs%%&*}"; [[ "$qs" == *\&* ]] && rest="&${qs#*&}"
    name="${first%%=*}"
    printf '%s?%s=%s%s' "$base" "$name" "$val" "$rest"
  else
    printf '%s?test=%s' "$url" "$val"
  fi
}

# ---------------------------------------------------------------- al_curl
# Scope-geprüftes curl. Schreibt Beweis (Request-Zusammenfassung + rohe
# Response inkl. Header) nach stdout. Niemals direkt curl in den Schritten!
# Nutzung: al_curl <methode> <url> [curl-extra-args...]
#
# Authentifizierter Crawl (optional, global über ALLE Proben hinweg – hier ist
# der einzige HTTP-Choke-Point, also der richtige Ort dafür):
#   AL_COOKIE  – Cookie für jeden Request. Roher "k=v; k2=v2"-String ODER Pfad
#                zu einem curl-Cookie-Jar (aus einem Login). Geht an `curl -b`,
#                das beides selbst unterscheidet (enthält '=' -> String, sonst Datei).
#   AL_HEADERS – zusätzliche Header, EINER JE ZEILE (z.B. "Sec-Fetch-Site: same-origin",
#                nötig für schreibende Routen mit same-origin-Schutz). Jede Zeile -> eigenes `-H`.
# Die Werte landen NICHT in der Evidence (kein Session-Token in den Lauf-Artefakten);
# al_curl vermerkt nur, DASS Auth angehängt wurde.
AL_UA="ARTEXLight/0.1 (local security pipeline)"
al_curl() {
  local method="$1" url="$2"; shift 2
  if ! al_in_scope "$url"; then
    al_log "SCOPE-BLOCK: $url nicht in $AL_SCOPE – übersprungen"
    printf '### SCOPE-BLOCKED %s %s\n' "$method" "$url"
    return 3
  fi
  local -a auth=()
  [ -n "${AL_COOKIE:-}" ] && auth+=( -b "$AL_COOKIE" )
  local nhdr=0 h
  if [ -n "${AL_HEADERS:-}" ]; then
    while IFS= read -r h; do
      [ -n "$h" ] && { auth+=( -H "$h" ); nhdr=$((nhdr+1)); }
    done <<< "$AL_HEADERS"
  fi
  printf '### REQUEST %s %s\n' "$method" "$url"
  [ ${#auth[@]} -gt 0 ] && printf '### AUTH cookie=%s headers=%d (Werte unterdrückt)\n' \
      "$([ -n "${AL_COOKIE:-}" ] && echo ja || echo nein)" "$nhdr"
  # -i Header+Body, -s still, begrenzte Zeit/Größe, keine Weiterleitung automatisch folgen
  curl -sS -i -X "$method" \
       -A "$AL_UA" \
       --max-time "${AL_CURL_TIMEOUT:-15}" \
       --max-filesize "${AL_CURL_MAXBYTES:-200000}" \
       "${auth[@]}" \
       "$@" \
       "$url" 2>&1 | head -c "${AL_EVID_MAXBYTES:-24000}"
  printf '\n### END\n'
}

# ------------------------------------------------------------- pi (Analyse)
# Ein Analyse-Lauf des lokalen Modells OHNE Tools (reiner Reasoner), exakt
# wie Mode 2. System-Prompt aus Datei, Nutzer-Message = Evidence/Kontext.
# Schreibt JSONL-Log nach $log, extrahiert die reine Text-Antwort und daraus
# die JSON-Zeilen nach $ansout. Gibt Erfolg/Fehler zurück.
# Nutzung: al_pi_analyse <sys_prompt_datei> <user_text> <log> <ansout>
al_pi_analyse() {
  local sysf="$1" usertext="$2" log="$3" ansout="$4"
  local sys; sys="$(cat "$sysf")"
  command pi --provider sandbox --model local --no-session --mode json \
      --no-tools \
      --append-system-prompt "$sys" \
      "$usertext" \
      > "$log" 2> "${log%.jsonl}.stderr" || true
  # letzte Assistant-Text-Antwort (gleiche jq-Logik wie aufgabe/codereview)
  jq -rs '[.[]|select(.type=="message_end" and .message.role=="assistant")]|last
          |.message.content|map(select(.type=="text")|.text)|join("\n")' "$log" \
     2>/dev/null > "${log%.jsonl}.answer.txt" || true
  # reine JSON-Zeilen aus dem Text filtern (Prosa/Fences tolerieren)
  al_extract_json "${log%.jsonl}.answer.txt" "$ansout" 2>/dev/null || true
  [ -s "$ansout" ]
}

# ---------------------------------------------- al_llm_analyse (OpenAI-API)
# Alternative zu al_pi_analyse: spricht einen OpenAI-kompatiblen /v1-Endpoint
# direkt an (z.B. host-gestartetes llama-server). Entkoppelt vom Sandbox-Router
# und erlaubt Self-Improve-Loops auf dem Host. Reasoning-Modelle (Nimble) legen
# ihr Denken in message.reasoning_content ab; die Antwort steht in .content.
# Nutzung wie al_pi_analyse: <sys_prompt_datei> <user_text> <log> <ansout>
: "${AL_LLM_URL:=http://127.0.0.1:8099/v1/chat/completions}"
: "${AL_LLM_MODEL:=local}"
: "${AL_LLM_MAXTOK:=700}"
: "${AL_LLM_TEMP:=0.2}"
: "${AL_LLM_REASONING:=none}"   # none = Reasoning aus (schnell); low/medium/high = an
al_llm_analyse() {
  local sysf="$1" usertext="$2" log="$3" ansout="$4"
  local sys; sys="$(cat "$sysf")"
  local body; body="$(jq -n --arg sys "$sys" --arg user "$usertext" \
      --arg model "$AL_LLM_MODEL" --argjson maxtok "$AL_LLM_MAXTOK" --argjson temp "$AL_LLM_TEMP" \
      --arg reff "$AL_LLM_REASONING" \
      '{model:$model,max_tokens:$maxtok,temperature:$temp,reasoning_effort:$reff,
        chat_template_kwargs:{enable_thinking:false},
        messages:[{role:"system",content:$sys},{role:"user",content:$user}]}')"
  curl -sS "$AL_LLM_URL" -H 'Content-Type: application/json' \
       --max-time "${AL_LLM_TIMEOUT:-300}" --data "$body" > "$log" 2> "${log%.jsonl}.stderr" || true
  jq -r '.choices[0].message.content // ""' "$log" 2>/dev/null > "${log%.jsonl}.answer.txt" || true
  al_extract_json "${log%.jsonl}.answer.txt" "$ansout" 2>/dev/null || true
  [ -s "$ansout" ]
}

# ------------------------------------------------- al_analyse (Dispatcher)
# AL_BACKEND=llm (Default, OpenAI-kompatibler Endpoint) | pi (lokaler pi-Agent in der Sandbox).
al_analyse() {
  case "${AL_BACKEND:-llm}" in
    pi)  al_pi_analyse  "$@" ;;
    *)   al_llm_analyse "$@" ;;
  esac
}
