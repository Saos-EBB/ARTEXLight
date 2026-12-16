# =============================================================================
# ARTEXLight – lib/common.sh  (gemeinsame Funktionen, wird ge-sourct)
# =============================================================================
# Kein eigenes set -e hier – die aufrufenden bin/* setzen das selbst.
# Erwartet: AL_OUT (Lauf-Verzeichnis), AL_SCOPE (Allowlist-Datei).
# =============================================================================

AL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

al_log()  { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
al_die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }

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

# ---------------------------------------------------------------- al_curl
# Scope-geprüftes curl. Schreibt Beweis (Request-Zusammenfassung + rohe
# Response inkl. Header) nach stdout. Niemals direkt curl in den Schritten!
# Nutzung: al_curl <methode> <url> [curl-extra-args...]
AL_UA="ARTEXLight/0.1 (local security pipeline)"
al_curl() {
  local method="$1" url="$2"; shift 2
  if ! al_in_scope "$url"; then
    al_log "SCOPE-BLOCK: $url nicht in $AL_SCOPE – übersprungen"
    printf '### SCOPE-BLOCKED %s %s\n' "$method" "$url"
    return 3
  fi
  printf '### REQUEST %s %s\n' "$method" "$url"
  # -i Header+Body, -s still, begrenzte Zeit/Größe, keine Weiterleitung automatisch folgen
  curl -sS -i -X "$method" \
       -A "$AL_UA" \
       --max-time "${AL_CURL_TIMEOUT:-15}" \
       --max-filesize "${AL_CURL_MAXBYTES:-200000}" \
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
  grep -oE '^\s*\{.*\}\s*$' "${log%.jsonl}.answer.txt" 2>/dev/null \
     | sed -E 's/^\s+//; s/\s+$//' > "$ansout" || true
  [ -s "$ansout" ]
}
