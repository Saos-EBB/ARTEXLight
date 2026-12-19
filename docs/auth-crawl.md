# Authentifizierter Crawl

Standardmäßig läuft ARTEXLight black-box und unauthentifiziert – es sieht nur, was
ohne Login erreichbar ist. Hinter einer Anmeldung (IDOR, kaputte Objekt-Autorisierung,
Rechte-Prüfungen auf schreibenden Routen) bleibt so unsichtbar.

Zwei optionale Env-Variablen hängen Auth **global an jeden Request** an. `al_curl` ist
der einzige HTTP-Choke-Point der Pipeline, also greift das für alle Proben/Klassen auf
einmal – ohne jede Klasse anzufassen.

| Variable | Zweck |
|---|---|
| `AL_COOKIE`  | Cookie für jeden Request. Roher `k=v; k2=v2`-String **oder** Pfad zu einem curl-Cookie-Jar (aus einem Login). Geht an `curl -b`, das beides selbst unterscheidet (enthält `=` → String, sonst Datei). |
| `AL_HEADERS` | Zusätzliche Header, **einer je Zeile**. Jede Zeile wird ein eigenes `-H`. |

## Treiber-Flags

```sh
bin/artexlight --target http://127.0.0.1:8790 --scope scope/allow \
  --cookie /pfad/zu/owner.cookies \
  --header "Sec-Fetch-Site: same-origin" \
  --header "Origin: http://127.0.0.1:8790"
```

`--header` ist wiederholbar. `--cookie` nimmt einen String oder eine Jar-Datei.

## Login-Cookie holen

Der Login läuft außerhalb der Pipeline (eigener Request), der Cookie-Jar wird dann
übergeben. Beispiel gegen eine Instanz von [myWebLib](https://github.com/Saos-EBB/myWebLib) (mein Web-Baukasten):

```sh
curl -s -c owner.cookies -X POST http://127.0.0.1:8790/api/konto/anmelden \
  -H 'Content-Type: application/json' \
  -H 'Sec-Fetch-Site: same-origin' \
  --data '{"email":"owner@example.test","passwort":"..."}'
bin/artexlight --target http://127.0.0.1:8790 --scope scope/allow \
  --cookie owner.cookies --header "Sec-Fetch-Site: same-origin"
```

## Schreibende Routen

Routen mit same-origin-Schutz verlangen `Sec-Fetch-Site: same-origin`/`none` oder einen
`Origin` aus der Allowlist. Für authentifizierte Write-Proben beide per `--header` setzen.

## Sicherheit

- Cookie- und Header-**Werte** landen nicht in der Evidence; `al_curl` schreibt nur
  `### AUTH cookie=ja headers=N (Werte unterdrückt)`. So steht kein Session-Token in den
  Lauf-Artefakten.
- Scope-Gate bleibt unverändert aktiv – Auth ändert nichts an der Allowlist-Prüfung.
- Ein roher `--cookie`-String ist in der Prozessliste sichtbar; eine Jar-Datei vermeidet das.
  Für echte Läufe die Jar-Datei bevorzugen.
