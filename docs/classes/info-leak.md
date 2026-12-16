# info-leak — Informationen in Server-Bannern

**Was es ist**: Server-, Framework- und Versionsangaben in Headern wie `Server` oder `X-Powered-By` verraten Angreifern, welche Software läuft. Mit der exakten Version lassen sich gezielt bekannte Schwachstellen heraussuchen. Der Banner ist keine Lücke an sich, spart dem Angreifer aber Aufklärungsarbeit.

**Wie ARTEXLight testet**: Wird für URLs ausgelöst, die auf `/` enden. Die Probe schickt einen einzigen GET auf die URL und erfasst Statuszeile und Antwortheader.

**Was als Fund zählt**: Ein konkreter Banner in den Headern, etwa eine `Server`-Zeile mit Version (z. B. Apache/2.2.8), `X-Powered-By` oder `X-AspNet-Version`. Das LLM nennt den Banner, erklärt den Nutzen für Angreifer und zitiert die Headerzeile.

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/`, Signatur `Apache/2.2.8`. Die Klasse setzt `server_version = "Apache/2.2.8 (Ubuntu) PHP/5.2.4"` und jede Antwort trägt `X-Powered-By: PHP/5.2.4`.

**Härtung**:
- Versionsangaben im Webserver abschalten (z. B. minimale `Server`-Header, `ServerTokens`-Äquivalent).
- `X-Powered-By` und ähnliche Framework-Header entfernen; Software aktuell halten.
