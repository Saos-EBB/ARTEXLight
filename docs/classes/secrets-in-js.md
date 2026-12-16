# secrets-in-js — Geheimnisse in ausgeliefertem JavaScript

**Was es ist**: Alles, was im Client-JavaScript steht, ist für jeden Besucher lesbar. Fest eingebaute API-Schlüssel, Tokens, Passwörter oder private Schlüssel lassen sich dort einfach herauslesen und missbrauchen, etwa für Cloud-Zugriffe oder kostenpflichtige APIs.

**Wie ARTEXLight testet**: Wird für URLs ausgelöst, die auf `.js` enden (auch mit Query). Die Probe holt die Datei mit einem einzigen GET; das LLM bekommt den ausgelieferten JS-Body.

**Was als Fund zählt**: Im JS-Body steht ein hartkodiertes Geheimnis (AWS-Key `AKIA...`, API-Key, Bearer-Token, privater Schlüssel, Passwort); die Art wird benannt und das Literal zitiert (lange Werte dürfen gekürzt werden). Normale Konfiguration wie öffentliche Regionsnamen zählt nicht.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/app.js`, Signatur `AKIAIOSFODNN7EXAMPLE`. `/app.js` liefert `var config={apiKey:'AKIAIOSFODNN7EXAMPLE',region:'us-east-1'};` als application/javascript.

**Härtung**:
- Geheimnisse nie in Client-Code einbetten, sondern serverseitig halten und über einen Proxy nutzen.
- Betroffene Schlüssel rotieren; Secret-Scanning in der CI einsetzen.
