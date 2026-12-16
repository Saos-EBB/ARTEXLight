# rate-limit — Fehlende Ratenbegrenzung

**Was es ist**: Ohne Drosselung können Angreifer sensible Endpunkte wie Login oder Passwort-Reset beliebig oft anfragen. Das ermöglicht Brute-Force, Credential Stuffing und Missbrauch von Mail- oder SMS-Funktionen.

**Wie ARTEXLight testet**: Wird für URLs mit `login`, `signin`, `auth`, `reset`, `password`, `/token`, `/otp` oder bei POST ausgelöst. Die Probe schickt 8 Requests in Folge mit der Methode des Kandidaten (Standard GET) und dem Body `x=1` und gibt nur die jeweils erste `HTTP/`-Statuszeile aus.

**Was als Fund zählt**: Keine der 8 Antworten ist 429 oder anderweitig gedrosselt; zitiert wird eine der wiederholten 200-Statuszeilen. Wegen nur 8 Requests gilt der Befund als niedrige Konfidenz.

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/login`, Signatur keine Signatur im Beleg (`probe_gradable=false`): erkennbar nur an fehlendem 429 über 8 schnelle Requests.. `POST /login` antwortet jedes Mal mit 200 und `logged in`; es gibt nie ein 429.

**Härtung**:
- Pro IP und pro Konto Ratenbegrenzung mit 429 und `Retry-After` einführen.
- Bei Login zusätzlich progressive Sperren oder CAPTCHA sowie Mehr-Faktor-Authentisierung nutzen.
