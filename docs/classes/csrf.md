# csrf — Cross-Site-Request-Forgery

**Was es ist**: Bei CSRF löst eine fremde Webseite im Browser eines angemeldeten Nutzers eine zustandsändernde Anfrage aus, die der Server als legitim akzeptiert, weil das Cookie automatisch mitgeht. So lassen sich z. B. E-Mail-Adresse oder Passwort eines Kontos ändern.

**Wie ARTEXLight testet**: Wird nur für Kandidaten mit Methode POST ausgelöst. Die Probe schickt einen POST auf die URL mit `Origin: https://evil.example` und dem Body `x=1`, also ohne CSRF-Token (`## POST ohne CSRF-Token / fremder Origin`).

**Was als Fund zählt**: Der POST war erfolgreich (2xx, Aktion ausgeführt), ohne dass ein Anti-CSRF-Token oder eine Origin-/Referer-Prüfung greift; Statuszeile oder Bestätigungstext wird zitiert. Bei 401/403 oder verlangtem Token gibt es keinen Fund.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/account/email`, Signatur `email changed`. `POST /account/email` antwortet mit `email changed` und prüft weder Token noch Origin.

**Härtung**:
- Anti-CSRF-Token (synchronizer oder double-submit) für zustandsändernde Requests verlangen.
- Origin/Referer prüfen und Cookies mit `SameSite=Lax/Strict` setzen.
