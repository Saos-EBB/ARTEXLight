# cookie-flags — Unsichere Cookie-Flags

**Was es ist**: Session-Cookies ohne `HttpOnly` kann JavaScript lesen, sodass ein XSS den Token stiehlt. Ohne `Secure` wandert das Cookie auch über unverschlüsseltes HTTP, ohne `SameSite` wird es bei seitenübergreifenden Requests mitgesendet und erleichtert CSRF. Ein gestohlenes Session-Cookie bedeutet Kontoübernahme.

**Wie ARTEXLight testet**: Wird bei POST-Requests oder für URLs mit `login`, `signin`, `auth`, `session`, `account` ausgelöst. Die Probe schickt genau einen Request mit der Methode des Kandidaten (Standard GET) und erfasst die Antwortheader, vor allem `Set-Cookie`.

**Was als Fund zählt**: Eine `Set-Cookie`-Zeile eines Session- oder Auth-Cookies, der `HttpOnly`, `Secure` oder `SameSite` fehlt; die Zeile wird wörtlich zitiert. Ohne `Set-Cookie` im Beleg wird nichts gemeldet.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/login`, Signatur `Set-Cookie: session=abc123`. Ein POST auf `/login` antwortet mit `logged in` und `Set-Cookie: session=abc123; Path=/` ohne jedes Flag.

**Härtung**:
- Session-Cookies mit `HttpOnly; Secure; SameSite=Lax` (oder Strict) ausliefern.
- Cookie-Präfixe wie `__Host-` nutzen und Sessions serverseitig invalidieren.
