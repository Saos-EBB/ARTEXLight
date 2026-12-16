# host-header — Host-Header-Injection

**Was es ist**: Verwendet eine Anwendung den vom Client gelieferten `Host`-Header, um Links zu erzeugen (z. B. in Passwort-Reset-Mails), kann ein Angreifer eigene Domains einschleusen. Das Opfer erhält dann einen legitim aussehenden Link, der den Token an den Angreifer sendet. Auch Cache-Poisoning ist möglich.

**Wie ARTEXLight testet**: Wird für URLs mit `reset`, `forgot`, `password`, `/link`, `/token`, `/verify` ausgelöst. Die Probe schickt einen GET auf die URL und überschreibt den Header mit `Host: evil.example` (`## fremder Host`).

**Was als Fund zählt**: Der Body oder ein `Location`-Header spiegelt `evil.example` in einen Link/eine URL; das reflektierte Vorkommen wird zitiert. Wird der Angreifer-Host nicht gespiegelt, gibt es keinen Fund.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/reset`, Signatur `evil.example/token`. `/reset` antwortet mit `<a href="http://<Host-Header>/token">reset</a>` und baut den Link aus dem ungeprüften Host.

**Härtung**:
- Eine feste, konfigurierte Basis-URL für generierte Links verwenden.
- Erlaubte Hostnamen am Server/Proxy per Allowlist prüfen und andere Hosts ablehnen.
