# missing-sri — Fehlende Subresource-Integrity

**Was es ist**: Bindet eine Seite Skripte oder Stylesheets von fremden Origins ein, ohne ein `integrity`-Attribut zu setzen, übernimmt der Browser jeden Inhalt, den dieser Dritte liefert. Wird das CDN kompromittiert, läuft Angreifercode auf der eigenen Seite (Supply-Chain-Angriff).

**Wie ARTEXLight testet**: Wird nur für HTML-nahe URLs (nicht `.js`, `.json`, `.css`, Bilder usw.) ausgelöst, die auf `/` enden oder `dashboard`, `account`, `admin`, `app`, `index` enthalten. Die Probe holt die Seite mit einem einzigen GET; das LLM liest den HTML-Quelltext.

**Was als Fund zählt**: Ein `<script src=...>` oder `<link rel=stylesheet>` zeigt auf eine andere Origin und trägt kein `integrity=`; das Tag wird exakt zitiert. Same-Origin-Ressourcen brauchen kein SRI.

**Schwere**: niedrig

**Im Testlabor gepflanzt**: Pfad `/dashboard`, Signatur `cdn.evil-no-sri.example`. `/dashboard` enthält `<script src='http://cdn.evil-no-sri.example/x.js'></script>` ohne integrity-Attribut.

**Härtung**:
- Für Fremd-Ressourcen `integrity` mit Hash und `crossorigin` setzen.
- Wo möglich Bibliotheken selbst hosten und Versionen fest pinnen.
