# cache-deception — Web Cache Deception

**Was es ist**: Ein Cache speichert Antworten anhand der Dateiendung. Liefert die Anwendung eine private Seite auch unter `/profile/x.css` aus, legt der Cache sie als „statisch“ ab. Ein Angreifer lockt das Opfer auf diese URL und ruft die gespeicherte Kopie danach selbst ab.

**Wie ARTEXLight testet**: Greift bei HTML-Seiten mit `profile`, `account`, `settings`, `dashboard` oder `/me`. Die Probe ruft die Seite normal und mit dem Suffix `/alx.css` auf.

**Was als Fund zählt**: Die Suffix-URL liefert weiter den privaten Inhalt und die Antwort ist öffentlich cachebar (`public` bzw. `max-age` ohne `private`/`no-store`).

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/profile`, Signatur `Cache-Control: public, max-age=600`.

**Härtung**:
- Unbekannte Pfad-Suffixe mit 404 beantworten.
- Private Antworten mit `Cache-Control: private, no-store` markieren.
