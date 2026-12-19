# jwt-weak — Schwaches JWT (alg=none)

**Was es ist**: Ein JSON Web Token wird ohne Signatur (`alg: none`) oder mit fehlenden Pflichtangaben ausgegeben. Wer den Token-Aufbau kennt, kann dann eigene Tokens mit beliebigen Rechten bauen.

**Wie ARTEXLight testet**: Greift bei Pfaden mit `token`, `jwt`, `/auth`, `login` oder `session`. Die Probe holt die Antwort und dekodiert jedes enthaltene JWT als Zeile `Header | Payload`, damit das Modell die Werte lesen kann.

**Was als Fund zählt**: Header `"alg":"none"` oder ein Token ohne Signaturteil. Ein Token mit Rechten, aber ohne `exp`, zählt als schwächerer Fund.

**Schwere**: kritisch

**Im Testlabor gepflanzt**: Pfad `/api/token`, Signatur `"alg":"none"`. Die Route liefert ein unsigniertes Token mit `role: admin`.

**Härtung**:
- Nur feste, sichere Algorithmen akzeptieren und `none` ablehnen.
- Immer `exp` setzen und Rechte serverseitig prüfen.
