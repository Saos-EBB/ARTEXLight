# prototype-pollution — Server-seitige Prototype Pollution

**Was es ist**: In JavaScript-Backends können Schlüssel wie `__proto__` beim Zusammenführen von Objekten den gemeinsamen Prototyp verändern. Die Änderung gilt dann für alle Objekte im Prozess und kann Prüfungen umgehen oder den Dienst stören.

**Wie ARTEXLight testet**: Greift bei POST auf `/api/`-, `settings`-, `config`-, `prefs`- und `merge`-Pfade. Die Probe postet `{"__proto__":{"alxpolluted":"yes"}}` und liest danach denselben Endpunkt per GET.

**Was als Fund zählt**: `alxpolluted` erscheint in der späteren GET-Antwort, also im gemeinsamen Zustand.

**Schwere**: mittel

**Im Testlabor gepflanzt**: Pfad `/api/settings`, Signatur `alxpolluted`.

**Härtung**:
- Beim Mergen `__proto__`, `constructor` und `prototype` verwerfen.
- Für Nutzerdaten Objekte ohne Prototyp (`Object.create(null)`) oder Maps nutzen.
