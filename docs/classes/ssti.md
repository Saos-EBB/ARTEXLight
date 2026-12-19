# ssti — Server-Side Template Injection

**Was es ist**: Die Anwendung baut Benutzereingaben direkt in ein Template ein, statt sie als Daten zu übergeben. Die Template-Engine wertet dann Ausdrücke aus, die der Angreifer schickt. Je nach Engine reicht das vom Auslesen interner Variablen bis zur Codeausführung auf dem Server.

**Wie ARTEXLight testet**: Greift bei Parametern wie `name`, `template`, `msg` oder `title` und bei Pfaden mit `greet`, `render`, `preview` oder `template`. Die Probe setzt den ersten Parameter einmal auf `{{7*7}}` und einmal auf `${7*7}` (URL-kodiert).

**Was als Fund zählt**: In der Antwort steht `49`, wo der Rohausdruck stehen müsste. Kommt der Ausdruck unverändert oder escaped zurück, gibt es keinen Fund.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/greet`, Signatur `Hello 49`. Die Route ersetzt `{{a*b}}` im Parameter `name` durch das Produkt.

**Härtung**:
- Eingaben nur als Template-Variablen übergeben, nie in den Template-Text einbauen.
- Wo Nutzer Templates schreiben dürfen: Sandbox-Modus der Engine bzw. logikfreie Templates.
