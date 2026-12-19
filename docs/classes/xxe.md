# xxe — XML External Entity Injection

**Was es ist**: Der XML-Parser löst externe Entities auf. Ein Angreifer deklariert eine Entity, die auf eine lokale Datei oder eine interne URL zeigt, und bekommt deren Inhalt in der Antwort zurück.

**Wie ARTEXLight testet**: Greift bei Pfaden mit `xml`, `soap`, `wsdl`, `parse` oder `import`. Die Probe postet XML mit `<!ENTITY alx SYSTEM "file:///etc/passwd">` und nutzt `&alx;` im Element.

**Was als Fund zählt**: Die Antwort enthält Zeilen aus `/etc/passwd`.

**Schwere**: hoch

**Im Testlabor gepflanzt**: Pfad `/xml/parse`, Signatur `root:x:0:0`.

**Härtung**:
- DTDs und externe Entities im Parser abschalten.
- Wo möglich JSON statt XML annehmen.
