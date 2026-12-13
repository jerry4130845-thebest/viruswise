# VirusWise

[English](./README.md) | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | **Deutsch** | [Español](./README.es.md)

VirusWise ist ein Sicherheitstool für Windows. Du kannst Downloads lokal mit ClamAV prüfen oder bei VirusTotal die Ergebnisse mehrerer Virenscanner vergleichen. Der aktive Schutz beobachtet laufende Programme und kann dich bei verdächtigem Verhalten warnen oder den Prozess anhalten.

## Den ersten Download prüfen

1. Lade das Installationsprogramm für Windows x64 unter [Releases](https://github.com/jerry4130845-thebest/viruswise/releases) herunter. Installiere und starte VirusWise. Python ist bereits enthalten.
2. Wähle im Scanbereich **ClamAV** und klicke auf **ClamAV einrichten**. Sobald die Engine und die Virensignaturen heruntergeladen sind, kannst du offline scannen.
3. Wähle die heruntergeladene Datei und starte den Scan. Bei einem Fund kannst du die Datei direkt aus der Ergebnisliste in Quarantäne verschieben.

Du kannst auch einen Ordner oder mehrere Orte auswählen. Der vollständige Scan prüft lokale Festplatten mit Laufwerksbuchstaben.

## Ergebnisse mit VirusTotal vergleichen

Trage deinen VirusTotal-API-Schlüssel in den Einstellungen ein. Wähle dann im Scanbereich **VirusTotal** und eine Datei oder einen Ordner aus. VirusWise sendet den SHA-256-Hash jeder Datei, um nach vorhandenen Berichten zu suchen. Fehlt ein Bericht, entscheidest du, ob du die Datei hochladen möchtest. Für vertrauliche Dokumente empfiehlt sich ein lokaler Scan mit ClamAV.

## Aktiven Schutz einschalten

Öffne die vertrauten Programme, die du regelmäßig nutzt. Starte in den Einstellungen die 30-sekündige Aufzeichnung für die Ausnahmeliste. Da laufende Programme in die Liste aufgenommen werden, lass unbekannte Dateien währenddessen geschlossen.

Schalte anschließend den aktiven Schutz ein. Bei einer Warnung kannst du das Protokoll auf der Startseite und die Liste der angehaltenen Prozesse prüfen.

## Kommandozeile und Quellcode

Öffne PowerShell im Installationsordner, um die Befehle aufzulisten, Abhängigkeiten zu prüfen oder den Dienststatus abzufragen:

~~~powershell
.\VirusWise.exe --cli --help
.\VirusWise.exe --cli doctor --json
.\VirusWise.exe --cli defense status --json
~~~

Aus dem Quellcode startest du die Oberfläche mit `python main.py` und die CLI mit `python -B cli.py`.
