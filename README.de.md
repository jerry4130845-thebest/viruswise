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

---

## Technik und Automatisierung

[CMD](#cmd) · [VirusTotal](#virustotal) · [Windows](#windows) · [JSON](#json) · [Python](#python)

### Funktionsweise

- [core/scanning.py](./core/scanning.py) — Desktop und CLI nutzen denselben Scanner. Jeder Auftrag erhält eine `scan_id`. Der Scanner durchsucht auch Unterordner und meldet Status und Befund pro Datei.
- [core/active_defense.py](./core/active_defense.py) — Der aktive Schutz erfasst Prozesse über WMI und regelmäßige Abfragen, prüft die ausführbare Datei anhand der Ausnahmeliste und bewertet bei Bedarf das Verhalten.

### CMD

Öffne CMD im Installationsordner. `capabilities` zeigt Befehle und Engines, `doctor` prüft Abhängigkeiten und `defense status` fragt den Windows-Dienst ab.

~~~bat
VirusWise.exe --cli --help
VirusWise.exe --cli capabilities --json
VirusWise.exe --cli doctor --json
VirusWise.exe --cli defense status --json
~~~

Aus dem Quellcode startest du die Oberfläche mit `python main.py` und die CLI mit `python -B cli.py`.

[main.py](./main.py) → [cli.py](./cli.py)

~~~bat
python -B main.py --cli capabilities --json
python -B cli.py doctor --json
~~~

### VirusTotal

Die CLI unterstützt VirusTotal und liest den Schlüssel aus der Prozessumgebung statt aus den Desktop-Einstellungen. Ersetze Schlüssel und Pfade. Beide Beispiele senden nur Hashwerte.

~~~bat
set "VIRUSWISE_VT_API_KEY=YOUR_API_KEY"
VirusWise.exe --cli scan "C:\Samples\sample.exe" --engine virustotal --allow-network --json
echo %ERRORLEVEL%
VirusWise.exe --cli scan "C:\Samples" --engine virustotal --allow-network --timeout 300 --json
echo %ERRORLEVEL%
set "VIRUSWISE_VT_API_KEY="
~~~

Ergänze `--allow-upload` nur für freigegebene Dateiübertragungen (bis 30 MiB pro Datei). Verwende für Skripte einen Secrets-Manager.

### Windows

**Dienstverwaltung** · [core/defense_control.py](./core/defense_control.py)

Führe nur den jeweils benötigten Befehl aus. Registrierung und Entfernung von VirusWiseActiveDefense erfordern Adminrechte. Die Installationsrichtlinie kann Start und Stopp einschränken.

| Windows | CMD |
| --- | --- |
| Dienst registrieren | `VirusWise.exe --install` |
| Starten | `VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json` |
| Abfragen | `VirusWise.exe --cli defense status --json` |
| Stoppen | `VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json` |
| Gestoppten Dienst entfernen | `VirusWise.exe --uninstall` |

Außerhalb der GUI prüft der Controller Liste und Zeitstempel. Fehlt die Liste, stimmt sie nicht überein oder ist sie älter als eine Stunde, muss er vor dem Start mindestens 30 Sekunden neu aufzeichnen und speichern. Für die GUI gilt diese Frist nicht.

Windows kann während der Startverzögerung `running` melden. Prüfe bei `readiness_unconfirmed` oder `ready=false` vor einem erneuten Versuch Protokoll und Dienststatus.

### JSON

**Ergebnisse in Skripten und KI-Agenten**

Standardmäßig erscheint ein JSON-Objekt, bei `--jsonl` ein einzelnes Abschlussereignis. Für Scans, Start und Stopp beträgt `--timeout` standardmäßig 120 Sekunden. Laufende Ein- und Ausgaben können länger dauern.

~~~text
--cli --json
├── schema_version, request_id, command, status
├── result
│   ├── scan: scan_id, verdict, counts, results[] → path, status, verdict
│   └── defense: code, ready, service_state
└── errors[] → code, message, next_action
~~~

Code 0 bedeutet Abschluss. Prüfe `result.results` je Datei: `malicious` bedeutet Fund, `not_flagged` kein Fund bei diesem Scan und `unknown` weiteren Prüfbedarf.

| Exitcode | CLI |
| --- | --- |
| 0 | Abgeschlossen |
| 2 | Ungültige Argumente |
| 3 | Funktion, Abhängigkeit oder Dienst fehlt |
| 4 | Berechtigung fehlt |
| 5 | Fehler |
| 6 | Teilweise oder unbestätigt |
| 124 | Zeitüberschreitung |
| 130 | Abgebrochen |

### Python

**CLI · subprocess**

~~~python
import json
import subprocess
import sys

p = subprocess.run(
    [sys.executable, '-B', 'cli.py', 'doctor', '--json'],
    capture_output=True, encoding='utf-8', timeout=30, check=False,
)
reply = json.loads(p.stdout)
print(p.returncode, reply['status'], reply['errors'])
print(reply['result'])
~~~

**ClamAV · Python API**

Passe beide Pfade an und starte im Projektverzeichnis. `scan_path` liefert den Bericht direkt zurück.

~~~python
from core.scanning import ScanError, scan_path

try:
    report = scan_path(
        r'C:\Samples', engine='clamav',
        clamav_engine_dir=r'C:\Tools\ClamAV',
        clamav_database_dir=r'C:\Tools\ClamAV\database',
        timeout=300,
    )
except ScanError as exc:
    print(exc.code, exc.exit_code)
else:
    print(report['status'], report['verdict'])
    for item in report['results']:
        print(item['path'], item['status'], item['verdict'])
~~~
