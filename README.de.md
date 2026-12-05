# VirusWise – Sicherheitsplattform für aktiven Schutz

[English](./README.md) | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | **Deutsch** | [Español](./README.es.md)

## Überblick
VirusWise ist eine in Python entwickelte Sicherheitsplattform für aktiven Schutz. Sie erkennt und analysiert potenziell bösartiges Prozessverhalten in Echtzeit und reagiert darauf. Dazu kombiniert sie mehrere Schutzebenen: Prozessüberwachung, Verhaltensbewertung, lokale Scans mit ClamAV und Cloud-Scans mit VirusTotal.

VirusWise bindet Microsoft Defender nicht mehr als Scan-Engine ein. Microsoft Defender wird dadurch unter Windows weder entfernt noch deaktiviert oder umkonfiguriert.

## Funktionen
- Aktiver Schutz (P0–P5):
  - P0: Dienstintegration, Selbstschutz und Schutz von Verzeichnissen per ACL
  - P1: Überwachung neuer Prozesse über WMI, ersatzweise per Polling
  - P2: Prozesszuordnung über den Restart Manager und Zwischenspeicherung von Handle-Snapshots
  - P3: Verhaltensbewertung mit gleitendem Zeitfenster und abgestuften Maßnahmen
  - P4: Prioritätswarteschlange mit zwei Stufen und Rückstaukontrolle
  - P5: Integritätsprüfung der Konfiguration per HMAC
- Windows-Dienst: Läuft als LocalSystem-Dienst (VirusWiseActiveDefense)
- Lokale ClamAV-Scans: Offline-Scans von Dateien, Ordnern, benutzerdefinierten Zielen oder geeigneten lokalen Festlaufwerken
- VirusTotal-Cloud-Scans: Optionale Malware-Analyse über die API
- Positivliste für Prozesse: Freigaben anhand von Namen und Hashes
- Quarantäne: Erkannte Bedrohungen isolieren
- Prüfung digitaler Signaturen: Echtheit von Dateien prüfen
- Verhaltensbewertung: Bedrohungen anhand von Punkten einstufen (0–80+)
- Autostartverwaltung: Einbindung des Tools Autoruns
- Browsererweiterung (Chrome/Edge): URL-Prüfung in Echtzeit mit Safe Browsing v5 (entpackte Erweiterung unter `browser_extension/`, ZIP-Datei auf GitHub Releases)
- Anpassbare Designs: Oberfläche individuell gestalten

## Build und Installation

### Voraussetzungen
- Python 3.8 oder neuer
- Windows (für die Dienstfunktionen erforderlich)
- Administratorrechte für die Dienstinstallation

### Installation
1. Projekt klonen oder herunterladen.
2. Eine Umgebung mit `pywin32`, `psutil`, `requests`, `customtkinter`, `Pillow` und `win10toast` vorbereiten. Es gibt derzeit kein Abhängigkeitsmanifest. `win10toast` benötigt setuptools mit `pkg_resources` (Entwicklungsumgebung: setuptools 65.5.0). Für EXE-Builds ist zusätzlich PyInstaller erforderlich.

3. Anwendung konfigurieren:
   - Einstellungen in der grafischen Oberfläche vornehmen, nicht im Python-Quellcode.
   - Für Cloud-Scans einen VirusTotal-API-Schlüssel hinterlegen.
   - Die zu überwachenden Ordner in den Einstellungen festlegen.

4. Anwendung starten:
   `python main.py`

### Bereitstellung aus dem Quellcode oder als EXE

[main.py](<main.py>) trennt nun die grafische Oberfläche, die Dienstverwaltung, die Kommandozeile (CLI) und den Betrieb als Windows-Dienst unter dem Service Control Manager (SCM). Ohne Argumente öffnet sich die grafische Oberfläche. Andere Modi werden verarbeitet, bevor GUI-Module importiert werden, das Datenverzeichnis initialisiert wird oder die GUI erhöhte Rechte anfordert.

**Die Windows-Distribution im onedir-Modus erstellen:** Dazu [viruswise.spec](<viruswise.spec>) in einer Umgebung mit PyInstaller und den Laufzeitabhängigkeiten verwenden:

~~~powershell
python -B -m PyInstaller viruswise.spec
# Nur lesende Prüfungen; der Dienst wird weder installiert noch gestartet:
.\dist\VirusWise\VirusWise.exe --help
.\dist\VirusWise\VirusWise.exe --cli doctor --json
~~~

Den **gesamten erzeugten Ordner** am endgültigen Speicherort bereitstellen, nicht nur die EXE. Der Build verwendet onedir mit Konsole, nicht onefile oder den Fenstermodus ohne Konsole. Auch die grafische Oberfläche kann ein Konsolenfenster anzeigen. Das EXE-Manifest verlangt keine erhöhten Rechte. Nur der bestehende GUI-Start ohne Argumente kann eine UAC-Abfrage auslösen. Das Paket enthält Python-Laufzeitbibliotheken; die Kompatibilität mit dem Zielsystem muss trotzdem geprüft werden.

Die Spec-Datei verwendet Standard-Hooks, explizite Importe für native Komponenten und den Dienst, ein Symbol und Metadaten für Toast-Benachrichtigungen sowie ein aus [ui/theme.py](<ui/theme.py>) extrahiertes Design. Vorhandene Benutzereinstellungen, Schlüssel, Positivlisten, Protokolle und Quarantänedaten werden nie in den Build übernommen. Die Anforderungen der Build-Werkzeuge sind von der Python-Mindestversion für den Quellcode zu unterscheiden: Der Entwicklungsbuild verwendet Python 3.11 und PyInstaller 6.20.0. Die Spec-Datei installiert keine Abhängigkeiten.

**Installation** in einer PowerShell mit Administratorrechten. Entweder aus dem Quellcode oder als EXE installieren, nicht beides:

~~~powershell
# Quellcode, aus dem Projektstammverzeichnis:
python -B main.py --install
# ODER EXE, aus dem endgültigen Bereitstellungsordner:
.\VirusWise.exe --install
~~~

Die Installation registriert `VirusWiseActiveDefense` lediglich als Dienst unter LocalSystem mit manuellem Start und eigenem Prozess. Sie startet **weder** den Schutz noch zeichnet sie eine Positivliste auf, ändert Verzeichnis-ACLs oder aktiviert den Dienststart beim Hochfahren. Bei der Quellcodevariante enthält `ImagePath` die absoluten Pfade zum Python-Interpreter und zu [main.py](<main.py>) sowie `--service`. Bei der EXE-Variante enthält `ImagePath` den absoluten Pfad zur bereitgestellten EXE und `--service`, niemals einen temporären Entpackpfad. Die bereitgestellten Dateien und Abhängigkeiten müssen an ihrem Speicherort bleiben und für LocalSystem zugänglich sein. Im Produktivbetrieb einen Ordner verwenden, den nur Administratoren ändern dürfen: Für normale Benutzer beschreibbarer Dienstcode ist unsicher.

Eine identische Registrierung liefert `already_installed`. Ein gleichnamiger Dienst mit abweichendem Befehl, Konto, Startmodus oder Typ liefert `deployment_mismatch` und wird nicht geändert. Vor dem Verschieben oder einem Wechsel zwischen Quellcode und EXE den Dienst über die ursprüngliche Bereitstellung beenden und deinstallieren und erst danach am neuen Speicherort installieren. Ältere Registrierungen müssen gegebenenfalls von einem Administrator geprüft werden; sie werden nie stillschweigend übernommen oder überschrieben.

Den Dienst über den Controller **abfragen oder starten**. Die zur Bereitstellung passenden Befehle wählen und den Dienst nur bewusst starten:

~~~powershell
# Quellcode; python -B cli.py ... wird weiterhin unterstützt:
python -B main.py --cli defense status --json
python -B main.py --cli defense start --allow-system-effects --timeout 120 --json
# Entsprechende EXE-Befehle:
.\VirusWise.exe --cli defense status --json
.\VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json
~~~

Beim Start ohne GUI gelten weiterhin die einstündige Gültigkeit der Positivliste und die Prüfung der Snapshot-Kennung. Bei Bedarf wird in 30 Sekunden eine neue Positivliste aufgezeichnet und gespeichert. Der Controller übergibt den Snapshot als SCM-Startargument. Weder `net start` ohne Startargumente noch die Windows-App „Dienste“ verwenden: Der Start ohne Snapshot wird abgelehnt. `--service` ist der interne SCM-Dispatcher und kein Befehl zum manuellen Start des Schutzes; der interaktive Aufruf schlägt fehl. Weder eine erfolgreiche Installation noch der SCM-Status RUNNING bestätigen die Schutzbereitschaft. Bis die Rückmeldung zur Bereitschaft implementiert ist, liefert der Start weiterhin `ready=false` und den Exitcode `6`.

Soll der Dienst entfernt werden, diesen **zuerst beenden und dann deinstallieren**. Die passende Bereitstellung wählen und vor der Deinstallation prüfen, ob der Dienst erfolgreich beendet wurde:

~~~powershell
# Quellcode:
python -B main.py --cli defense stop --allow-system-effects --timeout 120 --json
python -B main.py --uninstall
# ODER EXE:
.\VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json
.\VirusWise.exe --uninstall
~~~

Die Deinstallation prüft die Bereitstellung und setzt einen beendeten Dienst voraus; sie beendet ihn nie automatisch. Nur die Registrierung wird entfernt. Programmdateien, Konfiguration, Positivliste und Protokolle bleiben erhalten. Offene Diensthandles können das Löschen durch Windows verzögern: `pending_delete` mit Exitcode `6` bedeutet, dass die Löschung noch unbestätigt ist. Erst wenn eine erneute SCM-Abfrage bestätigt, dass der Dienst nicht mehr vorhanden ist, werden `uninstalled` und Exitcode `0` zurückgegeben. Ist der Dienst bereits nicht vorhanden, liefert die Deinstallation `not_installed` und Exitcode `3`.

**Ausgabe der Dienstverwaltung:** `--install` und `--uninstall` schließen einander aus und akzeptieren keine weiteren Parameter (also auch kein `--json` anhängen). Sie geben ein JSON-Objekt des Controllers mit `ok`, `ready`, `code`, `exit_code` und dem entsprechenden Flag `install_requested` bzw. `uninstall_requested` aus, **nicht** das JSON-Antwortformat der CLI. Ungültige Argumente oder eine nicht unterstützte Plattform können schon vor Ausführung des Controllers zu Fehlern führen. Exitcodes: `2` ungültige Argumente, `3` nicht verfügbar/nicht installiert, `4` verweigert, `5` fehlgeschlagen, `6` Löschung unbestätigt, `130` unterbrochen. Die Anforderungsflags weisen auch nach einem Fehler oder Abbruch darauf hin, dass die Aktion möglicherweise schon Auswirkungen hatte. Vor einem erneuten Versuch den Status abfragen. Es werden keine Rechte automatisch erhöht. `--cli ...` behält das JSON-/JSONL-Schema und die Freigabeflags der CLI bei; `capabilities` beschreibt die CLI, nicht das separate Installationsprogramm.

Python-Programme können beim Aufruf als Subprozess statt der unten gezeigten Argumentliste für den Quellcode `[r"C:\Apps\VirusWise\VirusWise.exe", "--cli", "doctor", "--json"]` verwenden. JSON-Auswertung, Timeouts und Exitcode-Prüfungen bleiben gleich. Build-Prüfungen und rein lesende Kurztests prüfen weder den SCM-Dienstlebenszyklus noch die Wirksamkeit des Schutzes. Reale Tests des Dienstlebenszyklus nur auf einem ausdrücklich dafür freigegebenen Windows-Testsystem durchführen.

## Verwendung

### Grafische Oberfläche (GUI)
Die grafische Oberfläche mit `python main.py` starten:

1. **Startseite:** Überblick über Systemstatus und aktuelle Protokolleinträge
2. **Scan:**
   - **ClamAV:** `Einzeldatei`, `Ordner`, `Benutzerdefiniert` oder `Alle Laufwerke`. Letzteres erfasst geeignete Dateien auf lokalen Festlaufwerken mit Laufwerksbuchstaben, nicht jede Datei und nicht jedes Gerät.
   - **VirusTotal:** Nur `Einzeldatei` oder `Ordner`.
   - Ist ClamAV nicht einsatzbereit, lässt es sich auf der Seite „Scan“ einrichten. Dabei können die Engine und die Signaturdatenbanken heruntergeladen werden. Alternativ die vorhandenen Ordner für Engine und Datenbanken auswählen. Die Scans selbst laufen offline.
   - Scans starten und Ergebnisse ansehen.
   - Erkannte Bedrohungen in Quarantäne verschieben.
3. **Einstellungen:**
   - VirusTotal-API-Schlüssel hinterlegen.
   - Zu überwachende Ordner für den aktiven Schutz festlegen.
   - Schwellenwerte für die Verhaltensbewertung anpassen.
   - Regeln der Positivliste nach Namen oder Hash verwalten.
   - Ein Design für die Oberfläche auswählen.
   - Aktiven Schutz ein- oder ausschalten.
   - Unter **Language / 语言** stehen sechs Sprachen für die Desktop-App zur Auswahl. Die Einstellung wird sofort gespeichert und beim nächsten Start von VirusWise wirksam. CLI und Browsererweiterung bleiben unverändert.
4. **Werkzeuge:**
   - Autostarteinträge verwalten.
   - Desktop-Verknüpfungen erstellen.
   - Quarantäneordner öffnen.
   - Rickroll-Easter-Egg (Strg+Umschalt+R oder auf „Auf keinen Fall anklicken“ klicken).
5. **Angehaltene Prozesse:** Derzeit angehaltene Prozesse anzeigen und verwalten.
6. **Positivliste:** Zugelassene Prozesse anzeigen und verwalten.

### Verwendung der Kommandozeile

Die GUI lässt sich weiterhin mit `python main.py` starten. Für die Automatisierung stehen der unabhängige [CLI-Einstiegspunkt](<cli.py>), der [gemeinsam genutzte Scanner](<core/scanning.py>) und der [Controller für den installierten Dienst](<core/defense_control.py>) zur Verfügung. Die Hilfe, `capabilities` und `doctor` verwenden weiterhin nur die Standardbibliothek. Sie starten die GUI nicht, fordern keine erhöhten Rechte an, lesen keine Konfiguration, greifen nicht auf das Netzwerk zu und legen keine Anwendungsverzeichnisse an.

Aus dem Projektstammverzeichnis ausführen:

~~~text
python -B cli.py --help
python -B cli.py capabilities --json
python -B cli.py doctor --json
python -B cli.py defense status --json

# Die folgenden Beispiele erlauben ausdrücklich Nebenwirkungen; nicht unbedacht auf sensible Daten oder Testdaten anwenden.
python -B cli.py scan "C:\Samples" --engine virustotal --allow-network --timeout 120 --json
python -B cli.py scan "C:\Samples\sample.exe" --engine virustotal --allow-network --allow-upload --timeout 120 --json
python -B cli.py defense start --allow-system-effects --timeout 120 --json
python -B cli.py defense stop --allow-system-effects --timeout 120 --json
~~~

**Scans und Freigaben**

- `scan` akzeptiert für Dateien und Ordner ausschließlich `--engine virustotal`. ClamAV ist in der GUI und über die Python-API verfügbar; eine Unterstützung in der CLI ist nicht geplant.
- `--allow-network` erlaubt die Abfrage des SHA-256-Hashes bei VirusTotal. Für den Upload einer Datei, die VirusTotal noch nicht kennt, ist zusätzlich `--allow-upload` erforderlich. Uploads sind auf 30 MB begrenzt. Bei einem Ordnerscan werden auch die darin enthaltenen Dateien und Unterordner erfasst. Hochgeladene Inhalte können an Dritte weitergegeben werden; auch bei einer Hash-Abfrage wird ein Dateimerkmal offengelegt.
- Den VirusTotal-Schlüssel über die Prozessumgebungsvariable `VIRUSWISE_VT_API_KEY` bereitstellen. CLI-Scans lesen weder den API-Schlüssel noch die Konfiguration der GUI und greifen nicht ersatzweise auf eine andere Engine zurück. Keine Geheimnisse in Befehlsargumenten oder gemeinsam genutzten Protokollen ablegen.
- VirusTotal-Scans in der GUI verwenden denselben Scanner. Upload-Freigabe, Einstellungen zur Sensibilität und Scan-IDs bleiben pro Scanauftrag erhalten. Die GUI übergibt für VirusTotal ihre vorhandene Positivliste; die CLI lädt sie nicht. Dateien, die wegen der Positivliste übersprungen werden, bleiben ungeprüft und gelten nicht als nachweislich unbedenklich. Das Standardzeitbudget beträgt in der GUI 7200 Sekunden pro VirusTotal-Auftrag, in der CLI 120 Sekunden.

**Aktiver Schutz und die Ein-Stunden-Regel für die Positivliste**

- Nur der bereits installierte Windows-Dienst `VirusWiseActiveDefense` lässt sich abfragen, starten oder beenden. Es gibt weder eine automatische Installation oder Rechteerhöhung noch einen automatischen Neustart oder eine Kommunikation mit einer laufenden GUI. `defense status` arbeitet rein lesend, liest anders als `doctor` aber lokale Metadaten der Positivliste. Beim Beenden wird keine neue Positivliste aufgezeichnet. `--allow-system-effects` ist ausschließlich für Änderungen am Schutzdienst vorgesehen (`defense start` und `defense stop`), nicht für Scans.
- Vor einem **Aufruf von `defense start` ohne GUI** wird eine lesbare, gültige Positivliste nur dann wiederverwendet, wenn in Sekunden `0 <= now - last_whitelist_recorded_at <= 3600` gilt. Fehlt die Positivliste, ist sie beschädigt, fehlt der Zeitstempel, ist er ungültig, liegt er in der Zukunft oder ist er zu alt, oder stimmt der gespeicherte Snapshot nicht überein, ist eine neue Aufzeichnung von **mindestens 30 Sekunden** erforderlich. Genau eine Stunde ist noch zulässig.
- Die Aufzeichnung ermittelt die tatsächlich laufenden ausführbaren Dateien und berechnet ihre Hashes. Das System muss dabei in einem bekanntermaßen sauberen Zustand sein; während der Aufzeichnung keine Testprogramme starten. Auf einzelne Prozesse, die nicht zugänglich sind, wird ausdrücklich hingewiesen; sie gelten nicht stillschweigend als unbedenklich. Kann auch nur eine ausführbare Datei nicht ermittelt oder gehasht werden, lässt sich die Aufzeichnung nicht erfolgreich abschließen. Der Erfolgszeitstempel und die Snapshot-Kennung werden erst dann in der Konfiguration eingetragen, wenn die Positivliste erfolgreich gespeichert und wieder eingelesen wurde.
- Schlägt die Aufzeichnung oder das Speichern fehl, wird der Vorgang abgebrochen oder läuft das Zeitbudget ab, wird der Erfolgszeitstempel nicht aktualisiert. Der Dienst darf dann nicht gestartet werden, und Tests dürfen nicht ausgeführt werden. Die Positivliste kann bereits geschrieben worden sein, wenn das anschließende Speichern der Konfiguration fehlschlägt; das gilt nicht als erfolgreiche Aufzeichnung. Beim gewöhnlichen Speichern der GUI-Einstellungen bleiben die Metadaten der Aufzeichnung erhalten. Die manuelle Aufzeichnung in der GUI aktualisiert diese Metadaten, **erzwingt aber keine stündliche Aktualität**.
- Läuft der Dienst bereits mit einer veralteten Positivliste, verweigert der Startvorgang das Aufzeichnen bei aktivem Schutz. Den Dienst zuerst ausdrücklich beenden. Es gibt kein automatisches Beenden und keinen automatischen Neustart. Der Snapshot ist größenbegrenzt und wird als SCM-Startargument übergeben, nicht über das LocalSystem-Profil. Ein zu großer Snapshot wird abgelehnt.
- **Der SCM-Status RUNNING bestätigt nicht, dass die Positivliste geladen wurde.** Der Start liefert derzeit `ready=false` / `readiness_unconfirmed` (Exitcode 6), selbst wenn Windows den Start akzeptiert hat. Auch die Statusabfrage bestätigt niemals die Schutzbereitschaft. Diese Ergebnisse sind keine Freigabe für destruktive Tests. Der aktualisierte Dienst benötigt beim Start einen gültigen Snapshot. Ältere Startverfahren und Starts ohne Argumente werden abgelehnt, statt stillschweigend die Positivliste eines anderen Kontos zu übernehmen. Älterer installierter Dienstcode kann Startargumente ignorieren und darf nicht als kompatibel vorausgesetzt werden.
- Die Verzeichnisüberwachung des aktiven Schutzes ist derzeit nicht aktiviert (`WATCHDOG_AVAILABLE=False`); `monitor_dirs` bewirkt keine Dateiüberwachung. Bevor ein Prozess aufgrund einer Sperrregel beendet oder aufgrund seiner Bewertung angehalten wird, prüft der Prozessschutz die geladene Positivliste. Das ist keine Zusicherung eines umfassenden Dateischutzes.

**Ausgabe, Zeitbudgets und Einschränkungen**

- Standardausgabe und `--json`: ein abschließendes JSON-Objekt. `--jsonl` gibt derzeit nur ein abschließendes Ereignis mit `"event":"result"` aus und überträgt keinen laufenden Fortschritt. Die Flags schließen einander aus. Die normale Hilfe erscheint als Text; im maschinenlesbaren Modus verwendet sie das strukturierte Antwortformat.
- Antwortformat: `schema_version` (`"1.0"`), `request_id`, `command`, `status`, `result`, `errors`. Fehler enthalten `code`, `message` und `next_action`. Die Einstufung jeder Datei, den Dienststatus und `ready` prüfen, nicht nur den übergeordneten Status oder den Exitcode. Unbekannt, ausstehend, unvollständig oder ungeprüft ist nie gleichbedeutend mit unbedenklich.
- `--timeout` ist ein positives, endliches **kooperatives Zeitbudget für den Vorgang**, keine harte Frist nach tatsächlicher Laufzeit. VirusTotal-Anfragen haben Zeitlimits für Verbindungsaufbau und Inaktivität beim Lesen. Hash-Berechnungen, Dateisystem- und SCM-Aufrufe sowie laufende Anfragen können das Budget überschreiten, bevor es erneut geprüft wird. Muss eine abgelaufene Positivliste neu aufgezeichnet werden, muss noch ein Budget von mehr als 30 Sekunden verfügbar sein. Ein Abbruch oder Timeout macht weder gespeicherte Daten oder Uploads noch eine bereits angeforderte Änderung des Dienstzustands rückgängig.
- `doctor` sucht ausschließlich lokal nach Abhängigkeiten; es importiert sie nicht und prüft auch nicht ihre Funktionsfähigkeit zur Laufzeit. Speicherorte im Netzwerk, mit Reparse Points, in Archiven oder ohne überprüfbaren Status werden übersprungen. `discoverable` für Abhängigkeiten und `present` für ausführbare Dateien sind keine Bestätigung der Einsatzbereitschaft. Das Ergebnis weist ausdrücklich darauf hin, wenn eine Prüfung nicht unterstützt wird oder sich der Befund nicht verifizieren lässt.
- Testausführung, ein Bereinigungsbefehl und eine Interprozesskommunikation mit der GUI sind nicht implementiert. `test` meldet, dass die Funktion nicht verfügbar ist. Ein Abbruch während der Initialisierung oder Ausgabe kann dazu führen, dass keine vollständige Antwort vorliegt. Der [Plan](<plan.md>) enthält auch geplante Arbeiten und garantiert nicht, dass die dort genannten Funktionen bereits implementiert sind.

| Exitcode | Bedeutung |
| --- | --- |
| 0 | Befehl abgeschlossen; kein Nachweis für unbedenkliche Dateien oder aktiven Schutz |
| 2 | Fehlende, ungültige oder widersprüchliche Argumente |
| 3 | Funktion, Plattform, installierter Dienst oder Abhängigkeit nicht verfügbar |
| 4 | Ausdrückliche Freigabe oder Betriebssystemberechtigung fehlt |
| 5 | Fehler bei der Ausführung, Speicherung oder Ausgabe |
| 6 | Unvollständiges oder unbestätigtes Ergebnis, etwa bei nicht bestätigter Dienstbereitschaft |
| 124 | Kooperatives Zeitbudget abgelaufen; keine Garantie für einen harten E/A-Timeout |
| 130 | Abgebrochen/unterbrochen |

### VirusWise aus einem Terminal oder einem anderen Programm aufrufen

**Den passenden Einstiegspunkt wählen:** [main.py](<main.py>) startet die GUI und kann eine UAC-Abfrage auslösen und Anwendungsdaten initialisieren. [cli.py](<cli.py>) dient der Automatisierung ohne GUI-Start. Nach der Installation der oben genannten Abhängigkeiten die Befehle aus dem Projektstammverzeichnis ausführen. Die als Ordner bereitgestellte EXE akzeptiert dieselben CLI-Argumente nach `--cli`: `python -B cli.py` durch `VirusWise.exe --cli` ersetzen. Die separaten Installations- und Deinstallationsmodi sind oben beschrieben.

**1. Windows PowerShell: starten, einen API-Schlüssel für die Sitzung setzen und den Exitcode auslesen**

Der folgende VirusTotal-Befehl führt eine echte Hash-Abfrage über das Netzwerk durch, erlaubt aber keinen Upload. Für Uploads ist zusätzlich `--allow-upload` erforderlich. Den Schlüssel nicht in einem gemeinsam genutzten Terminalverlauf oder in Protokollen speichern. Nach Gebrauch den Schlüssel aus der Sitzung entfernen.

~~~powershell
# Durch den Pfad zum lokalen Projekt ersetzen und dessen Python-Umgebung verwenden.
Set-Location 'C:\path\to\viruswise'
python -B main.py
# Der obige Befehl blockiert bis zum Schließen der GUI; CLI-Aufrufe in einem anderen Terminal ausführen.
python -B cli.py doctor --json

# Nur für diese PowerShell-Sitzung setzen. Eigenen Schlüssel eintragen und nicht einchecken.
$env:VIRUSWISE_VT_API_KEY = '<your-api-key>'
python -B cli.py scan 'C:\Samples\sample.exe' --engine virustotal --allow-network --timeout 120 --json
$scanExitCode = $LASTEXITCODE
Write-Host "Scan exit code: $scanExitCode"
Remove-Item Env:VIRUSWISE_VT_API_KEY
~~~

**2. Empfohlene Einbindung: die CLI als Subprozess aufrufen**

Das folgende vollständige Beispiel ruft den rein lesenden Befehl `doctor` auf. Die auskommentierte Alternative zeigt den Aufruf eines Scans. Jedes Argument separat übergeben und `shell=True` vermeiden. Mit einem absoluten Pfad zum Projekt kann das aufrufende Programm aus einem anderen Arbeitsverzeichnis gestartet werden. Wird eine andere Python-Umgebung verwendet, `sys.executable` durch den absoluten Pfad zum entsprechenden Interpreter ersetzen.

~~~python
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"C:\path\to\viruswise")  # Pfad zum lokalen Projekt eintragen.
# Den Interpreter der Umgebung verwenden, in der die Abhängigkeiten von VirusWise installiert sind.
args = [sys.executable, "-B", str(ROOT / "cli.py"), "doctor", "--json"]
# Für einen Scan mit ausdrücklicher Freigabe die Argumente nach cli.py ersetzen durch:
# ["scan", r"C:\Samples\sample.exe", "--engine", "virustotal",
#  "--allow-network", "--timeout", "120", "--json"]
# VIRUSWISE_VT_API_KEY wird aus der Prozessumgebung übernommen, nicht aus argv.
try:
    completed = subprocess.run(
        args, cwd=str(ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=False, timeout=180,
    )
except subprocess.TimeoutExpired:
    raise RuntimeError("Caller wait expired; external effects may still be active")

try:
    response = json.loads(completed.stdout)
except json.JSONDecodeError:
    raise RuntimeError("No complete JSON response; inspect stderr locally")

print("exit_code:", completed.returncode)
print("status:", response["status"])
print("result:", response["result"])
print("errors:", response["errors"])
# Antworten mit einem Exitcode ungleich null können nützliche Informationen enthalten; nicht mit check=True verwerfen.
# Exitcode 0 bestätigt keine unbedenkliche Datei; bei Exitcode 6 / ready=False keine Tests freigeben.
~~~

Der Timeout des Subprozesses begrenzt nur die Wartezeit des aufrufenden Programms und kann die CLI beenden. Er ist unabhängig vom kooperativen `--timeout`-Budget der CLI und kann weder einen Upload noch eine gespeicherte Positivliste oder eine SCM-Anforderung rückgängig machen. Aus einer fehlenden oder abgeschnittenen Antwort nicht auf Erfolg schließen.

**3. Direkte Python-API: eine Datei oder einen Ordner scannen**

Die folgenden Beispiele aus dem Projektstammverzeichnis ausführen oder dieses Verzeichnis ausdrücklich in den Python-Importpfad des aufrufenden Prozesses aufnehmen. Das VirusTotal-Beispiel führt eine echte Hash-Abfrage durch, lädt aber keine Datei hoch. Zuerst `VIRUSWISE_VT_API_KEY` setzen. Anders als beim CLI-Wrapper muss `api_key` dem Scanner ausdrücklich übergeben werden.

~~~python
import os
import threading
from core.scanning import ScanError, scan_path

cancel = threading.Event()
try:
    result = scan_path(
        r"C:\Samples\sample.exe", engine="virustotal",
        api_key=os.environ["VIRUSWISE_VT_API_KEY"],
        allow_network=True, allow_upload=False, timeout=120,
        cancel_event=cancel,
    )
except ScanError as exc:
    print({"code": exc.code, "exit_code": exc.exit_code})
else:
    print(result["status"], result["verdict"])
    for item in result["results"]:
        print(item)
# Ein anderer Thread kann cancel.set() aufrufen; der Abbruch erfolgt kooperativ.
~~~

Für ClamAV die absoluten Pfade zu einem überprüften Engine-Verzeichnis und zum Verzeichnis der offiziellen Signaturdatenbank angeben. Dieser Scan läuft offline, benötigt keinen API-Schlüssel, verwendet die VirusTotal-Positivliste nicht und ergreift bei Funden keine automatischen Gegenmaßnahmen.

~~~python
from core.scanning import scan_path

result = scan_path(
    r"C:\Samples", engine="clamav",
    clamav_engine_dir=r"C:\Tools\ClamAV",
    clamav_database_dir=r"C:\Tools\ClamAV\database",
    timeout=120,
)
print(result["status"], result["verdict"])
~~~

Für einen benutzerdefinierten ClamAV-Scan ein nicht leeres Tupel mit absoluten Windows-Pfaden mit Laufwerksbuchstaben und `clamav_scope="custom"` übergeben. Für einen vollständigen Scan `path=None` und `clamav_scope="full"` übergeben. Archive werden nur nach ausdrücklicher Freigabe entpackt. Ohne einen `authorize_archives`-Callback, der ausdrücklich `True` zurückgibt, werden erkannte Archive übersprungen.

`scan_path()` liefert ein Python-Dictionary mit den Scandaten, **nicht** das JSON-Antwortformat der CLI. Schlägt eine Vorabprüfung fehl, wird `ScanError` ausgelöst. Fehler während des Scans und Teilergebnisse werden normalerweise über `status` und über die Ergebnisse je Datei zurückgegeben. Ordner werden rekursiv gescannt. Der optionale Callback `on_event` erhält Dictionaries mit `type` und `scan_id`. Callbacks werden synchron ausgeführt und sollten weder blockieren noch Ausnahmen auslösen.

**4. Direkte Python-API: den installierten Schutzdienst abfragen, starten oder beenden**

Der unten gezeigte Aufruf von `start()` ist ein realer Vorgang mit ausdrücklicher Freigabe: Er kann die Positivliste aufzeichnen und speichern sowie den Dienststart anfordern. Er setzt die Ein-Stunden-Regel selbst durch; aufrufende Programme müssen vorher keine Positivliste aufzeichnen. Während der Aufzeichnung muss das System in einem bekanntermaßen sauberen Zustand sein. Der Aufruf installiert keinen Dienst und erhöht keine Rechte automatisch.

~~~python
from core.defense_control import start, status, stop

print(status())  # Rein lesende Abfrage des installierten Dienstes und der Metadaten der Positivliste.
result = start(allow_system_effects=True, timeout=120)
print(result)
if not result["ready"]:
    print("Protection readiness is not confirmed; do not run dependent tests.")

# Separater, bewusster Stopp; nie automatisch nach einem unbestätigten Start aufräumen:
# result = stop(allow_system_effects=True, timeout=120)
~~~

Diese APIs geben Dictionaries der Form `{ok, ready, code, exit_code, ...}` zurück, nicht das JSON-Antwortformat der CLI. Ein erfolgreiches `status()` bestätigt nur die Abfrage. Alle aktuellen Ergebnisse enthalten `ready=False`; selbst bei SCM-Status `RUNNING` nach `start()` lautet das Ergebnis `readiness_unconfirmed` mit Exitcode `6`. `start()` und `stop()` akzeptieren auch `cancel_event` und `on_event`. Dienst- und Aufzeichnungsereignisse verwenden `event` statt des Scanner-Felds `type`. Die Callback-Formate nicht verwechseln.

**5. Optional: Positivliste ausdrücklich aufzeichnen**

Diese Funktion nur verwenden, um bewusst eine neue Positivliste zu erfassen und zu speichern. Sie ermittelt mindestens 30 Sekunden lang laufende ausführbare Dateien, berechnet ihre Hashes und schreibt Positivlisten- und Konfigurationsdaten. Sie ist keine rein lesende Prüfung und startet den Schutz nicht. Normalerweise übernimmt `start()` die Aufzeichnung automatisch. Bei einer manuellen Aufzeichnung in der GUI pausiert diese ihren eigenen Schutz. Der direkte Aufruf der Aufzeichnung pausiert weder den GUI- noch den Dienstschutz.

~~~python
from core.whitelist_recording import record_whitelist

result = record_whitelist(duration=30, timeout=120)
print(result["ok"], result["code"])
# ok=True bedeutet, dass die Aufzeichnung gespeichert wurde, nicht dass der Schutz bereit ist.
~~~

### Konfiguration
Einstellungen möglichst in der GUI vornehmen. Der [Konfigurationslader](<utils/config.py>) ermittelt das Datenverzeichnis erst bei Bedarf. Boolesche Werte werden im Textformat als `1` bzw. `0` gespeichert. Zu überwachende Pfade werden durch `|` getrennt. CLI-Scans lesen diesen GUI-API-Schlüssel nicht. Die GUI speichert die Werte für `clamav_*` nach dem Einrichten oder Prüfen der Engine und der Signaturdatenbanken. Diese Werte über die Seite „Scan“ setzen, nicht durch Bearbeiten des Beispiels. Die letzten beiden Felder werden nach einer erfolgreichen Aufzeichnung zusammen aktualisiert. Vor der ersten Aufzeichnung beide leer lassen und weder Werte erfinden noch sie manuell fortschreiben. Auch eine fehlende oder abweichende Snapshot-Kennung erfordert eine neue Aufzeichnung.

~~~ini
apikey=
sensitive=0
auto_process=0
virustotal=1
clamav_engine_dir=
clamav_database_dir=
clamav_custom_paths=0
ad_enabled=0
delete_protection=1
batch_delete_threshold=5
modify_protection=1
monitor_dirs=C:/example/one|D:/example/two
wl_by_name=0
wl_by_hash=1
ad_warned_on_enable=0
theme=default
last_whitelist_recorded_at=
last_whitelist_snapshot_id=
~~~

## Schutzstufen
Das System staffelt seine Maßnahmen nach Punktzahl:

| Punktzahl | Maßnahme |
|------------|--------|
| 0-20 | Nur protokollieren |
| 20-50 | Warnmeldung ausgeben |
| 50-80 | Warnung mit hoher Priorität ausgeben und Prozess markieren |
| 80+ | Höchste Sperrstufe: Prozess anhalten oder beenden und Sperrregeln dauerhaft speichern |

## Protokollierung
Alle Vorgänge werden mit Zeitstempel protokolliert. Die Protokolle sind in der GUI und an folgenden Stellen einsehbar:
- `crash.log` – Absturzprotokoll für Ausnahmen
- Konsolenausgabe zur Überwachung in Echtzeit

## Hinweise
- Beim ersten Start kann es nötig sein, die Positivliste aufzuzeichnen (30 Sekunden Prozesserfassung).
- Der aktive Schutz arbeitet am besten, wenn die Positivliste bereits Einträge enthält.
- Einige Funktionen erfordern Administratorrechte.
- Für optimalen Schutz muss der Windows-Dienst unter dem Konto LocalSystem laufen.

---

## Schnellstart

1. **Erster Start:** `python main.py` ausführen.
2. **Positivliste aufzeichnen:** In den Einstellungen auf „Prozesse 30 Sekunden lang aufzeichnen“ klicken. Dabei werden 30 Sekunden lang alle Prozess-Hashes erfasst.
3. **Aktiven Schutz einschalten:** In den Einstellungen „Aktiven Schutz aktivieren“ auswählen.
4. **Überwachung starten:** Das System beginnt, Prozesse zu überwachen.
5. **Eine Datei oder einen Ordner scannen:** ClamAV für einen Offline-Scan oder VirusTotal für eine Cloud-Analyse auswählen.
6. **Vollständigen Scan ausführen:** ClamAV → `Alle Laufwerke` auswählen, um geeignete Dateien auf lokalen Festlaufwerken zu scannen.
