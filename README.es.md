# VirusWise

[English](./README.md) | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | **Español**

VirusWise es una herramienta de seguridad para Windows. Puedes analizar una descarga en tu equipo con ClamAV o comparar los resultados de varios antivirus en VirusTotal. La defensa activa vigila los programas en ejecución y puede avisarte o suspender un proceso si detecta actividad sospechosa.

## Analiza tu primera descarga

1. Descarga el instalador para Windows x64 desde [Releases](https://github.com/jerry4130845-thebest/viruswise/releases). Instala VirusWise y ábrelo. Python viene incluido.
2. En la pantalla de análisis, elige **ClamAV** y pulsa **Configurar ClamAV**. Una vez descargados el motor y las firmas, podrás analizar archivos sin conexión.
3. Selecciona el archivo descargado e inicia el análisis. Si se detecta una amenaza, puedes poner el archivo en cuarentena desde los resultados.

También puedes seleccionar una carpeta o varias ubicaciones. El análisis completo revisa los discos fijos locales con letra de unidad.

## Compara resultados con VirusTotal

Introduce tu clave de API de VirusTotal en los ajustes. Elige **VirusTotal** en la pantalla de análisis y selecciona un archivo o una carpeta. VirusWise envía el hash SHA-256 de cada archivo para buscar informes existentes. Si no hay informe, tú decides si quieres subir el archivo. Para documentos privados, usa ClamAV en tu equipo.

## Configura la defensa activa

Abre los programas de confianza que usas a diario. En los ajustes, inicia el registro de procesos de 30 segundos. Los programas en ejecución se añaden a la lista de permitidos, así que evita abrir archivos desconocidos durante el registro.

Cuando termine, habilita la defensa activa. Si recibes una alerta, consulta el registro de la pantalla principal y la lista de procesos suspendidos.

---

## Referencia técnica y automatización

[CMD](#cmd) · [VirusTotal](#virustotal) · [Windows](#windows) · [JSON](#json) · [Python](#python)

### Cómo funciona

- [core/scanning.py](./core/scanning.py) — La interfaz y la CLI comparten el motor de análisis. Cada tarea recibe un `scan_id`. El análisis recorre las subcarpetas y registra el estado y el veredicto de cada archivo.
- [core/active_defense.py](./core/active_defense.py) — La defensa activa detecta procesos mediante eventos WMI y consultas periódicas, comprueba el ejecutable frente a la lista de permitidos y evalúa el comportamiento de los procesos que requieren revisión.

### CMD

Abre CMD en la carpeta de instalación. Usa `capabilities` para consultar comandos y motores, `doctor` para comprobar dependencias y `defense status` para consultar el servicio de Windows.

~~~bat
VirusWise.exe --cli --help
VirusWise.exe --cli capabilities --json
VirusWise.exe --cli doctor --json
VirusWise.exe --cli defense status --json
~~~

Desde el código fuente, usa `python main.py` para la interfaz gráfica y `python -B cli.py` para la línea de comandos.

[main.py](./main.py) → [cli.py](./cli.py)

~~~bat
python -B main.py --cli capabilities --json
python -B cli.py doctor --json
~~~

### VirusTotal

La CLI admite VirusTotal y lee la clave del entorno del proceso, por separado de la aplicación. Sustituye la clave y las rutas. Ambos ejemplos solo envían hashes.

~~~bat
set "VIRUSWISE_VT_API_KEY=YOUR_API_KEY"
VirusWise.exe --cli scan "C:\Samples\sample.exe" --engine virustotal --allow-network --json
echo %ERRORLEVEL%
VirusWise.exe --cli scan "C:\Samples" --engine virustotal --allow-network --timeout 300 --json
echo %ERRORLEVEL%
set "VIRUSWISE_VT_API_KEY="
~~~

Añade `--allow-upload` solo si autorizas el envío del archivo original (hasta 30 MiB por archivo). En scripts, inyecta la clave desde un gestor de secretos.

### Windows

**Gestión del servicio** · [core/defense_control.py](./core/defense_control.py)

Ejecuta solo el comando que necesites. Registrar o eliminar VirusWiseActiveDefense requiere permisos de administrador. La política de instalación puede restringir el inicio y la parada.

| Windows | CMD |
| --- | --- |
| Registrar servicio | `VirusWise.exe --install` |
| Iniciar | `VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json` |
| Consultar | `VirusWise.exe --cli defense status --json` |
| Detener | `VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json` |
| Eliminar el servicio detenido | `VirusWise.exe --uninstall` |

Fuera de la interfaz gráfica se verifican la lista y su fecha. Si falta, no coincide o tiene más de una hora, se requieren al menos 30 segundos de registro y un guardado correcto antes del inicio. El uso manual de la interfaz no tiene este límite.

Windows puede indicar `running` durante el inicio diferido. Si recibes `readiness_unconfirmed` o `ready=false`, revisa el registro y el estado antes de reintentar.

### JSON

**Resultados para scripts y agentes de IA**

La salida es un objeto JSON o un único evento final con `--jsonl`. En análisis, inicio y parada, `--timeout` es de 120 segundos por defecto. Las operaciones de E/S pueden tardar más.

~~~text
--cli --json
├── schema_version, request_id, command, status
├── result
│   ├── scan: scan_id, verdict, counts, results[] → path, status, verdict
│   └── defense: code, ready, service_state
└── errors[] → code, message, next_action
~~~

El código 0 indica que terminó el comando. Revisa cada archivo en `result.results`: `malicious` indica detección, `not_flagged` indica que este análisis no detectó amenazas y `unknown` requiere revisión.

| Código de salida | CLI |
| --- | --- |
| 0 | Completado |
| 2 | Argumentos incorrectos |
| 3 | Función, dependencia o servicio no disponible |
| 4 | Falta autorización |
| 5 | Error |
| 6 | Parcial o sin confirmar |
| 124 | Tiempo agotado |
| 130 | Cancelado |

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

Ajusta ambas rutas y ejecuta desde la raíz del proyecto. `scan_path` devuelve el informe directamente.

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
