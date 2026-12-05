# VirusWise: plataforma de seguridad de defensa activa

[English](./README.md) | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | **Español**

## Descripción general

VirusWise es una plataforma de seguridad de defensa activa basada en Python que detecta, analiza y responde en tiempo real a comportamientos potencialmente maliciosos de los procesos. Combina varias capas de protección: supervisión de procesos, puntuación de comportamiento, análisis local con ClamAV y análisis en la nube con VirusTotal.

VirusWise ya no integra Microsoft Defender como motor de análisis. Esto no elimina, desactiva ni reconfigura Microsoft Defender en Windows.

## Funciones

- Motor de defensa activa (P0-P5):
  - P0: Integración con el servicio, autoprotección y protección de carpetas mediante ACL.
  - P1: Supervisión de la creación de procesos mediante WMI, con sondeo periódico como alternativa.
  - P2: Atribución mediante Restart Manager y caché de instantáneas de identificadores abiertos.
  - P3: Puntuación de comportamiento con ventana deslizante y acciones escalonadas.
  - P4: Cola de prioridad de dos niveles con control de saturación.
  - P5: Integridad de la configuración mediante verificación HMAC.
- Servicio de Windows: se ejecuta como servicio con la cuenta LocalSystem (VirusWiseActiveDefense).
- Análisis local con ClamAV: analiza sin conexión archivos, carpetas, objetivos personalizados o unidades fijas locales que cumplan los requisitos.
- Análisis en la nube con VirusTotal: análisis de malware opcional mediante la API.
- Lista blanca de procesos: permite procesos por nombre o hash.
- Cuarentena: aísla las amenazas detectadas.
- Verificación de firmas digitales: comprueba la legitimidad de los archivos.
- Puntuación de comportamiento: evalúa las amenazas mediante una puntuación (0-80+).
- Gestión de elementos de inicio automático: integración con Autoruns.
- Extensión para Chrome y Edge: comprueba las URL en tiempo real con Safe Browsing v5 (extensión sin empaquetar en `browser_extension/`; el ZIP está disponible en GitHub Releases).
- Temas personalizables: permiten adaptar la interfaz.

## Compilación

### Requisitos previos

- Python 3.8 o posterior.
- Sistema operativo Windows (las funciones del servicio requieren Windows).
- Privilegios de administrador para instalar el servicio.

### Instalación

1. Clona o descarga el proyecto.
2. Prepara un entorno con `pywin32`, `psutil`, `requests`, `customtkinter`, `Pillow` y `win10toast`. Por ahora no hay un manifiesto de dependencias. `win10toast` requiere setuptools con `pkg_resources` (en el entorno de desarrollo se usa setuptools 65.5.0). Para generar un EXE también se necesita PyInstaller.
3. Configura la aplicación:
   - Usa la página **Configuración** de la interfaz gráfica; no edites el código Python para cambiar las preferencias.
   - Introduce tu clave de API de VirusTotal si quieres usar el análisis en la nube.
   - Configura las carpetas que se supervisarán.
4. Ejecuta la aplicación con `python main.py`.

### Despliegue desde el código fuente o como EXE

[main.py](<main.py>) ahora separa la interfaz gráfica, la gestión del servicio, la CLI y el modo de ejecución bajo el Administrador de control de servicios (SCM). Si no se pasan argumentos, se abre la interfaz gráfica. Los demás modos se seleccionan antes de importar los módulos de la interfaz, inicializar el directorio de datos o solicitar privilegios elevados para la interfaz gráfica.

**Genera la distribución de Windows en modo onedir** con [viruswise.spec](<viruswise.spec>) en un entorno que tenga PyInstaller y las dependencias de ejecución:

~~~powershell
python -B -m PyInstaller viruswise.spec
# Comprobaciones de solo lectura, sin instalar ni iniciar el servicio:
.\dist\VirusWise\VirusWise.exe --help
.\dist\VirusWise\VirusWise.exe --cli doctor --json
~~~

Despliega **toda la carpeta generada** en su ubicación definitiva, no solo el EXE. El modo onedir usa consola: no es onefile ni modo sin consola. Es posible que la interfaz gráfica también muestre una consola. El manifiesto del ejecutable no exige privilegios elevados. Solo la ruta ya existente que abre la interfaz gráfica sin argumentos puede mostrar un aviso de UAC. El paquete incluye las bibliotecas de ejecución de Python, pero aún hay que verificar la compatibilidad con el sistema de destino.

El archivo de especificación usa los hooks estándar, importaciones explícitas de módulos nativos y del servicio, el icono y los metadatos de las notificaciones y un tema extraído de [ui/theme.py](<ui/theme.py>). No incorpora configuraciones de usuario, claves, listas blancas, registros ni datos de cuarentena existentes. La compatibilidad de las herramientas de compilación es independiente de la versión mínima de Python para el código fuente: en desarrollo se compila con Python 3.11 y PyInstaller 6.20.0. El archivo de especificación no instala dependencias.

**Instala el servicio** desde PowerShell con privilegios de administrador. Elige el código fuente o el EXE, pero no ambos:

~~~powershell
# Desde el código fuente, en la raíz del proyecto:
python -B main.py --install
# O bien desde el EXE, en su carpeta de instalación definitiva:
.\VirusWise.exe --install
~~~

La instalación solo registra `VirusWiseActiveDefense` como un servicio con la cuenta LocalSystem, inicio manual y proceso propio. **No** inicia la protección, registra una lista blanca, modifica las ACL de las carpetas ni activa el arranque automático con Windows. En el despliegue desde el código fuente, `ImagePath` incluye la ruta absoluta al intérprete de Python, [main.py](<main.py>) y `--service`. En el despliegue con EXE incluye la ruta absoluta al ejecutable desplegado y `--service`, nunca una ruta de extracción temporal. Mantén el despliegue y sus dependencias en su ubicación y al alcance de LocalSystem. Usa un directorio de producción protegido por el administrador: no es seguro que los usuarios puedan modificar el código del servicio.

Un registro idéntico devuelve `already_installed`. Si ya existe un servicio con ese nombre, pero con otro comando, cuenta, modo de inicio o tipo, devuelve `deployment_mismatch` sin modificarlo. Antes de mover el despliegue o cambiar entre el código fuente y el EXE, detén y desinstala el servicio desde el despliegue original, y luego instálalo en la nueva ubicación. Es posible que un administrador tenga que revisar los registros antiguos; nunca se adoptan ni se sobrescriben de forma silenciosa.

**Consulta o inicia el servicio** mediante el controlador. Usa los comandos que correspondan a tu despliegue e inicia el servicio solo si es lo que quieres hacer:

~~~powershell
# Desde el código fuente; python -B cli.py ... sigue siendo compatible:
python -B main.py --cli defense status --json
python -B main.py --cli defense start --allow-system-effects --timeout 120 --json
# Comandos equivalentes para el EXE:
.\VirusWise.exe --cli defense status --json
.\VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json
~~~

El arranque sin interfaz gráfica mantiene el requisito de que la línea de base no tenga más de una hora y comprueba la identidad de la instantánea. Puede registrar y guardar una nueva línea de base de 30 segundos. El controlador pasa la instantánea en los argumentos de inicio del SCM. No uses `net start` sin argumentos ni la aplicación Servicios: el arranque se rechaza si falta la instantánea. `--service` es el modo interno de despacho del SCM, no un comando para iniciar la defensa manualmente; no funciona de manera interactiva. Ni una instalación correcta ni el estado `RUNNING` del SCM confirman que la protección esté lista. El arranque sigue devolviendo `ready=false` y el código de salida `6` mientras no se implemente una confirmación de disponibilidad.

**Detén y después desinstala el servicio** solo si quieres quitarlo. Elige un tipo de despliegue y verifica que el servicio se haya detenido antes de desinstalarlo:

~~~powershell
# Desde el código fuente:
python -B main.py --cli defense stop --allow-system-effects --timeout 120 --json
python -B main.py --uninstall
# O bien desde el EXE:
.\VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json
.\VirusWise.exe --uninstall
~~~

La desinstalación verifica el despliegue y exige que el servicio esté detenido; nunca lo detiene de manera implícita. Solo se elimina el registro del servicio: se conservan los archivos del programa, la configuración, la lista blanca y los registros de actividad. Los identificadores abiertos del servicio pueden demorar su eliminación en Windows: `pending_delete` y el código de salida `6` indican que no se ha confirmado. Solo una consulta posterior al SCM que confirme que el servicio ya no existe devuelve `uninstalled` y el código de salida `0`. Si el servicio no existe, la desinstalación devuelve `not_installed` y el código de salida `3`.

**Salida de las operaciones de gestión:** `--install` y `--uninstall` son mutuamente excluyentes y no admiten parámetros adicionales (no añadas `--json`). Devuelven un objeto JSON con el resultado del controlador: `ok`, `ready`, `code`, `exit_code` y el indicador correspondiente, `install_requested` o `uninstall_requested`. **No** usan la estructura de respuesta de la CLI. Los errores de argumentos o de plataforma pueden producirse antes de que se ejecute el controlador. Códigos: `2` argumentos no válidos, `3` no disponible o no instalado, `4` acceso denegado, `5` fallo, `6` eliminación sin confirmar, `130` operación interrumpida. Los indicadores permiten saber si se llegó a solicitar la operación aun cuando haya fallado o se haya interrumpido; consulta el estado antes de volver a intentarlo. No se solicitan privilegios elevados automáticamente. `--cli ...` conserva el esquema JSON/JSONL y las opciones de consentimiento de la CLI. Sus capacidades describen la CLI, no el instalador independiente.

Desde un subproceso de Python puedes usar `[r"C:\Apps\VirusWise\VirusWise.exe", "--cli", "doctor", "--json"]` en lugar de la lista de argumentos para el código fuente que se muestra más abajo, sin cambiar el análisis de JSON, los tiempos de espera ni las comprobaciones del código de salida. La compilación y las comprobaciones básicas de solo lectura no validan el ciclo de vida del servicio en el SCM ni la eficacia de la protección. Realiza pruebas reales del ciclo de vida solo en un sistema de pruebas Windows para el que tengas autorización explícita.

## Uso

### Interfaz gráfica (GUI)

Ejecuta `python main.py` para abrir la interfaz gráfica:

1. **Inicio:** estado del sistema y registros recientes.
2. **Analizar:**
   - **ClamAV:** `Un archivo`, `Carpeta`, `Personalizado` o `Disco completo`. El análisis de disco completo abarca los archivos aptos de las unidades fijas locales que tengan letra de unidad; no analiza todos los archivos ni todos los dispositivos.
   - **VirusTotal:** solo `Un archivo` o `Carpeta`.
   - Si ClamAV no está listo, usa **Configurar ClamAV** en la página **Analizar** (la configuración puede descargar el motor y las bases de datos de firmas) o usa **Configurar rutas de ClamAV** para seleccionar las carpetas del motor y de las bases de datos que ya tengas. Los análisis se ejecutan sin conexión.
   - Selecciona **Iniciar análisis** y consulta los resultados.
   - Pon en cuarentena las amenazas detectadas.
3. **Configuración:**
   - Introduce la clave de API de VirusTotal.
   - Configura las carpetas que se supervisarán para la defensa activa.
   - Ajusta los umbrales de puntuación de comportamiento.
   - Gestiona las reglas de la lista blanca por nombre o hash.
   - Selecciona el tema de la interfaz.
   - En **Language / 语言**, elige uno de los seis idiomas de la aplicación de escritorio. La selección se guarda de inmediato y se aplica al reiniciar VirusWise. No afecta a la CLI ni a la extensión del navegador.
   - Marca o desmarca **Activar defensa activa**.
4. **Herramientas:**
   - Usa **Administrar elementos de inicio** para gestionar el inicio automático.
   - Usa **Crear acceso directo en el escritorio**.
   - Usa **Abrir carpeta de cuarentena**.
   - Rickroll oculto: pulsa Ctrl+Shift+R o haz clic en **No hagas clic**.
5. **Procesos suspendidos:** consulta y gestiona los procesos que están en pausa.
6. **Lista blanca:** consulta y gestiona los procesos permitidos.

### Uso desde la línea de comandos

La interfaz gráfica se sigue abriendo con `python main.py`. Para automatizar tareas se usan el [punto de entrada independiente de la CLI](<cli.py>), el [motor de análisis compartido](<core/scanning.py>) y el [controlador del servicio instalado](<core/defense_control.py>). La ayuda, `capabilities` y `doctor` siguen usando únicamente la biblioteca estándar: no abren la interfaz gráfica, solicitan privilegios elevados, leen la configuración, acceden a la red ni crean el directorio de la aplicación.

Ejecuta los comandos desde la raíz del proyecto:

~~~text
python -B cli.py --help
python -B cli.py capabilities --json
python -B cli.py doctor --json
python -B cli.py defense status --json

# Los ejemplos siguientes autorizan efectos secundarios de forma explícita. No los ejecutes a la ligera sobre datos sensibles o de prueba.
python -B cli.py scan "C:\Samples" --engine virustotal --allow-network --timeout 120 --json
python -B cli.py scan "C:\Samples\sample.exe" --engine virustotal --allow-network --allow-upload --timeout 120 --json
python -B cli.py defense start --allow-system-effects --timeout 120 --json
python -B cli.py defense stop --allow-system-effects --timeout 120 --json
~~~

**Análisis y consentimiento**

- `scan` solo admite `--engine virustotal` y acepta como destino un archivo o una carpeta. ClamAV está disponible en la interfaz gráfica y en la API de Python; no está previsto incorporarlo a la CLI.
- `--allow-network` permite consultar un hash SHA256 en VirusTotal. Subir un archivo que no figure en VirusTotal requiere además `--allow-upload` y se limita a archivos de hasta 30 MB. Si el destino es una carpeta, se incluyen sus archivos y subcarpetas. El contenido enviado puede compartirse con terceros; consultar el hash también revela un identificador del archivo.
- Proporciona la clave de VirusTotal mediante la variable de entorno del proceso `VIRUSWISE_VT_API_KEY`. Los análisis de la CLI no leen la clave ni la configuración de la interfaz gráfica y no recurren a otro motor. No pongas secretos en los argumentos de los comandos ni en registros compartidos.
- La interfaz gráfica usa el mismo motor de análisis para VirusTotal y conserva el consentimiento de subida por tarea, la sensibilidad y los identificadores de análisis. La interfaz gráfica proporciona su lista blanca a VirusTotal; la CLI no la carga. Los archivos omitidos por la lista blanca quedan sin analizar: no se certifican como seguros. El tiempo asignado por defecto a una tarea de VirusTotal es de 7200 segundos en la interfaz gráfica y de 120 en la CLI.

**Defensa activa y regla de una hora para la lista blanca**

- Solo se puede consultar, iniciar o detener el servicio de Windows `VirusWiseActiveDefense` si ya está instalado. No hay instalación, elevación de privilegios ni reinicio implícitos, ni comunicación con una interfaz gráfica que esté abierta. `defense status` es de solo lectura, pero, a diferencia de `doctor`, lee los metadatos locales de la línea de base. Detener el servicio no registra una lista blanca nueva. `--allow-system-effects` solo se usa para cambios en el servicio de defensa activa (`defense start` y `defense stop`), no para el análisis.
- Antes de ejecutar **`defense start` sin interfaz gráfica**, solo se reutiliza una lista blanca válida y legible si `0 <= now - last_whitelist_recorded_at <= 3600` segundos. Si falta la línea de base o está dañada, si la marca de tiempo falta, no es válida, es futura o ha caducado, o si la instantánea guardada no coincide, se requiere un nuevo registro de **al menos 30 segundos**. Una hora exacta todavía es válida.
- El registrador enumera los ejecutables reales que están en ejecución y calcula sus hashes. Mantén el equipo en un estado que sepas que está limpio y no abras programas de prueba durante el registro. Los procesos individuales inaccesibles se notifican, no se dan por seguros sin avisar. Si no se puede enumerar o calcular el hash de algún ejecutable, el registro no puede completarse. Antes de guardar en la configuración la marca de tiempo del registro correcto y la identidad de la instantánea, la lista blanca se guarda y se vuelve a leer correctamente.
- Si el registro o el guardado falla, se cancela o agota el tiempo, no se actualiza la marca de tiempo del último registro correcto ni se permite iniciar el servicio o realizar las pruebas. Es posible que la lista blanca ya se haya escrito cuando falle el guardado posterior de la configuración; eso no cuenta como un registro correcto. Los cambios de configuración habituales en la interfaz gráfica conservan los metadatos del registro. El registro manual desde la interfaz gráfica los actualiza, pero **no exige que tengan menos de una hora**.
- Si el servicio ya está activo y la línea de base ha caducado, el arranque se niega a generar una nueva línea de base mientras la protección esté aplicándose. Detén el servicio explícitamente antes de continuar. No se detiene ni se reinicia de forma automática. La instantánea se pasa en los argumentos de inicio del SCM, no mediante el perfil de LocalSystem. Si supera el tamaño máximo, se rechaza.
- **El estado `RUNNING` del SCM no confirma que se haya cargado la lista blanca.** Actualmente, el arranque devuelve `ready=false` y `readiness_unconfirmed` (código de salida 6) incluso si Windows lo ha aceptado. La consulta de estado tampoco certifica que la protección esté activa. No uses estos resultados para autorizar pruebas destructivas. El servicio actualizado exige una instantánea de arranque válida. En vez de usar en silencio la lista blanca de otra cuenta, se rechaza el arranque por el método antiguo o sin argumentos. El código antiguo de un servicio ya instalado puede ignorar los argumentos de inicio: no des por hecho que sea compatible.
- La defensa activa actual no tiene habilitado ningún mecanismo de vigilancia de carpetas (`WATCHDOG_AVAILABLE=False`); `monitor_dirs` no implementa la supervisión de archivos. Al aplicar medidas sobre los procesos, se consulta la lista blanca cargada antes de terminar un proceso por una regla de bloqueo o de puntuarlo o suspenderlo. Esto no garantiza una protección integral de los archivos.

**Salida, plazos y limitaciones**

- Salida predeterminada o `--json`: un único objeto JSON final. Por ahora, `--jsonl` solo emite un evento final con `"event":"result"`; no transmite el progreso. Estas opciones son mutuamente excluyentes. La ayuda común se muestra como texto; la ayuda en formato legible por máquinas usa la estructura de respuesta.
- Estructura de respuesta: `schema_version` (`"1.0"`), `request_id`, `command`, `status`, `result` y `errors`. Los errores incluyen `code`, `message` y `next_action`. Revisa el veredicto de cada archivo, el estado del servicio y `ready`, no solo el estado general o el código de salida. Un resultado desconocido, pendiente, parcial o sin analizar nunca equivale a un resultado limpio.
- `--timeout` fija un **límite de tiempo cooperativo para la operación**, positivo y finito, no un plazo estricto de tiempo real. Las solicitudes a VirusTotal tienen límites de inactividad para la conexión y la lectura. Calcular hashes, acceder al sistema de archivos o al SCM y esperar solicitudes en curso puede superar el tiempo asignado antes de la siguiente comprobación. Si ha caducado la línea de base, volver a registrarla requiere más de 30 segundos de margen. La cancelación o el agotamiento del tiempo no revierte los datos guardados, los archivos subidos ni los cambios de estado del servicio ya solicitados.
- `doctor` solo busca dependencias de forma local; no las importa ni comprueba que funcionen en ejecución. Omite las ubicaciones de búsqueda en red, los puntos de reanálisis, los archivos comprimidos y las ubicaciones que no se pueden verificar. Que una dependencia aparezca como `discoverable` o un ejecutable como `present` no significa que estén listos para usarse. Las comprobaciones no admitidas o no verificadas se indican de forma explícita.
- No se han implementado la ejecución de pruebas, el comando de limpieza ni la comunicación entre procesos con la interfaz gráfica. `test` indica que no está disponible. Una interrupción durante la inicialización o la escritura de la salida puede dejar una respuesta incompleta o impedir que se emita. El [plan](<plan.md>) recoge trabajo futuro, no funciones cuya implementación esté garantizada.

| Código de salida | Significado |
| --- | --- |
| 0 | Comando completado; no certifica que un archivo esté limpio ni que haya protección |
| 2 | Faltan argumentos, no son válidos o son incompatibles entre sí |
| 3 | Función, plataforma, servicio instalado o dependencia no disponible |
| 4 | Falta autorización explícita o permiso del sistema operativo |
| 5 | Fallo de ejecución, guardado o salida |
| 6 | Resultado parcial o sin confirmar, incluida la falta de confirmación de que el servicio está listo |
| 124 | Se agotó el tiempo cooperativo asignado a la operación; no garantiza un límite estricto de E/S |
| 130 | Operación cancelada o interrumpida |

### Cómo llamar a VirusWise desde una terminal u otro programa

**Elige el punto de entrada:** usa [main.py](<main.py>) para la interfaz gráfica (puede mostrar un aviso de UAC e inicializar los datos de la aplicación) y [cli.py](<cli.py>) para automatizar sin abrir la interfaz gráfica. Una vez instaladas las dependencias indicadas arriba, ejecuta los comandos desde la raíz del proyecto. El EXE de la distribución onedir admite los mismos argumentos de la CLI después de `--cli`: sustituye `python -B cli.py` por `VirusWise.exe --cli`. Los modos independientes de instalación y desinstalación se describen más arriba.

**1. Windows PowerShell: iniciar, configurar una clave de sesión y capturar el código de salida**

El comando de VirusTotal que aparece a continuación realiza una consulta real de hash por la red, pero no autoriza la subida. Para autorizarla hace falta además `--allow-upload`. Evita que la clave aparezca en el historial de la terminal o en registros compartidos y elimínala de la sesión cuando termines.

~~~powershell
# Sustituye esta ruta por la de tu copia del proyecto y usa su entorno de Python.
Set-Location 'C:\path\to\viruswise'
python -B main.py
# El comando anterior bloquea la terminal hasta que se cierra la interfaz gráfica. Ejecuta la CLI en otra terminal.
python -B cli.py doctor --json

# Configura la clave solo para esta sesión de PowerShell. Sustitúyela por la tuya y no la guardes en el repositorio.
$env:VIRUSWISE_VT_API_KEY = '<your-api-key>'
python -B cli.py scan 'C:\Samples\sample.exe' --engine virustotal --allow-network --timeout 120 --json
$scanExitCode = $LASTEXITCODE
Write-Host "Scan exit code: $scanExitCode"
Remove-Item Env:VIRUSWISE_VT_API_KEY
~~~

**2. Integración recomendada: llamar a la CLI como subproceso**

Este ejemplo completo ejecuta el comando de solo lectura `doctor`. Las líneas comentadas muestran qué cambiar para iniciar un análisis. Pasa cada argumento por separado y no uses `shell=True`. Usa una ruta absoluta a tu copia del proyecto para que el programa pueda llamarla desde otro directorio de trabajo. Si usas otro entorno de Python, sustituye `sys.executable` por la ruta absoluta a su intérprete.

~~~python
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"C:\path\to\viruswise")  # Sustituye la ruta por la de tu copia del proyecto.
# Usa el intérprete o entorno en el que estén instaladas las dependencias de VirusWise.
args = [sys.executable, "-B", str(ROOT / "cli.py"), "doctor", "--json"]
# Para analizar con consentimiento explícito, sustituye los argumentos que siguen a cli.py por:
# ["scan", r"C:\Samples\sample.exe", "--engine", "virustotal",
#  "--allow-network", "--timeout", "120", "--json"]
# VIRUSWISE_VT_API_KEY se hereda del entorno de este proceso, no de argv.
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
# Las respuestas con código distinto de cero pueden aportar información útil; no las descartes con check=True.
# La salida 0 no certifica que el archivo esté limpio; la salida 6 o ready=False no deben habilitar las pruebas.
~~~

El tiempo de espera del subproceso en este ejemplo solo limita cuánto espera el programa que lo llama y puede terminar la CLI. Es independiente del límite cooperativo `--timeout` de la CLI y no puede deshacer una subida, una lista blanca guardada ni una solicitud al SCM. Si no hay respuesta o está truncada, no des por hecho que la operación se completó.

**3. API directa de Python: analizar un archivo o una carpeta**

Ejecuta estos fragmentos desde la raíz del proyecto o añade explícitamente ese directorio a la ruta de importación de Python del proceso anfitrión. El ejemplo de VirusTotal hace una consulta real de hash, pero no sube archivos. Configura antes `VIRUSWISE_VT_API_KEY`. A diferencia de la CLI, la API de análisis exige que pases `api_key` de forma explícita.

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
# Otro hilo puede llamar a cancel.set(); la cancelación es cooperativa.
~~~

Para usar ClamAV, indica las rutas absolutas de un directorio del motor validado y de su directorio oficial de bases de datos de firmas. El análisis se ejecuta sin conexión, no necesita clave de API, no usa la lista blanca de VirusTotal y no actúa automáticamente sobre los archivos.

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

Para un análisis personalizado de ClamAV, pasa una tupla no vacía de rutas absolutas de unidades de Windows y `clamav_scope="custom"`. Para un análisis de disco completo, pasa `path=None` y `clamav_scope="full"`. La extracción de archivos comprimidos requiere autorización: se omiten los archivos comprimidos reconocidos salvo que una función de retorno `authorize_archives` devuelva explícitamente `True`.

`scan_path()` devuelve un diccionario con el resultado del análisis, **no** la estructura de respuesta JSON de la CLI. Los fallos en las comprobaciones previas lanzan `ScanError`. Los fallos en la operación y los resultados parciales suelen comunicarse mediante `status` y los resultados por archivo. Si se indica la ruta de una carpeta, se analiza de forma recursiva. La función opcional `on_event` recibe diccionarios de análisis con `type` y `scan_id`. Estas funciones se ejecutan de forma síncrona y no deben bloquear ni lanzar excepciones.

**4. API directa de Python: consultar, iniciar o detener el servicio de defensa activa instalado**

La llamada a `start()` del ejemplo es una operación real y autorizada: puede registrar y guardar la lista blanca y solicitar el arranque del servicio. Aplica internamente la regla de una hora, así que no hace falta registrar la lista antes. Asegúrate de que el equipo esté limpio durante el registro. No se instala el servicio ni se solicitan privilegios elevados de forma automática.

~~~python
from core.defense_control import start, status, stop

print(status())  # Consulta de solo lectura del servicio instalado y los metadatos de la línea de base.
result = start(allow_system_effects=True, timeout=120)
print(result)
if not result["ready"]:
    print("Protection readiness is not confirmed; do not run dependent tests.")

# Detención independiente y deliberada; nunca como limpieza implícita tras un arranque incierto:
# result = stop(allow_system_effects=True, timeout=120)
~~~

Estas API devuelven diccionarios `{ok, ready, code, exit_code, ...}`, no la estructura de respuesta de la CLI. Que `status()` se ejecute correctamente solo confirma que se realizó la consulta. Todos los resultados actuales tienen `ready=False`. Aunque el SCM indique `RUNNING` después de `start()`, el resultado es `readiness_unconfirmed` con código de salida `6`. `start()` y `stop()` también aceptan `cancel_event` y `on_event`. Los eventos del servicio o del registro usan `event` en lugar del campo `type` del motor de análisis. No confundas los formatos que reciben estas funciones.

**5. Registro explícito de la lista blanca (opcional)**

Usa esta opción solo si quieres obtener y guardar una línea de base nueva. Enumera los ejecutables en ejecución y calcula sus hashes durante al menos 30 segundos, y escribe datos de la lista blanca y de la configuración. No es una comprobación de solo lectura ni inicia la defensa. Normalmente `start()` se encarga de esto automáticamente. Al registrar la lista manualmente desde la interfaz gráfica, esta también pone en pausa su propia defensa. Una llamada directa al registrador no detiene por ti las medidas de protección de la interfaz gráfica ni las del servicio.

~~~python
from core.whitelist_recording import record_whitelist

result = record_whitelist(duration=30, timeout=120)
print(result["ok"], result["code"])
# ok=True indica que el registro se guardó, no que la defensa esté lista.
~~~

### Configuración

Es preferible usar la interfaz gráfica para cambiar las preferencias. El [cargador de configuración](<utils/config.py>) determina el directorio de datos solo cuando hace falta. Los valores booleanos del formato de texto son `1` y `0`, y las rutas supervisadas se separan con `|`. Los análisis de la CLI no leen esta clave de API de la interfaz gráfica. La interfaz gráfica guarda los valores `clamav_*` después de preparar o validar el motor y las bases de datos de firmas. Configúralos desde la página **Analizar**, no editando el ejemplo. Los dos últimos campos se actualizan juntos al completar un registro correcto. Déjalos vacíos antes del primer registro y no inventes sus valores ni los actualices manualmente. Si la identidad de la instantánea no existe o no coincide, también es necesario volver a registrar la lista.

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

## Niveles de protección

El sistema aplica distintos niveles de respuesta según la puntuación:

| Intervalo de puntuación | Acción |
| --- | --- |
| 0-20 | Solo se registra la actividad |
| 20-50 | Se emite una alerta |
| 50-80 | Se emite una alerta de alta prioridad y se marca el proceso |
| 80+ | Bloqueo de máximo nivel: se suspende o termina el proceso y se guardan las reglas de bloqueo |

## Registros

Todas las operaciones se registran con su fecha y hora. Consulta los registros en la interfaz gráfica o revisa:

- `crash.log`: registro de fallos por excepciones.
- La salida de la consola para seguir la actividad en tiempo real.

## Notas

- En la primera ejecución puede ser necesario registrar una lista blanca (30 segundos de captura de procesos).
- La defensa activa funciona mejor con una lista blanca que ya contiene entradas.
- Algunas funciones requieren privilegios de administrador.
- Para ofrecer una protección óptima, el servicio de Windows requiere la cuenta LocalSystem.

---

## Inicio rápido

1. **Primera ejecución:** ejecuta `python main.py`.
2. **Registra la lista blanca:** en **Configuración**, haz clic en **Registrar procesos durante 30 segundos** para capturar los hashes de todos los procesos durante 30 segundos.
3. **Activa la defensa activa:** en **Configuración**, marca **Activar defensa activa**.
4. **Inicia la supervisión:** el sistema empezará a supervisar los procesos.
5. **Analiza un archivo o una carpeta:** selecciona ClamAV para un análisis sin conexión o VirusTotal para analizar en la nube.
6. **Analiza el disco completo:** selecciona ClamAV → `Disco completo` para analizar los archivos aptos de las unidades fijas locales.
