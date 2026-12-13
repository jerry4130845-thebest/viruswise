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

## Línea de comandos y código fuente

Abre PowerShell en la carpeta de instalación para ver los comandos, comprobar las dependencias o consultar el estado del servicio:

~~~powershell
.\VirusWise.exe --cli --help
.\VirusWise.exe --cli doctor --json
.\VirusWise.exe --cli defense status --json
~~~

Desde el código fuente, usa `python main.py` para la interfaz gráfica y `python -B cli.py` para la línea de comandos.
