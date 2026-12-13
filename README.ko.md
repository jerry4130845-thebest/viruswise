# VirusWise

[English](./README.md) | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | **한국어** | [Deutsch](./README.de.md) | [Español](./README.es.md)

VirusWise는 Windows용 보안 도구입니다. 다운로드한 파일을 ClamAV로 직접 검사하거나 VirusTotal에서 여러 백신의 검사 결과를 비교할 수 있습니다. 능동 방어를 켜면 실행 중인 프로그램에서 의심스러운 동작을 발견했을 때 알림을 보내거나 해당 프로세스를 일시 중지합니다.

## 첫 파일 검사하기

1. [릴리스 페이지](https://github.com/jerry4130845-thebest/viruswise/releases)에서 Windows x64 설치 파일을 받아 설치한 뒤 VirusWise를 실행하세요. Python은 설치 파일에 포함되어 있습니다.
2. 바이러스 검사 화면에서 **ClamAV**를 선택하고 **ClamAV 설정**을 누르세요. 엔진과 바이러스 정의 파일을 내려받으면 오프라인에서도 검사할 수 있습니다.
3. 다운로드한 파일을 선택하고 검사를 시작하세요. 위협이 발견되면 결과 화면에서 파일을 격리할 수 있습니다.

폴더 전체나 여러 위치를 한 번에 검사할 수도 있습니다. 전체 검사는 드라이브 문자가 있는 로컬 고정 디스크를 대상으로 합니다.

## VirusTotal로 결과 비교하기

설정에 VirusTotal API 키를 입력한 뒤 검사 화면에서 **VirusTotal**을 선택하세요. 파일이나 폴더를 지정하면 각 파일의 SHA-256 해시를 보내 기존 보고서를 찾습니다. 보고서가 없으면 원본 파일을 업로드할지 직접 결정할 수 있습니다. 개인 문서는 ClamAV로 로컬에서 검사하는 편이 좋습니다.

## 능동 방어 켜기

평소 사용하는 신뢰할 수 있는 앱을 열고 설정에서 30초 동안 프로세스를 기록하세요. 실행 중인 프로그램이 허용 목록에 추가되므로 기록 중에는 출처가 불분명한 파일을 열지 마세요.

기록이 끝나면 능동 방어를 켜세요. 알림이 오면 홈 화면의 로그와 일시 중지된 프로세스 목록을 확인하세요.

## 명령줄과 소스 코드

설치 폴더에서 PowerShell을 열고 명령 목록, 의존성, 서비스 상태를 확인할 수 있습니다.

~~~powershell
.\VirusWise.exe --cli --help
.\VirusWise.exe --cli doctor --json
.\VirusWise.exe --cli defense status --json
~~~

소스에서 실행할 때는 데스크톱 앱은 `python main.py`, 명령줄은 `python -B cli.py`를 사용하세요.
