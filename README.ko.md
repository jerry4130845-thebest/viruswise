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

---

## 기술 정보와 자동화

[CMD](#cmd) · [VirusTotal](#virustotal) · [Windows](#windows) · [JSON](#json) · [Python](#python)

### 작동 원리

- [core/scanning.py](./core/scanning.py) — GUI와 CLI는 검사 모듈을 공유합니다. 작업마다 `scan_id`를 발급하고 하위 폴더까지 검사해 파일별 상태와 판정을 기록합니다.
- [core/active_defense.py](./core/active_defense.py) — WMI 이벤트와 주기적인 조회로 프로세스를 찾고 실행 파일을 허용 목록과 대조한 뒤 감시 대상의 행동에 점수를 매깁니다.

### CMD

설치 폴더에서 CMD를 열고 `capabilities`로 지원 명령과 엔진을, `doctor`로 의존성을, `defense status`로 Windows 서비스 상태를 확인하세요.

~~~bat
VirusWise.exe --cli --help
VirusWise.exe --cli capabilities --json
VirusWise.exe --cli doctor --json
VirusWise.exe --cli defense status --json
~~~

소스에서 실행할 때는 데스크톱 앱은 `python main.py`, 명령줄은 `python -B cli.py`를 사용하세요.

[main.py](./main.py) → [cli.py](./cli.py)

~~~bat
python -B main.py --cli capabilities --json
python -B cli.py doctor --json
~~~

### VirusTotal

CLI는 VirusTotal을 지원하며 GUI와 별도로 환경 변수에서 키를 읽습니다. 키와 경로를 바꾸세요. 아래 예시는 해시만 전송합니다.

~~~bat
set "VIRUSWISE_VT_API_KEY=YOUR_API_KEY"
VirusWise.exe --cli scan "C:\Samples\sample.exe" --engine virustotal --allow-network --json
echo %ERRORLEVEL%
VirusWise.exe --cli scan "C:\Samples" --engine virustotal --allow-network --timeout 300 --json
echo %ERRORLEVEL%
set "VIRUSWISE_VT_API_KEY="
~~~

원본 업로드를 허용할 때만 `--allow-upload`를 추가하세요(파일당 최대 30 MiB). 자동화 시에는 비밀 관리 도구로 키를 주입하세요.

### Windows

**서비스 관리** · [core/defense_control.py](./core/defense_control.py)

필요한 명령만 실행하세요. VirusWiseActiveDefense 등록과 제거에는 관리자 권한이 필요하며 설치 정책에 따라 시작과 중지가 제한될 수 있습니다.

| Windows | CMD |
| --- | --- |
| 서비스 등록 | `VirusWise.exe --install` |
| 시작 | `VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json` |
| 조회 | `VirusWise.exe --cli defense status --json` |
| 중지 | `VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json` |
| 중지 후 등록 해제 | `VirusWise.exe --uninstall` |

GUI 외부에서 시작할 때 허용 목록과 기록 시각을 확인합니다. 목록이 없거나 일치하지 않거나 1시간이 지났으면 최소 30초간 다시 기록하고 저장한 뒤 시작합니다. GUI 수동 조작에는 시간 제한이 없습니다.

시작 지연 중에도 Windows는 `running`을 반환할 수 있습니다. `readiness_unconfirmed` 또는 `ready=false`이면 재시도 전에 로그와 상태를 확인하세요.

### JSON

**스크립트와 AI의 결과 해석**

기본 출력은 JSON 객체 하나이며 `--jsonl`도 최종 이벤트 하나만 출력합니다. 검사와 시작·중지의 `--timeout` 기본값은 120초이며 I/O로 더 걸릴 수 있습니다.

~~~text
--cli --json
├── schema_version, request_id, command, status
├── result
│   ├── scan: scan_id, verdict, counts, results[] → path, status, verdict
│   └── defense: code, ready, service_state
└── errors[] → code, message, next_action
~~~

종료 코드 0은 명령 완료입니다. `result.results`에서 파일별로 `malicious`는 탐지, `not_flagged`는 이번 검사에서 미탐지, `unknown`은 재확인 대상으로 처리하세요.

| 종료 코드 | CLI |
| --- | --- |
| 0 | 완료 |
| 2 | 인수 오류 |
| 3 | 기능·의존성·서비스 사용 불가 |
| 4 | 권한 부족 |
| 5 | 실패 |
| 6 | 부분 완료 또는 미확인 |
| 124 | 시간 초과 |
| 130 | 취소 |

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

프로젝트 루트에서 두 경로를 바꾸고 실행하세요. `scan_path`는 보고서를 직접 반환합니다.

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
