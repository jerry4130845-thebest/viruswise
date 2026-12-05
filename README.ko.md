# VirusWise - 능동 방어 보안 플랫폼

[English](./README.md) | [简体中文](./README.zh-CN.md) | [日本語](./README.ja.md) | **한국어** | [Deutsch](./README.de.md) | [Español](./README.es.md)

## 개요

VirusWise는 악성일 가능성이 있는 프로세스 동작을 실시간으로 탐지·분석하고 대응하는 Python 기반 능동 방어 보안 플랫폼입니다. 프로세스 모니터링, 행위 점수 산정, ClamAV 로컬 검사, VirusTotal 클라우드 검사 등 여러 방어 계층을 결합합니다.

VirusWise는 더 이상 Microsoft Defender를 검사 엔진으로 사용하지 않습니다. Windows의 Microsoft Defender를 제거하거나 비활성화하거나 설정을 변경하지는 않습니다.

## 주요 기능

- 능동 방어 엔진(P0-P5):
  - P0: 서비스 통합, 자체 보호, 디렉터리 ACL 보호
  - P1: WMI로 프로세스 생성 감시, WMI를 사용할 수 없으면 폴링으로 대체
  - P2: Restart Manager로 관련 프로세스 식별 및 핸들 스냅샷 캐싱
  - P3: 슬라이딩 윈도우 기반 행위 점수 산정과 단계별 대응
  - P4: 백프레셔를 적용한 2단계 우선순위 큐
  - P5: HMAC 검증을 통한 설정 무결성 확인
- Windows 서비스: LocalSystem 서비스(VirusWiseActiveDefense)로 실행
- ClamAV 로컬 검사: 파일, 폴더, 사용자 지정 대상 또는 검사 가능한 로컬 고정 드라이브를 오프라인으로 검사
- VirusTotal 클라우드 검사: API 연동을 통한 선택적 악성코드 분석
- 프로세스 허용 목록: 이름과 해시를 기준으로 허용
- 격리: 탐지된 위협을 따로 격리
- 디지털 서명 검증: 파일의 진위 확인
- 행위 점수 산정: 점수(0-80+)를 기준으로 위협 평가
- 자동 시작 관리: Autoruns 도구 연동
- 브라우저 확장 프로그램(Chrome/Edge): Safe Browsing v5로 URL을 실시간 검사(압축 해제된 확장 프로그램은 `browser_extension/`에 있으며, ZIP 파일은 GitHub Releases에서 제공)
- 사용자 지정 테마: 인터페이스를 취향에 맞게 변경

## 빌드

### 사전 요구 사항

- Python 3.8 이상
- Windows 운영 체제(서비스 기능에는 Windows가 필요)
- 서비스 설치에 필요한 관리자 권한

### 설치

1. 프로젝트를 복제하거나 다운로드합니다.
2. `pywin32`, `psutil`, `requests`, `customtkinter`, `Pillow`, `win10toast`가 설치된 환경을 준비합니다. 현재 종속성 명세 파일은 없습니다. `win10toast`에는 `pkg_resources`를 포함한 setuptools가 필요합니다(개발 환경: setuptools 65.5.0). EXE를 빌드하려면 PyInstaller도 필요합니다.
3. 앱을 설정합니다.
   - 환경설정은 GUI의 **설정** 페이지에서 변경하세요. Python 소스는 수정하지 마세요.
   - 클라우드 검사를 사용하려면 VirusTotal API 키를 설정하세요.
   - 설정에서 모니터링할 디렉터리를 지정하세요.
4. `python main.py`로 앱을 실행합니다.

### 소스 및 EXE 배포

[main.py](<main.py>)는 이제 GUI, 서비스 관리, CLI, SCM 서비스 실행 모드를 분리합니다. 인수 없이 실행하면 GUI가 열립니다. 다른 모드는 GUI 모듈을 가져오거나 데이터 디렉터리를 초기화하거나 GUI 권한을 상승시키기 전에 분기됩니다.

PyInstaller와 런타임 종속성이 설치된 환경에서 [viruswise.spec](<viruswise.spec>)을 사용해 **Windows용 onedir 배포본을 빌드**합니다.

~~~powershell
python -B -m PyInstaller viruswise.spec
# 읽기 전용 확인: 서비스를 설치하거나 시작하지 않습니다.
.\dist\VirusWise\VirusWise.exe --help
.\dist\VirusWise\VirusWise.exe --cli doctor --json
~~~

EXE만 옮기지 말고 **생성된 디렉터리 전체**를 최종 위치에 배포하세요. 콘솔이 있는 onedir 방식이며, onefile이나 windowed 모드가 아닙니다. GUI를 실행할 때도 콘솔이 표시될 수 있습니다. 실행 파일 매니페스트는 권한 상승을 요구하지 않습니다. 기존의 인수 없는 GUI 실행 경로만 UAC 승인을 요청할 수 있습니다. 번들에는 Python 런타임 라이브러리가 포함되지만 대상 시스템과의 호환성은 별도로 확인해야 합니다.

빌드 명세는 표준 훅, 명시적으로 지정한 네이티브 및 서비스 모듈, 토스트 알림 아이콘과 메타데이터, [ui/theme.py](<ui/theme.py>)에서 가져온 테마를 사용합니다. 기존 사용자 설정, 키, 허용 목록, 로그, 격리 데이터는 빌드에 포함하지 않습니다. 빌드 도구의 지원 범위는 소스 실행에 필요한 최소 Python 버전과 별개입니다. 개발 환경의 빌드에는 Python 3.11과 PyInstaller 6.20.0을 사용합니다. 빌드 명세는 종속성을 설치하지 않습니다.

관리자 권한 PowerShell에서 **설치**합니다. 소스와 EXE 중 하나만 선택하세요.

~~~powershell
# 소스: 프로젝트 루트에서 실행
python -B main.py --install
# 또는 EXE: 최종 배포 디렉터리에서 실행
.\VirusWise.exe --install
~~~

설치는 `VirusWiseActiveDefense`를 LocalSystem 계정, 수동 시작, 독립 프로세스 방식으로 등록하기만 합니다. 방어를 시작하거나 허용 목록을 기록하거나 디렉터리 ACL을 변경하거나 부팅 시 자동 시작을 설정하지 **않습니다**. 소스 배포의 ImagePath에는 Python 인터프리터의 절대 경로와 [main.py](<main.py>), `--service`가 들어갑니다. EXE 배포의 ImagePath에는 배포된 실행 파일의 절대 경로와 `--service`가 들어가며, 임시 압축 해제 경로는 사용하지 않습니다. 배포본과 종속성을 해당 위치에 유지하고 LocalSystem이 접근할 수 있도록 하세요. 실제 운영 환경에서는 관리자만 수정할 수 있는 디렉터리를 사용하세요. 일반 사용자가 수정할 수 있는 서비스 코드는 안전하지 않습니다.

등록 내용이 같으면 `already_installed`를 반환합니다. 이름은 같지만 명령, 계정, 시작 방식 또는 서비스 유형이 다른 서비스가 있으면 변경하지 않고 `deployment_mismatch`를 반환합니다. 위치를 옮기거나 소스와 EXE 배포 방식 간에 전환하려면 기존 배포본에서 서비스를 중지하고 제거한 뒤 새 위치에서 설치하세요. 이전 버전의 서비스 등록은 관리자가 확인해야 할 수 있으며, 기존 등록을 자동으로 인수하거나 덮어쓰지 않습니다.

컨트롤러로 **상태를 조회하거나 서비스를 시작**합니다. 배포 방식에 맞는 명령을 선택하고, 시작할 의도가 있을 때만 시작 명령을 실행하세요.

~~~powershell
# 소스: python -B cli.py ...도 계속 지원합니다.
python -B main.py --cli defense status --json
python -B main.py --cli defense start --allow-system-effects --timeout 120 --json
# EXE에서 동일한 작업을 수행하는 명령:
.\VirusWise.exe --cli defense status --json
.\VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json
~~~

GUI를 거치지 않고 시작할 때도 기준 목록의 1시간 유효 기간과 스냅샷 식별자 일치 여부를 확인하며, 필요하면 30초 동안 새 기준 목록을 기록해 저장합니다. 컨트롤러는 SCM 시작 인수로 스냅샷을 전달합니다. 인수 없는 `net start`나 Windows의 서비스 앱을 사용하지 마세요. 스냅샷이 없으면 시작 요청이 거부됩니다. `--service`는 내부 SCM 디스패처를 실행하는 옵션이지 방어를 수동으로 시작하는 명령이 아닙니다. 대화형으로 실행하면 실패합니다. 설치에 성공했거나 SCM 상태가 RUNNING이어도 방어 준비가 완료된 것은 아닙니다. 준비 완료 확인 기능이 구현되기 전까지 시작 명령은 `ready=false`와 종료 코드 `6`을 반환합니다.

서비스를 없애려는 경우에만 **중지한 뒤 제거**하세요. 배포 방식에 맞는 명령을 사용하고, 중지가 성공했는지 확인한 뒤 제거하세요.

~~~powershell
# 소스:
python -B main.py --cli defense stop --allow-system-effects --timeout 120 --json
python -B main.py --uninstall
# 또는 EXE:
.\VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json
.\VirusWise.exe --uninstall
~~~

제거 시 배포 정보가 일치하는지 확인하며, 서비스가 이미 중지되어 있어야 합니다. 제거 명령은 서비스를 자동으로 중지하지 않습니다. 서비스 등록만 삭제하고 프로그램 파일, 설정, 허용 목록, 로그는 그대로 둡니다. 열린 서비스 핸들이 있으면 Windows에서 삭제가 지연될 수 있습니다. `pending_delete`와 종료 코드 `6`은 삭제가 확인되지 않았음을 뜻합니다. 이후 SCM 조회에서 서비스가 없음을 확인해야 `uninstalled`와 종료 코드 `0`을 반환합니다. 등록되지 않은 서비스를 제거하려 하면 `not_installed`와 종료 코드 `3`을 반환합니다.

**관리 명령의 출력:** `--install`과 `--uninstall`은 함께 사용할 수 없으며 추가 매개변수를 받지 않습니다(`--json`을 붙이지 마세요). 이 명령은 CLI 응답 래퍼가 **아닌**, `ok`, `ready`, `code`, `exit_code`와 해당 요청 플래그(`install_requested` 또는 `uninstall_requested`)가 들어 있는 컨트롤러 결과 JSON 객체를 출력합니다. 컨트롤러가 실행되기 전에 인수 또는 플랫폼 오류가 발생할 수 있습니다. 종료 코드: `2` 잘못된 인수, `3` 사용 불가 또는 미설치, `4` 권한 또는 승인 없음, `5` 실패, `6` 삭제 미확인, `130` 중단. 요청 플래그는 실패나 중단 이후에도 요청한 변경이 적용되었을 가능성을 나타냅니다. 다시 시도하기 전에 상태를 조회하세요. 자동 권한 상승은 하지 않습니다. `--cli ...`는 기존 CLI JSON/JSONL 스키마와 동의 플래그를 그대로 사용합니다. 이 모드의 기능 목록은 CLI에 관한 것이며 별도의 설치 프로그램에는 적용되지 않습니다.

Python에서 하위 프로세스로 호출할 때는 아래에 나오는 소스용 인수 목록 대신 `[r"C:\Apps\VirusWise\VirusWise.exe", "--cli", "doctor", "--json"]`을 사용해 JSON 파싱, 시간 제한, 종료 코드 확인을 그대로 유지할 수 있습니다. 빌드 및 읽기 전용 스모크 테스트는 SCM 서비스의 전체 수명 주기나 방어 효과를 검증하지 않습니다. 실제 서비스 수명 주기 테스트는 명시적으로 승인된 Windows 테스트 시스템에서만 수행하세요.

## 사용법

### 그래픽 사용자 인터페이스(GUI)

`python main.py`로 그래픽 인터페이스를 실행합니다.

1. **홈**: 시스템 상태와 최근 로그를 한눈에 확인합니다.
2. **검사**:
   - **ClamAV:** `단일 파일`, `폴더`, `사용자 지정` 또는 `전체 디스크`를 선택할 수 있습니다. 전체 검사는 드라이브 문자가 할당된 로컬 고정 드라이브에서 검사 가능한 파일을 대상으로 하며, 모든 파일과 장치를 검사하는 것은 아닙니다.
   - **VirusTotal:** `단일 파일` 또는 `폴더`만 선택할 수 있습니다.
   - ClamAV를 사용할 준비가 되지 않았다면 **검사** 페이지에서 **ClamAV 설정**을 통해 준비하거나(엔진 및 서명 데이터베이스를 다운로드할 수 있음), **ClamAV 경로 지정**에서 기존 엔진 및 데이터베이스 디렉터리를 선택하세요. 검사 자체는 오프라인으로 실행됩니다.
   - **검사 시작**을 눌러 검사를 실행하고 결과를 확인합니다.
   - 탐지된 위협을 격리 폴더로 옮깁니다.
3. **설정**:
   - VirusTotal API 키를 설정합니다.
   - 능동 방어에서 모니터링할 디렉터리를 지정합니다.
   - 행위 점수 임계값을 조정합니다.
   - 이름 또는 해시를 기준으로 **허용 목록 규칙**을 관리합니다.
   - 인터페이스 테마를 선택합니다.
   - **Language / 语言**에서 데스크톱 앱의 언어 6개 중 하나를 선택할 수 있습니다. 선택 사항은 즉시 저장되며 다음에 VirusWise를 실행할 때 적용됩니다. CLI와 브라우저 확장 프로그램에는 영향을 주지 않습니다.
   - **능동 방어 사용**을 켜거나 끕니다.
4. **도구**:
   - **시작 항목 관리**로 자동 시작 항목을 관리합니다.
   - **바탕 화면 바로 가기 만들기**로 바로 가기를 만듭니다.
   - **격리 폴더 열기**로 격리 폴더를 엽니다.
   - 릭롤 이스터 에그: Ctrl+Shift+R을 누르거나 **절대 누르지 마세요**를 클릭합니다.
5. **일시 중지된 프로세스**: 현재 일시 중지된 프로세스를 확인하고 관리합니다.
6. **허용 목록**: 허용된 프로세스를 확인하고 관리합니다.

### 명령줄 사용법

GUI는 이전과 같이 `python main.py`로 시작합니다. 자동화에는 독립된 [CLI 진입점](<cli.py>), [공용 검사 모듈](<core/scanning.py>), [설치된 서비스 컨트롤러](<core/defense_control.py>)를 사용합니다. 도움말, `capabilities`, `doctor`는 여전히 표준 라이브러리만 사용하며 GUI를 시작하거나 권한을 상승시키거나 설정을 읽거나 네트워크에 접속하거나 앱 디렉터리를 만들지 않습니다.

프로젝트 루트에서 실행합니다.

~~~text
python -B cli.py --help
python -B cli.py capabilities --json
python -B cli.py doctor --json
python -B cli.py defense status --json

# 아래 예제는 실제로 발생하는 부수 효과를 명시적으로 허용합니다. 민감한 데이터나 테스트 데이터에 무심코 실행하지 마세요.
python -B cli.py scan "C:\Samples" --engine virustotal --allow-network --timeout 120 --json
python -B cli.py scan "C:\Samples\sample.exe" --engine virustotal --allow-network --allow-upload --timeout 120 --json
python -B cli.py defense start --allow-system-effects --timeout 120 --json
python -B cli.py defense stop --allow-system-effects --timeout 120 --json
~~~

**검사와 동의**

- `scan`은 파일 또는 폴더를 대상으로 하며 검사 엔진은 `--engine virustotal`만 지원합니다. ClamAV는 GUI와 Python API에서 사용할 수 있으며, CLI에서 지원할 계획은 없습니다.
- `--allow-network`는 VirusTotal(VT)에 SHA256 해시를 조회하도록 허용합니다. 조회 결과에 없는 파일을 업로드하려면 `--allow-upload`도 필요하며, 업로드는 30MB로 제한됩니다. 디렉터리를 대상으로 지정하면 그 안의 파일과 하위 디렉터리도 포함됩니다. 업로드한 콘텐츠는 제3자에게 공유될 수 있으며, 해시만 조회해도 파일 식별자가 노출됩니다.
- VT 키는 프로세스 환경 변수 `VIRUSWISE_VT_API_KEY`로 전달하세요. CLI 검사는 GUI에 저장된 키나 설정을 읽지 않으며, 다른 엔진으로 대체하지도 않습니다. 비밀 정보는 명령줄 인수나 공유 로그에 넣지 마세요.
- GUI의 VirusTotal 검사도 같은 검사 모듈을 사용하며, 작업별 업로드 동의, 감도 설정 및 검사 ID를 그대로 유지합니다. GUI는 VirusTotal 검사에 기존 허용 목록을 전달하지만 CLI는 해당 목록을 불러오지 않습니다. 허용 목록에 있어 건너뛴 파일은 검사하지 않은 것이지, 안전하다고 확인된 것이 아닙니다. GUI의 VT 검사 작업은 기본 7200초, CLI는 기본 120초가 할당됩니다.

**능동 방어와 허용 목록의 1시간 유효 기간**

- 이미 설치된 Windows 서비스 `VirusWiseActiveDefense`만 조회·시작·중지할 수 있습니다. 서비스를 자동으로 설치하거나 다시 시작하지 않고, 자동 권한 상승이나 실행 중인 GUI와의 통신도 하지 않습니다. `defense status`는 읽기 전용이지만 `doctor`와 달리 로컬 기준 목록의 메타데이터를 읽습니다. 중지할 때는 새 허용 목록을 기록하지 않습니다. `--allow-system-effects`는 능동 방어 서비스에 변경을 가하는 `defense start`와 `defense stop` 전용이며 검사에는 사용하지 않습니다.
- **GUI를 거치지 않고 `defense start`를 실행하기 전에는** 읽을 수 있는 정상적인 허용 목록이 있고 `0 <= now - last_whitelist_recorded_at <= 3600`초일 때만 이를 재사용합니다. 기준 목록이 없거나 손상되었거나, 타임스탬프가 없거나 형식이 잘못되었거나 미래 시각이거나 만료되었거나, 저장된 스냅샷이 일치하지 않으면 **최소 30초** 동안 새로 기록해야 합니다. 정확히 1시간이 지난 경우까지는 유효합니다.
- 기록 기능은 실제로 실행 중인 프로그램을 열거하고 실행 파일의 해시를 계산합니다. 시스템이 안전하다고 확인된 상태에서 기록하고, 기록 중에는 테스트 프로그램을 실행하지 마세요. 접근할 수 없는 프로세스는 개별적으로 보고하며 임의로 안전하다고 판단하지 않습니다. 실행 파일을 하나라도 열거하거나 해시를 계산하지 못하면 기록을 완료할 수 없습니다. 허용 목록을 저장하고 다시 읽는 데 성공한 뒤에만 설정에 성공 타임스탬프와 스냅샷 식별자를 남깁니다.
- 기록 또는 저장이 실패·취소되거나 시간 제한을 초과하면 성공 타임스탬프가 갱신되지 않으며 서비스 시작이나 테스트도 허용되지 않습니다. 설정 저장이 나중에 실패하면 허용 목록은 이미 디스크에 쓰였을 수 있지만, 이 경우에도 기록 성공으로 간주하지 않습니다. 일반적인 GUI 설정 저장은 기록 메타데이터를 유지합니다. GUI에서 수동으로 기록하면 메타데이터는 갱신되지만 **1시간 유효 기간을 강제하지는 않습니다**.
- 서비스가 이미 동작 중인데 기준 목록이 만료된 경우, 방어가 작동 중인 상태에서 새 목록을 기록하지 않습니다. 먼저 명시적으로 서비스를 중지하세요. 자동으로 중지하거나 다시 시작하지 않습니다. 크기에 제한이 있는 스냅샷을 LocalSystem 프로필이 아닌 SCM 시작 인수로 전달하며, 제한을 넘는 스냅샷은 거부됩니다.
- **SCM의 RUNNING 상태는 허용 목록을 불러왔음을 확인해 주지 않습니다.** 현재 Windows가 시작 요청을 받아들여도 시작 명령은 `ready=false`와 `readiness_unconfirmed`(종료 코드 6)를 반환합니다. 상태 조회도 방어가 작동한다고 보증하지 않습니다. 이 결과를 근거로 파괴적인 테스트를 허용하지 마세요. 갱신된 서비스는 시작 시 유효한 스냅샷을 요구합니다. 이전 방식으로 시작하거나 인수를 생략하면 다른 계정의 허용 목록을 임의로 사용하는 대신 시작을 거부합니다. 기존에 설치된 이전 버전의 서비스 코드는 시작 인수를 무시할 수 있으므로 호환된다고 가정하지 마세요.
- 현재 능동 방어에는 작동 중인 디렉터리 감시기가 없습니다(`WATCHDOG_AVAILABLE=False`). `monitor_dirs`는 파일을 모니터링하지 않습니다. 프로세스를 제어할 때는 차단 규칙에 따른 종료나 점수 산정·일시 중지를 하기 전에 불러온 허용 목록을 확인합니다. 모든 파일을 보호한다는 의미는 아닙니다.

**출력, 시간 제한 및 제약 사항**

- 기본 출력 및 `--json`: 최종 JSON 객체 한 개를 출력합니다. `--jsonl`: 현재는 `"event":"result"`를 포함한 최종 이벤트 한 개만 출력하며 진행 상황을 스트리밍하지 않습니다. 두 플래그는 함께 사용할 수 없습니다. 일반 도움말은 텍스트로 출력하고, 기계가 읽을 수 있는 형식으로 요청하면 응답 래퍼를 사용합니다.
- 응답 래퍼: `schema_version`(`"1.0"`), `request_id`, `command`, `status`, `result`, `errors`. 오류에는 `code`, `message`, `next_action`이 포함됩니다. 최상위 상태나 종료 코드만 보지 말고 파일별 판정, 서비스 상태, `ready`를 확인하세요. 알 수 없음, 대기 중, 부분 완료, 미검사 상태는 안전 판정이 아닙니다.
- `--timeout`은 양의 유한값으로 지정하는 **협력형 작업 시간 한도**이며, 실제 경과 시간에 대한 엄격한 제한은 아닙니다. VT 요청은 연결 및 읽기 대기 시간에 제한을 적용합니다. 해시 계산, 파일 시스템 및 SCM 호출, 이미 진행 중인 요청은 다음 한도 확인 시점까지 지정 시간을 넘길 수 있습니다. 만료된 기준 목록을 다시 기록하려면 30초를 초과하는 작업 시간이 남아 있어야 합니다. 취소되거나 시간이 초과되어도 저장 데이터, 업로드 또는 서비스 상태 변경 요청이 되돌려지지는 않습니다.
- `doctor`는 로컬에서 종속성을 찾기만 하며 모듈을 실제로 가져오거나 실행 상태를 검사하지 않습니다. 네트워크 위치, 재분석 지점, 압축 파일 또는 검증할 수 없는 검색 위치는 건너뜁니다. `discoverable`이나 실행 파일의 `present` 표시는 사용할 준비가 됐다는 뜻이 아닙니다. 지원하지 않거나 검증하지 못한 항목은 명시적으로 표시합니다.
- 테스트 실행, 정리 명령, GUI IPC는 구현되어 있지 않습니다. `test`는 사용 불가로 응답합니다. 초기화 또는 출력 도중에 중단되면 완전한 응답이 남지 않을 수 있습니다. [개발 계획](<plan.md>)에는 향후 작업이 포함되어 있으며 모두 구현되었다는 뜻은 아닙니다.

| 종료 코드 | 의미 |
| --- | --- |
| 0 | 명령 완료. 파일이 안전하거나 방어가 작동한다는 보증은 아님 |
| 2 | 인수가 누락되었거나 잘못되었거나 서로 충돌함 |
| 3 | 기능, 플랫폼, 설치된 서비스 또는 종속성을 사용할 수 없음 |
| 4 | 명시적 승인 또는 운영 체제 권한이 없음 |
| 5 | 실행, 저장 또는 출력 실패 |
| 6 | 부분 완료 또는 결과 미확인. 서비스 준비 여부가 확인되지 않은 경우 포함 |
| 124 | 협력형 작업 시간 한도 초과. 엄격한 I/O 시간 제한을 보장하지 않음 |
| 130 | 취소 또는 중단 |

### 터미널 또는 다른 프로그램에서 VirusWise 호출

**진입점 선택:** GUI를 사용하려면 [main.py](<main.py>)를 실행하세요. UAC 승인을 요청하고 앱 데이터를 초기화할 수 있습니다. GUI를 띄우지 않고 자동화하려면 [cli.py](<cli.py>)를 사용하세요. 위에 나온 종속성을 설치한 뒤 프로젝트 루트에서 명령을 실행합니다. onedir 방식으로 빌드한 EXE는 `--cli` 뒤에 동일한 CLI 인수를 받으므로 `python -B cli.py`를 `VirusWise.exe --cli`로 바꾸면 됩니다. 별도의 설치 및 제거 모드는 위에서 설명했습니다.

**1. Windows PowerShell: 실행, 세션 API 키 설정 및 종료 코드 확인**

아래 VT 명령은 실제로 네트워크를 통해 해시를 조회하지만 업로드는 허용하지 않습니다. 업로드하려면 `--allow-upload`도 필요합니다. 공유 터미널 기록이나 로그에 키를 남기지 말고, 작업을 마치면 세션에서 키를 제거하세요.

~~~powershell
# 프로젝트를 내려받은 경로로 바꾼 뒤 해당 위치의 Python 환경을 사용하세요.
Set-Location 'C:\path\to\viruswise'
python -B main.py
# 위 GUI 명령은 GUI가 종료될 때까지 대기합니다. CLI 명령은 다른 터미널에서 실행하세요.
python -B cli.py doctor --json

# 현재 PowerShell 세션에만 설정합니다. 본인의 키로 바꾸되 커밋하지 마세요.
$env:VIRUSWISE_VT_API_KEY = '<your-api-key>'
python -B cli.py scan 'C:\Samples\sample.exe' --engine virustotal --allow-network --timeout 120 --json
$scanExitCode = $LASTEXITCODE
Write-Host "Scan exit code: $scanExitCode"
Remove-Item Env:VIRUSWISE_VT_API_KEY
~~~

**2. 권장 연동 방식: CLI를 하위 프로세스로 호출**

아래 전체 예제는 읽기 전용 `doctor` 명령을 실행합니다. 주석에 있는 인수로 바꾸면 검사를 호출할 수 있습니다. 각 인수를 별도 항목으로 전달하고 `shell=True`는 사용하지 마세요. 다른 작업 디렉터리에서 호출할 수 있도록 프로젝트를 내려받은 위치는 절대 경로로 지정합니다. 다른 Python 환경을 사용하려면 `sys.executable`을 해당 인터프리터의 절대 경로로 바꾸세요.

~~~python
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"C:\path\to\viruswise")  # 프로젝트를 내려받은 경로로 바꾸세요.
# VirusWise의 종속성이 설치된 Python 인터프리터나 환경을 사용하세요.
args = [sys.executable, "-B", str(ROOT / "cli.py"), "doctor", "--json"]
# 명시적으로 동의하고 검사를 실행하려면 인수 목록에서 cli.py 뒤를 다음으로 바꾸세요.
# ["scan", r"C:\Samples\sample.exe", "--engine", "virustotal",
#  "--allow-network", "--timeout", "120", "--json"]
# VIRUSWISE_VT_API_KEY는 argv가 아니라 이 프로세스의 환경에서 상속됩니다.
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
# 종료 코드가 0이 아닌 응답에도 유용한 정보가 담길 수 있습니다. check=True로 응답을 놓치지 마세요.
# 종료 코드 0은 파일이 안전하다는 보증이 아닙니다. 종료 코드 6 또는 ready=False 상태에서 테스트를 진행하지 마세요.
~~~

위 하위 프로세스의 시간 제한은 호출자가 기다리는 시간만 제한하며 CLI를 종료시킬 수 있습니다. 이는 CLI의 협력형 `--timeout` 한도와는 별개입니다. 업로드, 저장된 허용 목록 또는 SCM 요청은 되돌릴 수 없습니다. 응답이 없거나 잘렸다면 성공했다고 판단하지 마세요.

**3. Python API 직접 사용: 파일 또는 디렉터리 검사**

아래 코드는 프로젝트 루트에서 실행하거나, 프로젝트 루트 디렉터리를 호스트 프로세스의 Python 모듈 검색 경로에 명시적으로 추가한 뒤 실행하세요. VirusTotal 예제는 실제로 해시를 조회하지만 파일을 업로드하지는 않습니다. 먼저 `VIRUSWISE_VT_API_KEY`를 설정하세요. CLI 래퍼와 달리 검사 모듈을 직접 호출할 때는 `api_key`를 명시적으로 전달해야 합니다.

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
# 다른 스레드에서 cancel.set()을 호출할 수 있습니다. 취소는 협력적으로 처리됩니다.
~~~

ClamAV의 경우 검증된 엔진 디렉터리와 공식 서명 데이터베이스 디렉터리의 절대 경로를 지정하세요. 이 검사는 오프라인으로 실행되며 API 키가 필요 없고, VirusTotal용 허용 목록을 사용하지 않으며, 파일을 자동으로 치료하거나 처리하지 않습니다.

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

ClamAV 사용자 지정 검사에는 Windows 드라이브의 절대 경로를 담은 비어 있지 않은 튜플과 `clamav_scope="custom"`을 전달하세요. 전체 검사에는 `path=None`과 `clamav_scope="full"`을 전달하세요. 압축 파일의 압축 해제는 명시적으로 허용해야 합니다. `True`를 명시적으로 반환하는 `authorize_archives` 콜백이 없으면 압축 파일로 인식된 항목은 건너뜁니다.

`scan_path()`는 검사 결과 딕셔너리를 반환하며, CLI JSON 응답 래퍼를 반환하는 것이 **아닙니다**. 사전 검사에 실패하면 `ScanError`가 발생합니다. 작업 중 오류나 부분 완료 결과는 일반적으로 `status`와 파일별 결과에 담겨 반환됩니다. 디렉터리 경로를 지정하면 하위 디렉터리까지 재귀적으로 검사합니다. 선택적 `on_event` 콜백에는 `type`과 `scan_id`를 포함한 검사 딕셔너리가 전달됩니다. 콜백은 동기적으로 실행되므로 작업을 막거나 예외를 발생시키지 않아야 합니다.

**4. Python API 직접 사용: 설치된 능동 방어 서비스 조회·시작·중지**

아래 `start()`는 실제 변경을 명시적으로 허용하는 호출로서, 허용 목록을 기록·저장하고 서비스 시작을 요청할 수 있습니다. 내부에서 1시간 유효 기간을 적용하므로 호출자가 미리 기록할 필요는 없습니다. 기록 중에는 시스템을 안전하다고 확인된 상태로 유지하세요. 서비스를 설치하거나 자동으로 권한을 상승시키지는 않습니다.

~~~python
from core.defense_control import start, status, stop

print(status())  # 설치된 서비스와 기준 목록 메타데이터를 읽기 전용으로 조회합니다.
result = start(allow_system_effects=True, timeout=120)
print(result)
if not result["ready"]:
    print("Protection readiness is not confirmed; do not run dependent tests.")

# 중지는 별도의 명시적 작업입니다. 시작 결과가 불확실해도 자동으로 정리하지 않습니다.
# result = stop(allow_system_effects=True, timeout=120)
~~~

이 API는 CLI 응답 래퍼가 아닌 `{ok, ready, code, exit_code, ...}` 형태의 딕셔너리를 반환합니다. `status()`가 성공해도 조회에 성공했다는 뜻일 뿐입니다. 현재 모든 결과는 `ready=False`입니다. `start()` 호출 뒤 SCM 상태가 `RUNNING`이어도 `readiness_unconfirmed`와 종료 코드 `6`을 반환합니다. `start()`와 `stop()`은 `cancel_event`와 `on_event`도 받습니다. 서비스 및 기록 이벤트는 검사 모듈의 `type` 대신 `event` 필드를 사용합니다. 두 콜백 형식을 혼동하지 마세요.

**5. 선택 사항: 허용 목록 명시적 기록**

새 기준 목록을 직접 기록해 저장할 때만 사용하세요. 최소 30초 동안 실행 중인 프로그램을 열거하고 실행 파일의 해시를 계산해 허용 목록과 설정 데이터를 씁니다. 읽기 전용 확인이 아니며 방어를 시작하지도 않습니다. 일반적으로는 `start()`가 이 작업을 자동으로 처리합니다. GUI에서 수동으로 기록하면 GUI 자체의 방어도 일시 중지하지만, 기록 함수를 직접 호출하면 GUI나 서비스에서 작동 중인 방어를 대신 중지해 주지 않습니다.

~~~python
from core.whitelist_recording import record_whitelist

result = record_whitelist(duration=30, timeout=120)
print(result["ok"], result["code"])
# ok=True는 기록이 저장되었다는 뜻이지 방어가 준비되었다는 뜻이 아닙니다.
~~~

### 설정

환경설정은 가능하면 GUI에서 변경하세요. [설정 로더](<utils/config.py>)는 필요할 때 데이터 디렉터리 경로를 확인합니다. 텍스트 형식에서는 불리언 값을 `1`/`0`으로 표기하며, 모니터링 경로는 `|`로 구분합니다. CLI 검사는 이 GUI API 키를 읽지 않습니다. GUI는 엔진과 서명 데이터베이스를 준비하거나 검증한 뒤 `clamav_*` 값을 저장합니다. 아래 예제를 편집하지 말고 **검사** 페이지에서 설정하세요. 아래 마지막 두 필드는 기록에 성공했을 때 함께 갱신됩니다. 처음 기록하기 전에는 비워 두고 값을 임의로 만들거나 갱신하지 마세요. 스냅샷 식별자가 없거나 일치하지 않아도 다시 기록해야 합니다.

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

## 보호 단계

시스템은 점수에 따라 여러 단계로 대응합니다.

| 점수 범위 | 대응 |
| --- | --- |
| 0-20 | 로그만 기록 |
| 20-50 | 경고 알림 표시 |
| 50-80 | 우선순위가 높은 경고를 표시하고 프로세스에 표시를 남김 |
| 80+ | 최상위 단계에서 차단: 프로세스 일시 중지 또는 종료, 차단 규칙 저장 |

## 로그

모든 작업은 타임스탬프와 함께 기록됩니다. GUI에서 로그를 보거나 다음을 확인하세요.

- `crash.log`: 예외로 인한 비정상 종료 로그
- 콘솔 출력: 실시간 모니터링

## 참고 사항

- 처음 실행할 때는 30초 동안 프로세스를 수집해 허용 목록을 기록해야 할 수 있습니다.
- 허용 목록을 채워 두면 능동 방어가 가장 효과적으로 작동합니다.
- 일부 기능에는 관리자 권한이 필요합니다.
- Windows 서비스로 최적의 보호를 제공하려면 LocalSystem 계정이 필요합니다.

---

## 빠른 시작

1. 처음 실행할 때는 `python main.py`를 실행합니다.
2. 허용 목록 기록: **설정** 페이지에서 **30초간 프로세스 기록**을 클릭합니다(30초 동안 모든 프로세스의 해시를 수집).
3. 능동 방어 켜기: **설정**에서 **능동 방어 사용**을 선택합니다.
4. 모니터링 시작: 시스템이 프로세스 모니터링을 시작합니다.
5. 파일 또는 폴더 검사: 오프라인 검사에는 ClamAV를, 클라우드 분석에는 VirusTotal을 선택합니다.
6. 전체 검사: ClamAV → `전체 디스크`를 선택해 로컬 고정 드라이브에서 검사 가능한 파일을 검사합니다.
