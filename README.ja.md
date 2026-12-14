# VirusWise

[English](./README.md) | [简体中文](./README.zh-CN.md) | **日本語** | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | [Español](./README.es.md)

VirusWise は Windows 向けのセキュリティツールです。ダウンロードしたファイルを ClamAV でスキャンしたり、VirusTotal で複数のウイルス対策エンジンの判定を確認したりできます。アクティブ防御を有効にすると、実行中のプログラムの不審な動きを検知して警告を表示し、必要に応じてプロセスを一時停止します。

## 初めてのスキャン

1. [リリースページ](https://github.com/jerry4130845-thebest/viruswise/releases) から Windows x64 版をダウンロードし、インストールして起動します。Python は同梱されています。
2. スキャン画面で **ClamAV** を選び、**ClamAV をセットアップ** をクリックします。エンジンと定義ファイルのダウンロードが済めば、オフラインでスキャンできます。
3. ダウンロードしたファイルを選んでスキャンを開始します。脅威が見つかった場合は結果画面から隔離できます。

フォルダー全体や複数の場所も指定できます。フルスキャンの対象はドライブ文字のあるローカル固定ディスクです。

## VirusTotal で判定を比較する

設定に VirusTotal の API キーを入力し、スキャン画面で **VirusTotal** を選びます。ファイルやフォルダーを指定すると、ファイルごとに SHA-256 ハッシュを送信してレポートを検索します。レポートがない場合は、元のファイルをアップロードするかどうかを選べます。機密文書には ClamAV でのローカルスキャンがおすすめです。

## アクティブ防御

普段使う信頼できるアプリを開き、設定から 30 秒間のプロセス記録を開始します。実行中のプログラムが許可リストに入るので、記録中は見覚えのないファイルを開かないでください。

記録が終わったらアクティブ防御を有効にします。警告が出たらホーム画面のログと一時停止中のプロセスを確認できます。

---

## 技術資料と自動化

[CMD](#cmd) · [VirusTotal](#virustotal) · [Windows](#windows) · [JSON](#json) · [Python](#python)

### 仕組み

- [core/scanning.py](./core/scanning.py) — GUI と CLI は同じスキャン処理を使います。タスクごとに `scan_id` を発行し、サブフォルダーも含めて各ファイルの処理状況と判定を記録します。
- [core/active_defense.py](./core/active_defense.py) — WMI イベントと定期的なポーリングでプロセスを検出し、実行ファイルを許可リストと照合してから、監視対象の動作を評価します。

### CMD

インストール先で CMD を開きます。`capabilities` でコマンドとエンジン、`doctor` で依存関係、`defense status` で Windows サービスの状態を確認します。

~~~bat
VirusWise.exe --cli --help
VirusWise.exe --cli capabilities --json
VirusWise.exe --cli doctor --json
VirusWise.exe --cli defense status --json
~~~

ソースから起動する場合は、デスクトップ版には `python main.py`、CLI には `python -B cli.py` を使います。

[main.py](./main.py) → [cli.py](./cli.py)

~~~bat
python -B main.py --cli capabilities --json
python -B cli.py doctor --json
~~~

### VirusTotal

CLI は VirusTotal に対応しています。キーは GUI とは別に環境変数から読み取ります。キーとパスを置き換えてください。以下はハッシュのみを送信します。

~~~bat
set "VIRUSWISE_VT_API_KEY=YOUR_API_KEY"
VirusWise.exe --cli scan "C:\Samples\sample.exe" --engine virustotal --allow-network --json
echo %ERRORLEVEL%
VirusWise.exe --cli scan "C:\Samples" --engine virustotal --allow-network --timeout 300 --json
echo %ERRORLEVEL%
set "VIRUSWISE_VT_API_KEY="
~~~

元ファイルの送信を許可する場合のみ `--allow-upload` を追加します（1 ファイル 30 MiB まで）。自動化ではシークレット管理ツールからキーを設定します。

### Windows

**サービスの管理** · [core/defense_control.py](./core/defense_control.py)

必要なコマンドだけを実行します。VirusWiseActiveDefense の登録と削除には管理者権限が必要です。設定によっては CLI での起動と停止が制限されます。

| Windows | CMD |
| --- | --- |
| サービス登録 | `VirusWise.exe --install` |
| 起動 | `VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json` |
| 状態確認 | `VirusWise.exe --cli defense status --json` |
| 停止 | `VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json` |
| 停止後に登録解除 | `VirusWise.exe --uninstall` |

GUI 以外からの起動時は許可リストと時刻を確認します。欠落、不一致、記録から 1 時間超の場合は 30 秒以上再記録し、保存後に起動します。GUI 手動操作は時間制限の対象外です。

起動待ちでも Windows は `running` を返すことがあります。`readiness_unconfirmed` または `ready=false` なら再試行前にログと状態を確認してください。

### JSON

**スクリプトと AI での結果の読み方**

既定では JSON オブジェクトを 1 件、`--jsonl` では最終イベントを 1 件返します。スキャンと起動・停止の `--timeout` は既定で 120 秒です。I/O で超過する場合があります。

~~~text
--cli --json
├── schema_version, request_id, command, status
├── result
│   ├── scan: scan_id, verdict, counts, results[] → path, status, verdict
│   └── defense: code, ready, service_state
└── errors[] → code, message, next_action
~~~

終了コード 0 は処理完了です。`result.results` の各ファイルを確認します。`malicious` は検出、`not_flagged` は今回検出なし、`unknown` は要確認です。

| 終了コード | CLI |
| --- | --- |
| 0 | 完了 |
| 2 | 引数エラー |
| 3 | 機能・依存関係・サービスが利用不可 |
| 4 | 権限不足 |
| 5 | 失敗 |
| 6 | 一部完了または未確認 |
| 124 | 時間切れ |
| 130 | キャンセル |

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

プロジェクトのルートで両方のパスを変更して実行します。`scan_path` はレポートを直接返します。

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
