# VirusWise - アクティブ防御セキュリティプラットフォーム

[English](./README.md) | [简体中文](./README.zh-CN.md) | **日本語** | [한국어](./README.ko.md) | [Deutsch](./README.de.md) | [Español](./README.es.md)

## 概要

VirusWise は、悪意のある可能性があるプロセスの挙動をリアルタイムで検出・分析し、対処するための Python ベースのアクティブ防御セキュリティプラットフォームです。プロセス監視、挙動のスコアリング、ClamAV によるローカルスキャン、VirusTotal によるクラウドスキャンを組み合わせ、多層的に保護します。

VirusWise は現在、スキャンエンジンとして Microsoft Defender と連携していません。Windows の Microsoft Defender を削除、無効化、または再設定するわけではありません。

## 機能

- アクティブ防御エンジン（P0–P5）：
  - P0：サービス統合、自己保護、ディレクトリの ACL による保護
  - P1：WMI によるプロセス作成の監視（ポーリングへのフォールバックあり）
  - P2：Restart Manager による関連プロセスの特定とハンドルスナップショットのキャッシュ
  - P3：スライディングウィンドウによる挙動のスコアリングと段階的な対処
  - P4：バックプレッシャー付きの 2 段階優先度キュー
  - P5：HMAC 検証による設定の整合性確認
- Windows サービス：LocalSystem アカウントのサービス（`VirusWiseActiveDefense`）として動作
- ClamAV ローカルスキャン：ファイル、フォルダー、カスタム対象、または条件を満たすローカル固定ドライブをオフラインでスキャン
- VirusTotal クラウドスキャン：API と連携し、必要に応じてマルウェアを分析
- プロセスのホワイトリスト：名前とハッシュに基づく許可
- 隔離：検出した脅威を隔離
- デジタル署名の検証：ファイルの正当性を確認
- 挙動のスコアリング：スコア（0～80 以上）に基づいて脅威を評価
- スタートアップ項目の管理：Autoruns ツールと連携
- ブラウザー拡張機能（Chrome／Edge）：Safe Browsing v5 によるリアルタイムの URL チェック（展開済みの拡張機能は `browser_extension/`、ZIP は GitHub Releases で入手可能）
- カスタマイズ可能なテーマ：インターフェイスの外観を変更

## ビルド

### 前提条件

- Python 3.8 以降
- Windows（サービス機能の利用に必要）
- サービスのインストールに必要な管理者権限

### インストール

1. プロジェクトをクローンまたはダウンロードします。
2. `pywin32`、`psutil`、`requests`、`customtkinter`、`Pillow`、`win10toast` が入った環境を用意します。現時点では依存関係マニフェストはありません。`win10toast` には `pkg_resources` を含む setuptools が必要です（開発環境では setuptools 65.5.0 を使用）。EXE のビルドには PyInstaller も必要です。

3. アプリケーションを設定します。
   - 設定は GUI の「設定」ページで行い、Python ソースは編集しないでください。
   - クラウドスキャンを使う場合は、VirusTotal の API キーを設定します。
   - 設定で監視対象ディレクトリを指定します。

4. アプリケーションを起動します：`python main.py`

### ソース版と EXE 版の展開

[main.py](<main.py>) は、GUI、サービス管理、CLI、SCM によるサービスホストを別々のモードとして扱います。引数なしで起動すると GUI が開きます。それ以外のモードへの振り分けは、GUI のインポート、データディレクトリの初期化、GUI の権限昇格より先に行われます。

PyInstaller と実行時の依存パッケージが入った環境で [viruswise.spec](<viruswise.spec>) を使い、**Windows 向けの onedir 配布版をビルド**します。

~~~powershell
python -B -m PyInstaller viruswise.spec
# 読み取り専用の確認。サービスのインストールや起動は行いません。
.\dist\VirusWise\VirusWise.exe --help
.\dist\VirusWise\VirusWise.exe --cli doctor --json
~~~

EXE だけでなく、**生成されたディレクトリ全体**を最終配置先に置いてください。コンソール付きの onedir ビルドであり、onefile や windowed モードではありません。GUI を起動した場合もコンソールが表示されることがあります。実行ファイルのマニフェストは権限昇格を要求しません。UAC の確認を求める可能性があるのは、従来どおり引数なしで GUI を起動する場合だけです。配布物には Python のランタイムライブラリが含まれますが、対象システムとの互換性は別途確認が必要です。

spec ファイルは、標準フック、ネイティブ機能やサービス用の明示的なインポート、トースト通知用のアイコンとメタデータ、[ui/theme.py](<ui/theme.py>) から抽出したテーマを使用します。既存のユーザー設定、キー、ホワイトリスト、ログ、隔離データは一切取り込みません。ビルドツールの動作要件は、ソース実行時の Python の最小バージョンとは別です。開発時のビルドには Python 3.11 と PyInstaller 6.20.0 を使用しています。spec ファイルは依存パッケージをインストールしません。

管理者として起動した PowerShell で**インストール**します。ソース版か EXE 版のどちらか一方を選んでください。

~~~powershell
# ソース版：プロジェクトルートから実行します。
python -B main.py --install
# または EXE 版：最終配置先のディレクトリから実行します。
.\VirusWise.exe --install
~~~

インストールでは、`VirusWiseActiveDefense` を LocalSystem アカウント、手動起動、独立プロセスのサービスとして登録するだけです。保護の開始、ホワイトリストの記録、ディレクトリの ACL の変更、起動時の自動開始の有効化は**行いません**。ソース版の ImagePath には Python インタープリターの絶対パス、[main.py](<main.py>)、`--service` が含まれます。EXE 版の ImagePath には、配置済み実行ファイルの絶対パスと `--service` が含まれ、一時展開先が使われることはありません。配置したプログラムと依存関係はそのまま維持し、LocalSystem からアクセスできるようにしてください。本番環境では管理者によって保護されたディレクトリを使用してください。一般ユーザーが書き込める場所にあるサービスコードは安全ではありません。

登録内容が同じ場合は `already_installed` が返ります。同名でも実行コマンド、アカウント、起動方法、サービスの種類のいずれかが異なる場合は、変更を加えず `deployment_mismatch` が返ります。配置先の移動やソース版と EXE 版の切り替えを行う前に、元の配置からサービスを停止してアンインストールし、新しい場所でインストールしてください。旧バージョンの登録には管理者による確認が必要な場合があります。旧登録を無断で引き継いだり上書きしたりすることはありません。

コントローラーを使って状態を**照会／起動**します。配置方法に合ったコマンドを選び、実際に起動する意図がある場合のみ起動してください。

~~~powershell
# ソース版。python -B cli.py ... も引き続き使えます。
python -B main.py --cli defense status --json
python -B main.py --cli defense start --allow-system-effects --timeout 120 --json
# EXE 版で同じ操作を行う場合：
.\VirusWise.exe --cli defense status --json
.\VirusWise.exe --cli defense start --allow-system-effects --timeout 120 --json
~~~

GUI 以外からの起動時も、ベースラインの有効期間が 1 時間以内であることと、スナップショットの識別情報が一致することを確認し、必要に応じて 30 秒間のベースライン記録を新たに行い、保存する場合があります。コントローラーは SCM の起動引数でスナップショットを渡します。引数なしの `net start` や Windows の「サービス」アプリは使用しないでください。スナップショットのない起動は拒否されます。`--service` は内部用の SCM ディスパッチャーであり、手動で防御を開始するためのコマンドではありません。対話的に実行しても失敗します。インストールの成功や SCM の RUNNING 状態は、保護の準備完了を意味しません。準備完了の通知が実装されるまでは、起動結果は `ready=false`／終了コード `6` のままです。

サービスを削除する意図がある場合に限り、**停止してからアンインストール**します。該当する配置方法を一つ選び、停止に成功したことを確かめてからアンインストールしてください。

~~~powershell
# ソース版：
python -B main.py --cli defense stop --allow-system-effects --timeout 120 --json
python -B main.py --uninstall
# または EXE 版：
.\VirusWise.exe --cli defense stop --allow-system-effects --timeout 120 --json
.\VirusWise.exe --uninstall
~~~

アンインストール時は配置内容を確認し、サービスが停止済みであることを要求します。暗黙にサービスを停止することはありません。削除するのは登録だけで、プログラムファイル、設定、ホワイトリスト、ログは残ります。開いたままのサービスハンドルがあると、Windows による削除が遅れることがあります。`pending_delete`／終了コード `6` は、削除をまだ確認できていないことを示します。再度 SCM に照会し、サービスが存在しないことを確認できた場合にのみ `uninstalled`／終了コード `0` が返ります。登録されていないサービスをアンインストールしようとした場合は `not_installed`／終了コード `3` が返ります。

**管理モードの出力：** `--install` と `--uninstall` は併用できず、追加の引数も受け付けません（`--json` は付けないでください）。出力されるのは `ok`、`ready`、`code`、`exit_code` と、操作に応じた `install_requested` または `uninstall_requested` フラグを含むコントローラー結果の JSON オブジェクトであり、CLI のレスポンス形式**ではありません**。引数やプラットフォームに関するエラーはコントローラーの実行前に発生する場合があります。終了コード：`2` は無効な引数、`3` は利用不可または未インストール、`4` は拒否、`5` は失敗、`6` は削除未確認、`130` は中断です。失敗や中断後も、操作の影響が残っている可能性を `*_requested` フラグで示します。再試行前に状態を照会してください。自動で権限を昇格することはありません。`--cli ...` では従来の CLI の JSON／JSONL スキーマと同意フラグが引き続き使われます。CLI の機能一覧は、独立したインストーラーではなく CLI 自体の機能を示します。

Python のサブプロセスから呼び出す場合は、後述のソース版の引数リストを `[r"C:\Apps\VirusWise\VirusWise.exe", "--cli", "doctor", "--json"]` に置き換え、JSON の解析、タイムアウト、終了コードの確認はそのまま使用できます。ビルドや読み取り専用のスモークテストでは、SCM のサービスライフサイクルや保護の有効性は検証できません。実際のライフサイクルを試験する場合は、明示的に許可された Windows のテスト環境でのみ行ってください。

## 使い方

### グラフィカルユーザーインターフェイス（GUI）

`python main.py` を実行すると GUI が起動します。

1. **ホーム：** システムの状態と最近のログを確認できます。
2. **スキャン：**
   - **ClamAV：** `単一ファイル`、`フォルダー`、`カスタム`、または `ディスク全体` を選択できます。「ディスク全体」の対象は、ドライブ文字が割り当てられたローカル固定ドライブ上の条件を満たすファイルです。すべてのファイルやデバイスを対象とするわけではありません。
   - **VirusTotal：** `単一ファイル` または `フォルダー` のみ選択できます。
   - ClamAV の準備ができていない場合は、「スキャン」ページで「ClamAV をセットアップ」（エンジンとシグネチャデータベースをダウンロード可能）、または「ClamAV のパスを指定」で既存のエンジンとデータベースのディレクトリを選択してください。スキャン自体はオフラインで実行されます。
   - スキャンを開始し、結果を確認できます。
   - 検出した脅威を隔離できます。
3. **設定：**
   - VirusTotal の API キーを設定します。
   - アクティブ防御の監視対象ディレクトリを設定します。
   - 挙動スコアのしきい値を調整します。
   - ホワイトリストの許可ルール（名前／ハッシュ）を管理します。
   - テーマを選択します。
   - アクティブ防御を有効または無効にします。
   - **Language / 语言** で、デスクトップ版の表示言語を 6 言語から選べます。設定はすぐに保存され、次回の VirusWise 起動時に反映されます。CLI やブラウザー拡張機能には影響しません。
4. **ツール：**
   - スタートアップ項目を管理します。
   - デスクトップショートカットを作成します。
   - 隔離フォルダーを開きます。
   - Rickroll のイースターエッグ（Ctrl+Shift+R、または「押さないでください」をクリック）を表示できます。
5. **一時停止中のプロセス：** 現在一時停止しているプロセスを確認・管理できます。
6. **ホワイトリスト：** 許可したプロセスを確認・管理できます。

### コマンドラインでの使用

GUI は引き続き `python main.py` で起動します。自動化には、独立した [CLI エントリーポイント](<cli.py>)、[共通スキャナー](<core/scanning.py>)、[インストール済みサービスのコントローラー](<core/defense_control.py>)を使用します。ヘルプ、`capabilities`、`doctor` は引き続き標準ライブラリだけで動作し、GUI の起動、権限昇格、設定の読み込み、ネットワークアクセス、アプリケーションディレクトリの作成は行いません。

プロジェクトルートで実行します。

~~~text
python -B cli.py --help
python -B cli.py capabilities --json
python -B cli.py doctor --json
python -B cli.py defense status --json

# 以下の例では副作用を明示的に許可しています。機密データやテストデータに対して安易に実行しないでください。
python -B cli.py scan "C:\Samples" --engine virustotal --allow-network --timeout 120 --json
python -B cli.py scan "C:\Samples\sample.exe" --engine virustotal --allow-network --allow-upload --timeout 120 --json
python -B cli.py defense start --allow-system-effects --timeout 120 --json
python -B cli.py defense stop --allow-system-effects --timeout 120 --json
~~~

**スキャンと同意**

- `scan` でファイルやフォルダーをスキャンするときに指定できるエンジンは `--engine virustotal` のみです。ClamAV は GUI と Python API で利用できます。CLI での ClamAV 対応は予定していません。
- `--allow-network` は VirusTotal（VT）で SHA256 ハッシュを照会することを許可します。VT に未登録のファイルをアップロードするには、追加で `--allow-upload` が必要です。上限は 30 MB です。ディレクトリを指定すると、内部のファイルとサブディレクトリも対象になります。アップロードした内容は第三者と共有される可能性があり、ハッシュ照会だけでもファイルの識別子が外部に送信されます。
- VT キーはプロセスの環境変数 `VIRUSWISE_VT_API_KEY` で渡してください。CLI のスキャンは GUI のキーや設定を読み込まず、別のエンジンにも切り替えません。機密情報をコマンド引数や共有ログに含めないでください。
- GUI での VirusTotal スキャンも同じスキャナーを使い、タスクごとのアップロード同意、感度、スキャン ID を維持します。GUI は VirusTotal によるスキャンに既存のホワイトリストを渡しますが、CLI はこれを読み込みません。ホワイトリストに該当してスキップされたファイルは未スキャンのままであり、安全性が確認されたわけではありません。GUI の VT タスクの制限時間は既定で 7200 秒、CLI では 120 秒です。

**アクティブ防御とホワイトリストの 1 時間ルール**

- 照会、起動、停止の対象は、すでにインストールされている Windows サービス `VirusWiseActiveDefense` に限られます。インストール、権限昇格、再起動、起動済みの GUI との通信を暗黙に行うことはありません。`defense status` は読み取り専用ですが、`doctor` とは異なり、ローカルのベースラインのメタデータを読み取ります。停止時にホワイトリストは新規記録されません。`--allow-system-effects` はアクティブ防御サービスの状態変更（`defense start` と `defense stop`）専用であり、スキャンには使いません。
- **GUI 以外で `defense start` を実行する前に**、読み取り可能で有効なホワイトリストを、`0 <= now - last_whitelist_recorded_at <= 3600` 秒を満たす場合に限り再利用します。ベースラインがないか破損している場合、タイムスタンプが欠落、不正な形式、未来の時刻、または期限切れの場合、あるいは保存されたスナップショットが一致しない場合は、**30 秒以上**の再記録が必要です。ちょうど 1 時間経過した時点はまだ有効です。
- 記録処理は実際に動作している実行ファイルを列挙し、そのハッシュを計算します。システムが安全と確認できている状態で記録し、記録中はテスト用プログラムを起動しないでください。アクセスできないプロセスは個別に報告され、安全とみなされることはありません。列挙や実行ファイルのハッシュ計算に失敗した場合は記録が完了しません。ホワイトリストの保存と読み戻しに成功してから、記録成功のタイムスタンプとスナップショットの識別情報を設定に記録します。
- 記録または保存が失敗、キャンセル、タイムアウトした場合、記録成功のタイムスタンプは更新されず、サービスの起動やテストは許可されません。後続の設定保存に失敗する前にホワイトリストがすでに書き込まれている場合がありますが、記録が成功したものとはみなされません。通常の GUI 設定の保存では、記録のメタデータは保持されます。GUI で手動記録するとメタデータは更新されますが、**1 時間の有効期限は適用されません**。
- ベースラインが古く、サービスがすでに稼働している場合、保護が有効な状態での学習は拒否されます。先に明示的に停止してください。自動で停止や再起動は行いません。サイズに上限のあるスナップショットは、LocalSystem のプロファイルではなく SCM の起動引数で渡します。上限を超えるスナップショットは拒否されます。
- **SCM の RUNNING 状態は、ホワイトリストの読み込み完了通知ではありません。** 現在は、Windows がサービスの起動を受け付けた場合でも、起動結果は `ready=false`／`readiness_unconfirmed`（終了コード 6）になります。状態照会の結果も、保護が有効であることを保証しません。これらの結果を根拠に、破壊的なテストを実行しないでください。更新後のサービスは起動時に有効なスナップショットを必要とします。旧方式や引数なしの起動を試みた場合、別アカウントのホワイトリストが暗黙に使われるのではなく、起動が拒否されます。インストール済みの古いサービスコードは起動引数を無視する場合があるため、互換性を前提にしないでください。
- 現行のアクティブ防御ではディレクトリ監視機能は無効です（`WATCHDOG_AVAILABLE=False`）。`monitor_dirs` を設定してもファイルは監視されません。プロセスへの対処では、ブロックルールによる終了や、スコアリング／一時停止を行う前に、読み込み済みのホワイトリストを参照します。包括的なファイル保護を保証するものではありません。

**出力、制限時間、制約**

- 既定の出力および `--json` は、最終結果の JSON オブジェクト 1 個です。`--jsonl` は現時点では `"event":"result"` を持つ最終イベント 1 件のみで、進捗はストリーミングされません。これらのフラグは併用できません。通常のヘルプはテキスト形式で、機械可読形式のヘルプには共通のレスポンス形式が使われます。
- 共通のレスポンス形式には、`schema_version`（`"1.0"`）、`request_id`、`command`、`status`、`result`、`errors` が含まれます。エラーには `code`、`message`、`next_action` が含まれます。全体のステータスや終了コードだけでなく、ファイルごとの判定、サービスの状態、`ready` も確認してください。不明、保留、部分的、未スキャンのいずれも、安全と判定されたことにはなりません。
- `--timeout` は正の有限値で、**処理の途中で確認される協調的な制限時間**です。実時間で厳密に処理を打ち切る期限ではありません。VT リクエストでは、接続と読み取りの無応答時間に上限があります。ハッシュ計算、ファイルシステムや SCM への呼び出し、送信済みのリクエストは、次回の期限確認まで制限時間を超える場合があります。期限切れのベースラインを再記録するには、残り時間が 30 秒を超えている必要があります。キャンセルやタイムアウトが発生しても、保存済みデータ、アップロード、要求済みのサービス状態変更は元に戻りません。
- `doctor` はローカルで依存関係を探すだけです。依存パッケージのインポートや実行時の健全性チェックは行いません。ネットワーク上、再解析ポイント、アーカイブ内、検証できない場所は検索対象から除外されます。`discoverable` や実行ファイルの `present` は、使用準備が整っていることを示すものではありません。対応していない項目や未検証の項目は、その旨が明示されます。
- テストの実行、クリーンアップコマンド、GUI とのプロセス間通信（IPC）は実装されていません。`test` は利用不可を返します。初期化や出力の途中で中断した場合、完全なレスポンスが得られないことがあります。[計画書](<plan.md>)には今後の予定も記載されており、すべての機能が実装済みとは限りません。

| 終了コード | 意味 |
| --- | --- |
| 0 | コマンド完了。ファイルの安全性や保護の有効性を保証するものではありません |
| 2 | 引数が不足、不正、または競合しています |
| 3 | 機能、プラットフォーム、インストール済みサービス、または依存関係が利用できません |
| 4 | 明示的な許可または OS の権限がありません |
| 5 | 実行、永続化、または出力に失敗しました |
| 6 | 結果が部分的、または未確認です。サービスの準備完了通知を受け取っていない場合も含みます |
| 124 | 協調的な処理の制限時間を超えました。I/O を指定時間で確実に打ち切るわけではありません |
| 130 | キャンセルまたは中断されました |

### ターミナルや別のプログラムから VirusWise を呼び出す

**エントリーポイントを選ぶ：** GUI には [main.py](<main.py>) を使用します（UAC による確認を求めたり、アプリケーションデータを初期化したりすることがあります）。GUI を起動しない自動化には [cli.py](<cli.py>) を使用します。上記の依存パッケージをインストールしたうえで、プロジェクトルートからコマンドを実行してください。onedir でビルドした EXE は、`--cli` の後に同じ CLI 引数を受け付けます。`python -B cli.py` を `VirusWise.exe --cli` に置き換えてください。個別のインストール／アンインストールモードは前述のとおりです。

**1. Windows PowerShell：起動、セッションへのキーの設定、終了コードの取得**

次の VT コマンドは実際にネットワーク経由でハッシュを照会しますが、アップロードは許可しません。アップロードには追加で `--allow-upload` が必要です。キーを共有ターミナルの履歴やログに残さず、作業を終えたらセッションから削除してください。

~~~powershell
# チェックアウト先に置き換え、その Python 環境を使ってください。
Set-Location 'C:\path\to\viruswise'
python -B main.py
# 上のコマンドは GUI を閉じるまで戻りません。CLI は別のターミナルで実行してください。
python -B cli.py doctor --json

# この PowerShell セッションだけで設定します。自分のキーに置き換え、コミットしないでください。
$env:VIRUSWISE_VT_API_KEY = '<your-api-key>'
python -B cli.py scan 'C:\Samples\sample.exe' --engine virustotal --allow-network --timeout 120 --json
$scanExitCode = $LASTEXITCODE
Write-Host "Scan exit code: $scanExitCode"
Remove-Item Env:VIRUSWISE_VT_API_KEY
~~~

**2. 推奨する連携方法：CLI をサブプロセスとして呼び出す**

次の一式は、読み取り専用の `doctor` コマンドを実行する例です。コメント内の置き換え例は、スキャンを呼び出す方法を示しています。引数は一つずつ渡し、`shell=True` は使わないでください。呼び出し元が別の作業ディレクトリから実行できるように、チェックアウト先には絶対パスを指定します。別の Python 環境を使う場合は、`sys.executable` をそのインタープリターの絶対パスに置き換えてください。

~~~python
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"C:\path\to\viruswise")  # チェックアウト先に置き換えてください。
# VirusWise の依存パッケージが入った Python インタープリター／環境を使います。
args = [sys.executable, "-B", str(ROOT / "cli.py"), "doctor", "--json"]
# 明示的に同意してスキャンするには、cli.py より後ろの引数を次に置き換えます。
# ["scan", r"C:\Samples\sample.exe", "--engine", "virustotal",
#  "--allow-network", "--timeout", "120", "--json"]
# VIRUSWISE_VT_API_KEY はコマンド引数ではなく、このプロセスの環境から継承されます。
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
# 終了コードが 0 以外の応答にも有用な情報が含まれます。check=True で捨てないでください。
# 終了コード 0 は安全性を保証しません。終了コード 6／ready=False ならテストを実行しないでください。
~~~

上記のサブプロセスのタイムアウトが制限するのは、呼び出し元の待機時間だけです。タイムアウト時には CLI が終了する場合があります。このタイムアウトは CLI の協調的な `--timeout` とは別であり、アップロード、保存済みのホワイトリスト、SCM への要求を取り消すことはできません。レスポンスがない、または途中までしか得られない場合は、成功したと判断しないでください。

**3. Python API を直接使用する：ファイルやディレクトリのスキャン**

次のコードはプロジェクトルートから実行するか、ホストプロセスの Python インポートパスにプロジェクトルートを明示的に追加してください。VirusTotal の例では実際にハッシュを照会しますが、アップロードは行いません。先に `VIRUSWISE_VT_API_KEY` を設定してください。CLI のラッパーとは異なり、スキャナーには `api_key` を明示的に渡す必要があります。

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
# 別スレッドから cancel.set() を呼べます。キャンセルは協調的に処理されます。
~~~

ClamAV では、検証済みのエンジンディレクトリと公式シグネチャデータベースのディレクトリをそれぞれ絶対パスで指定します。このスキャンはオフラインで実行され、API キーは不要です。VirusTotal のホワイトリストは使わず、ファイルの自動修復や隔離などの対処も行いません。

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

ClamAV のカスタムスキャンでは、ドライブ文字付きの Windows 絶対パスを一つ以上含むタプルと `clamav_scope="custom"` を渡します。ディスク全体をスキャンする場合は、`path=None` と `clamav_scope="full"` を渡します。アーカイブの展開は明示的な許可が必要です。`True` を明示的に返す `authorize_archives` コールバックがなければ、アーカイブと認識されたファイルはスキップされます。

`scan_path()` が返すのはスキャン結果の辞書で、CLI の JSON レスポンス形式**ではありません**。事前チェックに失敗した場合は `ScanError` が送出されます。実行中の失敗や部分的な結果は通常、`status` とファイルごとの結果で返されます。ディレクトリを指定すると、再帰的にスキャンします。任意の `on_event` は `type` と `scan_id` を含むスキャンイベントの辞書を受け取ります。コールバックは同期的に実行されるため、処理をブロックしたり例外を送出したりしないようにしてください。

**4. Python API を直接使用する：インストール済みのアクティブ防御の照会・起動・停止**

以下の `start()` は、実際のシステム変更を明示的に許可する操作です。ホワイトリストを記録・保存し、サービスの起動を要求する場合があります。内部で 1 時間ルールを適用するため、呼び出し元で先に記録する必要はありません。記録中は、システムが安全と確認できている状態を保ってください。サービスのインストールや自動での権限昇格は行いません。

~~~python
from core.defense_control import start, status, stop

print(status())  # インストール済みサービスとベースラインのメタデータを読み取り専用で照会します。
result = start(allow_system_effects=True, timeout=120)
print(result)
if not result["ready"]:
    print("Protection readiness is not confirmed; do not run dependent tests.")

# 停止は別の明示的な操作です。起動結果が不明な場合に後処理として暗黙に行わないでください。
# result = stop(allow_system_effects=True, timeout=120)
~~~

これらの API は CLI のレスポンス形式ではなく、`{ok, ready, code, exit_code, ...}` のような辞書を返します。`status()` の成功は照会できたことだけを示します。現時点ではすべての結果が `ready=False` です。`start()` の実行後に SCM の状態が `RUNNING` になっても、`readiness_unconfirmed`／終了コード `6` が返ります。`start()` と `stop()` は `cancel_event` と `on_event` も受け付けます。サービスや記録のイベントでは、スキャナーの `type` ではなく `event` フィールドを使用します。コールバックが受け取る形式を混同しないでください。

**5. 必要に応じてホワイトリストを明示的に記録する**

新しいベースラインを取得して保存する意図がある場合にのみ使用してください。実行中の実行ファイルの列挙とハッシュ計算を 30 秒以上行い、ホワイトリストと設定を書き込みます。読み取り専用の確認ではなく、防御を開始することもありません。通常は `start()` が自動的に処理します。GUI で手動記録する場合は GUI 自身の防御が一時停止しますが、記録用の API を直接呼び出しても、GUI やサービスの防御は一時停止しません。

~~~python
from core.whitelist_recording import record_whitelist

result = record_whitelist(duration=30, timeout=120)
print(result["ok"], result["code"])
# ok=True は記録の確定を示すもので、防御の準備完了を示すものではありません。
~~~

### 設定

設定の変更には GUI を使うことをお勧めします。[設定ローダー](<utils/config.py>)はデータディレクトリを必要になった時点で解決します。テキスト形式では真偽値を `1`／`0` で表し、監視対象のパスは `|` で区切ります。CLI のスキャンは、ここにある GUI 用の API キーを読み込みません。GUI はエンジンとシグネチャデータベースを準備または検証した後に `clamav_*` の値を保存します。以下の例を編集するのではなく、「スキャン」ページで設定してください。末尾の 2 項目はベースラインの記録成功時にまとめて更新されます。最初の記録までは空欄のままとし、値を捏造したり、手動で更新したりしないでください。スナップショットの識別情報が欠けているか一致しない場合も、再記録が必要です。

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

## 保護レベル

スコアに応じて段階的に対処します。

| スコアの範囲 | 対処 |
| --- | --- |
| 0-20 | ログへの記録のみ |
| 20-50 | アラートを通知 |
| 50-80 | 優先度の高いアラートを通知し、プロセスにマークを付ける |
| 80+ | 最高レベルのブロック：プロセスを一時停止／終了し、ブロックルールを保存 |

## ログ

すべての操作はタイムスタンプ付きで記録されます。ログは GUI または以下で確認できます。

- `crash.log`：例外によるクラッシュのログ
- コンソール出力：リアルタイムの監視用

## 注意事項

- 初回起動時には、ホワイトリストの記録（30 秒間のプロセス情報の収集）が必要になる場合があります。
- アクティブ防御を効果的に使用するには、ホワイトリストにプロセスを登録しておいてください。
- 一部の機能には管理者権限が必要です。
- Windows サービスで最適な保護を得るには、LocalSystem アカウントが必要です。

---

## クイックスタート

1. **初回起動：** `python main.py` を実行します。
2. **ホワイトリストを記録：** 「設定」ページで「プロセスを 30 秒間記録」をクリックします（30 秒間、すべてのプロセスのハッシュを収集します）。
3. **アクティブ防御を有効化：** 「設定」で「アクティブ防御を有効にする」にチェックを入れます。
4. **監視を開始：** システムがプロセスの監視を開始します。
5. **ファイルやフォルダーをスキャン：** オフラインでスキャンするには ClamAV、クラウドで分析するには VirusTotal を選択します。
6. **ディスク全体をスキャン：** ClamAV → `ディスク全体` の順に選択すると、ローカル固定ドライブ上の条件を満たすファイルをスキャンします。
