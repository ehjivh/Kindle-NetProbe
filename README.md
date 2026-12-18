# Kindle NetProbe

Jailbreak済みKindle PaperwhiteのKOReaderで動く、LAN棚卸し用プラグインである。接続中ネットワークの概要（SSID、BSSID、自IP、サブネット、ゲートウェイ、DNS、周波数、信号強度、暗号方式）と、ARPキャッシュで観測できた機器の一覧を日本語UIで表示し、CSV・JSON・Markdownでエクスポートできる。

## 状態

v0.2.1。全画面の日本語UI（概要／機器／出力／設定のタブ）を実装し、Phase 0プローブは削除した。プローブの実機結果は [SPEC.md](SPEC.md) 第8節に記録してある。履歴・差分・ラベル・能動探索は仕様のみで未実装である。DHCPサーバーとリース期限はこの端末では取得できないため「不明」と表示する。

機器一覧は観測できた範囲であり、完全な一覧ではない。スリープ中の機器、クライアント分離や別VLANの機器は現れない場合がある。

## 使い方

1. `netprobe.koplugin` フォルダをKindleの `koreader/plugins/` へ入れる。
2. KOReaderを再起動する。
3. Wi-Fi接続状態で、メニュー「NetProbe」を開く。概要が表示され、下部のタブで機器一覧・エクスポート・設定へ切り替えられる。

エクスポートは `documents/netprobe/` へCSV・JSON・Markdownの3形式で保存される。マスク付きはMACアドレス下位とSSIDを隠す。

自己アップデートは設定タブの「アップデート確認」から行う。このリポジトリのGitHub Releasesを確認し、アセット `netprobe.koplugin.zip` を取得して、展開した版数が新しい場合のみ入れ替える。旧版は `netprobe.koplugin.bak` に保持し、反映にはKOReader再起動が必要である。リリース作成時はアセット名を `netprobe.koplugin.zip` に固定し、Latestにすること。

設定変更は行わず、Wi-Fiの資格情報も読まない。

## プライバシー

エクスポートには実ネットワークのIPアドレス、MACアドレス、SSIDが含まれ得る。保存先は端末内のみで、このプラグインが外部へ送信することはない。リポジトリへコミットしたり、そのまま外部へ共有したりしないこと。`.gitignore` でエクスポートファイル名を除外しているが、扱う側の責任が前提である。

走査は、自分が管理する、または許可を得たネットワークに限ること。今後実装する探索機能はプライベート／リンクローカル範囲に限定し、認証試行や脆弱性検査は行わない。

## 構成

- `netprobe.koplugin/` — KOReaderプラグイン（`main.lua` 日本語UI、`netprobe_core.lua` 純粋ロジック、`netprobe_update.lua` 自己アップデート判定）
- `tests/run_tests.lua` — ホスト側単体テスト（`lua tests/run_tests.lua`、Lua 5.1／LuaJIT、KOReader不要）
- `SPEC.md` — 仕様書と決定記録

## ライセンス

MIT License。[LICENSE](LICENSE) を参照。
