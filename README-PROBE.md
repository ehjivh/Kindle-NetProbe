# Kindle NetProbe Phase 0 プローブ 手順

仕様書 `SPEC.md` の Phase 0 実機プローブである。この端末でどのネットワーク情報が取得でき、どれが取得できないかを、読み取り専用で一覧化する。

## 入れるもの

- GitHub Releases の `netprobe.koplugin.zip` を展開し、`netprobe.koplugin` フォルダごと Kindle の `koreader/plugins/` へ入れる。以後の更新はメニュー「アップデート確認」から端末上で行える（更新後はKOReader再起動が必要、旧版は `netprobe.koplugin.bak` に残る）。
- KOReader を再起動する（プラグインは起動時に読み込まれる）。

## 実行

1. Wi-Fi に接続した状態で、KOReader のメニュー「NetProbe プローブ」→「プローブ実行（受動のみ）」を選ぶ。ネットワークへは何も送信しない。
2. 続けて「プローブ実行（ping / nslookup 含む）」も選ぶ。ゲートウェイと DNS サーバーへの ping 3回と、`example.com` の nslookup 1回だけを送る。
3. 実行中は画面が止まって見えることがある。コマンドを順に実行するためで、最大でも数十秒程度を想定している。完了すると取得件数と保存先が表示される。

## 回収

- 結果は Kindle の `documents/netprobe/probe_日時.txt` と `probe_日時_active.txt` に保存される。USB で取り出して、その2ファイルを渡してほしい。
- ファイルには IP アドレス、MAC アドレス、SSID が含まれ得る。外部へそのまま共有しないこと。Wi-Fi のパスワード等の資格情報は読んでいない。

## プローブが調べるもの

- 端末・KOReader・LuaSocket の情報（UDP ソケット作成と broadcast オプション可否を含む。パケットは送らない）
- `ip`、`ifconfig`、`route`、`iw`、`wpa_cli`、`ping`、`nslookup`、`lipc-get-prop` 等のコマンドの有無と出力
- `/proc/net/arp`、`/proc/net/route`、`/proc/net/wireless`、IPv6 関連ファイル
- `/etc/resolv.conf`、`/tmp/resolv.conf`、`/var/run/resolv.conf` の3か所と、そのシンボリックリンク状態
- インターフェースごとの MAC、状態、MTU（`/sys/class/net/`）
- DHCP リース情報が残っていそうな場所の有無と内容
- `com.lab126.wifid` のプロパティ候補14件（SSID、BSSID、信号強度、DHCP サーバー、リース期限等）。存在しないプロパティはエラーとして記録され、それ自体が「取得不可」の確定になる
- ゲートウェイと DNS サーバーの導出結果（出典付き）

## 次の段階

回収した2ファイルから取得可否表（V-01）を確定し、仕様書の未確定事項を埋めたうえで v0.1（概要表示・ARP 一覧・エクスポート）の実装に入る。
