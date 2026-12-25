# Kindle NetProbe 仕様案 v0.1

- 対象: Kindle Paperwhite（第7世代／PW3、FW 5.16.2.1.1、KOReader v2026.07.1）で実証し、他の KOReader 対応 Kindle でも壊れないこと
- 形態: astroframe / iscremote とは独立した KOReader プラグイン `netprobe.koplugin`
- 状態: D-01〜D-08 は提案既定値で決定（2026-12-18）。Phase 0 プローブ v0.0.1 を実機実行し結果を回収済み（2026-12-18、V-01 は第8節）。v0.1.0 で概要・ARP機器一覧・エクスポートを実装し、v0.2.0 で全画面の日本語UI（概要／機器／出力／設定）へ改め、Phase 0 プローブは削除した（2026-12-18決定）。v0.2.1 で「閉じる」不具合と表示の指摘を修正した。マスク付きエクスポートは不要と決定され（2026-12-18）、UI・内部コード・文書から削除した。v0.3.0 で標準走査（TCP接続誘発＋ARP再読、中止可能、機器一覧のページ送り）を実装した。v0.4.0（2026-12-25）でPhase 3として逆引き・mDNS／SSDP／NetBIOS、履歴・差分・ラベルを実装した。実機での名前取得・表示は未確認であり、ホスト側テストは合成データで実施した。リポジトリは public の `ehjivh/Kindle-NetProbe` を使う（2026-12-18決定）。プローブ結果やエクスポートなど実ネットワークのデータはリポジトリへ入れない
- 作成日: 2026-12-18

## 1. 目的

Kindle が今つながっている LAN について、次を端末単体で調べ、後から検証できる形で残す。

1. 自端末と接続先ネットワークの構成（IP、ネットマスク、ゲートウェイ、DNS、DHCP で配られたと確認できる値、Wi-Fi の状態）
2. 同じネットワーク上で観測できた機器の一覧（IP、MAC、ホスト名、ベンダー推定、応答したサービス、観測方法）
3. 前回スナップショットとの差分（新規、消えた、IP が変わった、MAC が変わった）
4. CSV / JSON / Markdown へのエクスポート

想定用途は、家庭・職場 LAN の棚卸し、ルーター交換や DHCP 固定割当・DNS 配布変更の前後比較、未知機器の確認、ISC ホストなど固定 IP 機器の所在確認である。一回きりのスキャナではなく、ラベル付けと履歴を持つ「LAN 台帳」として設計する。

## 2. 取得できるもの・できないもの（前提の明示）

クライアント端末からは、DHCP サーバーのリース台帳そのものは原則として読めない。したがって本アプリの機器一覧は「全機器の保証」ではなく「観測できた機器の記録」である。画面とエクスポートの両方に、この区別と観測方法を残す。

| 項目 | 可否 | 根拠・制約 |
|---|---|---|
| 自端末の IP / マスク / ゲートウェイ / ルート | 可 | `ifconfig` / `ip` / `/proc/net/route` 等。実機で利用可能コマンドを確認する |
| DNS サーバー、検索ドメイン | 可（候補を併記） | Kindle では DHCP の DNS が `/tmp/resolv.conf` に書かれる一方、`/etc/resolv.conf` が空の場合があるという報告がある。両方と `/var/run/resolv.conf` を読み、出典ファイルごとに分けて表示し、勝手に一本化しない |
| DHCP サーバーの IP、リース期限 | 条件付き | リース情報がファイルや wifid のプロパティに残っていれば読む。残っていなければ「不明」とし、ゲートウェイと同一視しない。能動的な DHCP DISCOVER 送信は IP 予約を誘発し得るため v1 では行わない |
| 他機器の IP / MAC | 観測できた範囲で可 | ARP テーブル、能動プローブ後の ARP 再読、mDNS / SSDP / NetBIOS 応答。スリープ中の機器、クライアント分離が有効な AP の配下、別 VLAN の機器は見えない |
| 他機器のホスト名 | 条件付き | 逆引き PTR、mDNS、NetBIOS、SSDP の各出典を分けて保持する。出典が食い違う場合は両方残す |
| 他機器の DHCP リース、固定／動的の別 | 不可（推定表示のみ） | ルーターや Pi-hole の管理画面から取り込まない限り分からない。履歴上 IP が不変であることは「固定らしい」という推定に留め、事実として書かない |
| SSID / BSSID / チャネル / RSSI | 条件付き | astroframe では SSID を取得できなかった。`wpa_cli` / `iw` / lipc の可否を Phase 0 で実機確認し、取れない項目は「不明」とする |
| IPv6 アドレス・近隣機器 | Phase 2 以降 | `/proc/net/if_inet6` 等の読み取りから始める。LuaSocket の IPv6 マルチキャスト可否は未検証 |

## 3. 機能仕様

### 3.1 画面構成

縦持ちを既定とし、タブは次の6つ。電子ペーパーの部分更新を前提に、走査中の再描画は1秒に1回までとする。

1. **概要**: SSID（取得できれば）、自 IP / マスク、ゲートウェイ、DNS（出典別）、DHCP サーバー（不明可）、サブネット、観測機器数、新規機器数、最終走査時刻。走査ボタン（クイック／標準）と中止ボタン。
2. **機器**: 一覧。列は IP、ホスト名またはラベル、MAC 末尾、状態（新規／既知／未応答）。IP 順・ホスト名順・最終観測順の並べ替え、未知のみ表示の絞り込み。
3. **機器詳細**: IP、MAC 全文、ベンダー推定、ホスト名（出典別）、応答サービス、初回・最終観測、観測方法、ラベルとメモの編集。
4. **診断**: DNS 診断と到達性診断（3.4）。
5. **履歴**: スナップショット一覧と、前回（同一ネットワーク）との差分表示。
6. **設定／エクスポート**: 走査プロファイル、ポート確認の有無、保持件数、エクスポート実行。

### 3.2 機器の発見（走査プロファイル）

- **クイック（既定）**: 受動情報のみ。ARP テーブル、mDNS 問い合わせ（`_services._dns-sd._udp`）、SSDP M-SEARCH、NetBIOS 名前問い合わせへの応答を集める。数秒で終わり、他機器へ接続を張らない。
- **標準**: クイックに加え、サブネット内の各 IPv4 アドレスへ短い TCP 接続試行（既定ポート80、タイムアウト300〜800ms、同時32件まで、非ブロッキング）を行い、ARP テーブルを再読して MAC を回収する。接続の成否そのものより ARP 解決の誘発が目的である。/24 で概ね10〜30秒を目標とし、中止可能にする。対象が /22 より広い場合は警告して範囲を絞らせる。プライベートアドレスとリンクローカル以外は走査しない。
- **詳細（任意、既定OFF）**: 発見済み機器に限り、限定ポート集合（22, 53, 80, 443, 445, 554, 1883, 5000, 5001, 8090, 8091, 9100）への TCP 接続可否と、HTTP の Server ヘッダ／title の取得を行う。認証試行、脆弱性検査、ログイン画面への入力は行わない。

ICMP ping は LuaSocket から直接送れず、busybox `ping` の逐次実行は遅く UI を止めるため、主経路にしない。Phase 0 で `ping` の可否と速度を測り、補助として使うか判断する。

### 3.3 名前とベンダーの解決

- 逆引き PTR は、設定された DNS サーバーへ UDP 53 で DNS パケットを自前構築して問い合わせる（`socket.dns.tohostname` はブロッキングで出典も曖昧なため使わない）。応答した DNS サーバーを出典として記録する。
- mDNS / SSDP / NetBIOS の応答からホスト名とサービスタイプを抽出する。パーサは最小実装とし、壊れたパケットで落ちないことをテストする。
- MAC の OUI からベンダーを推定する。同梱テーブルはサイズとの兼ね合いで主要ベンダーのみに絞り、未知は OUI のみ表示する。ランダム化 MAC（ローカル管理ビット）はその旨を表示し、ベンダー推定をしない。

### 3.4 DNS / DHCP / 到達性診断

- 設定 DNS ごとに、代表名（例: `example.com`）の A / AAAA 解決、逆引き、応答時間を測り、サーバー間で結果を比較する。Pi-hole 等のフィルタリング DNS が実際に配布されているかの確認に使う。
- ゲートウェイへの到達性、DNS サーバーへの到達性、HTTP 取得によるキャプティブポータル疑いの判定を行う。
- グローバル IP の取得は外部サービスへの問い合わせになるため、既定OFF、明示操作時のみとする。
- DHCP については、取得できた値（DNS、検索ドメイン、ゲートウェイ）と取得できなかった値（サーバー、リース期限）を分けて表示する。

### 3.5 履歴、ラベル、差分

- 走査ごとにスナップショットを JSON で保存する。ネットワークの同一性は SSID + サブネット + ゲートウェイ MAC（取得できれば BSSID）で判定し、別ネットワークの履歴と混ぜない。
- 機器の同一性は MAC を主キーとする。ランダム化 MAC の機器は IP とホスト名で補助的に照合し、照合が曖昧な場合は新規として扱い、その旨を残す。
- ラベルとメモは MAC に紐づけてプラグインフォルダ外（`koreader/settings/netprobe_labels.lua` 等）に保存し、自己更新や手動更新で消えないようにする。
- 差分は「新規」「今回未観測」「IP 変更」「ホスト名変更」の4種。未観測は「消えた」と断定せず、スリープや分離の可能性を注記する。
- 保持は既定で直近50スナップショット。古いものから削除し、削除前にエクスポートを促すことはしない（台帳の正本はエクスポート側に置く運用）。

### 3.6 エクスポート

- 形式は CSV、JSON、Markdown の3種を同時に出力する。
  - CSV: 機器1行。UTF-8 BOM 付き（Excel 対策）。列は ip, mac, vendor, hostname, hostname_source, label, services, first_seen, last_seen, methods, note。
  - JSON: `schema_version` を持ち、概要・診断・機器・差分・出典情報をすべて含む正本形式。
  - Markdown: 人が読む報告書。概要表、機器表、差分、取得できなかった項目の一覧を含む。
- 保存先は `koreader/settings/netprobe/` とし（2026-12-18に documents 配下から変更）、ファイル名は `netprobe_YYYYMMDD-HHMMSS_<ネットワーク識別子>.<拡張子>`。SSID をそのままファイル名に入れるかは D-05 で決める。
- マスク付きエクスポートは用意しない（2026-12-18に不要と決定し削除）。エクスポートにはIP・MAC・SSIDが含まれ得るため、共有前にその旨を表示する。
- Phase 2 以降の候補: 一時 HTTP サーバー（ランダムトークン付き URL、自動停止）でのダウンロード、NAS への WebDAV 送信、QR コードでの概要共有。いずれも認証と停止条件を仕様化してから入れる。

## 4. 安全とプライバシー

- 走査対象は自分が管理する、または走査の許可があるネットワークに限る。初回走査時にその確認を1回だけ表示する。
- プライベート／リンクローカル以外のサブネットは走査しない。接続試行は同時数と速度に上限を設け、ポート確認は既定OFFとする。
- 認証情報の推測、ログイン試行、脆弱性検査は行わない。取得するのは公開応答のみである。
- MAC、SSID、BSSID、機器構成は個人情報に準じる。クラウドへ送らず、エクスポート時にその旨を表示する。
- Wi-Fi パスワード等、接続資格情報は読まない・保存しない・エクスポートしない。

## 5. 実装方針

- モジュール名は他プラグインと衝突しない固有名にする（`netprobe_logic.lua`、`netprobe_dns.lua`、`netprobe_discovery.lua`、`netprobe_export.lua`）。`logic.lua` のような汎用名は使わない。これは astroframe / iscremote の衝突で得た教訓である。
- KOReader の LuaSocket は同期ブロッキングであるため、走査は `socket.select` と `UIManager:scheduleIn` で小分けにし、UI と中止操作を止めない。全てのソケットに短いタイムアウトを設定する。
- システム情報の読み取りは、まず `/proc` と設定ファイルの直接読み取りを優先し、外部コマンド（`ifconfig`、`route`、`iw`、`wpa_cli`、lipc）は Phase 0 の実機確認で存在と出力形式を確かめたものだけを使う。コマンド出力のパースは失敗しても「不明」に倒し、落ちない。
- 純粋ロジック（サブネット計算、ARP / resolv.conf / DNS パケット / mDNS / SSDP のパース、差分、CSV / JSON / Markdown 生成）はホスト側で単体テストする。実機でしか確かめられない項目は検証台帳に分け、未検証を完了と書かない。
- 設定、ラベル、履歴はプラグインフォルダ外に置く。自己更新は astroframe / iscremote と同じ GitHub リリース方式で、Phase 0 プローブ v0.0.1 から実装済みである。メニュー「アップデート確認」が public リポジトリの最新リリースを確認し、アセット `netprobe.koplugin.zip` を取得して、展開した版数が新しい場合のみ入れ替える。旧版は `netprobe.koplugin.bak` に保持し、反映には KOReader 再起動が必要である。リリース作成時はアセット名を `netprobe.koplugin.zip` に固定する。

## 6. 段階計画と検証

| Phase | 内容 | 合格条件（例） |
|---|---|---|
| 0 | 実機プローブ: 利用可能コマンド、`/proc/net/*`、resolv.conf 群、lipc プロパティ、SSID 取得可否を読み取り専用で一覧化し、結果をファイルに残す | V-01: PW3 実機で取得可否表が埋まる。取れない項目が確定する |
| 1 | v0.1: 概要表示、ARP 一覧、CSV / JSON / Markdown エクスポート | V-02: 自宅 LAN で既知機器（NAS、Pi 等）が ARP に現れ、エクスポート3形式が USB 経由で開ける |
| 2 | v0.3: 標準走査（TCP 誘発＋ARP 再読）。逆引き、mDNS / SSDP / NetBIOS は次段階へ送る（v0.2 は全画面日本語UIに充てた） | V-03: /24 走査が中止可能で、UI が固まらず、既知機器の取りこぼしが理由付きで説明できる |
| 3 | v0.4.0: 逆引き、mDNS / SSDP / NetBIOS、履歴、差分、ラベル（2026-12-25実装、実機未確認） | V-04: ルーター再起動や IP 変更を差分として検出できる（合成データでは検証済み、実機は未検証） |
| 4 | v0.4: DNS 診断、詳細プロファイル（限定ポート、HTTP 情報） | V-05: Pi-hole 配布の有無を DNS 診断で判定できる |
| 5 | 候補: IPv6、ルーター／Pi-hole からのリース取り込みと突合、一時 HTTP ダウンロード | 個別に仕様化してから着手する |

## 7. 決定事項（提案する既定値つき）

- D-01 名称: `netprobe.koplugin`（表示名「NetProbe（LAN棚卸し）」）を提案する。
- D-02 位置づけ: astroframe への追加ではなく独立プラグイン。常時表示と棚卸しは用途と更新頻度が異なるためである。
- D-03 既定プロファイル: クイック（受動のみ）を既定とし、標準走査は明示操作。ポート確認は既定OFF。
- D-04 エクスポート: CSV + JSON + Markdown を同時出力し、`koreader/settings/netprobe/` へ保存する（2026-12-18変更）。
- D-05 ファイル名: ファイル名には SSID を入れず日時とサブネットのみとし、SSID は本文に記録する。マスク付き出力は当初用意したが、2026-12-18に不要と決定して削除した。
- D-06 履歴とラベル: 履歴50件、ラベル・メモ編集あり。これが台帳としての核になる。
- D-07 公開: public リポジトリ `ehjivh/Kindle-NetProbe` を使う（2026-12-18に既定値から変更）。実ネットワークのデータ（プローブ結果、エクスポート、SSID・MAC・IPの実測値）はコミットしない。ライセンスは MIT（Copyright (c) 2026 Tatsuki Yonezawa、2026-12-18決定）である。
- D-08 対象機: PW3 で実証し、追加購入予定の第7世代でも同じものを使う。新しめの Signature Edition での動作は未検証として扱う。

## 8. Phase 0 実機結果（V-01、2026-12-18、PW3 / FW 5.16.2.1.1 / KOReader 2026.07.1）

実測値（SSID・IP・MAC）は public リポジトリへ入れない。以下は取得可否と経路のみである。

| 項目 | 結果 | 経路・備考 |
|---|---|---|
| 自IP・マスク・ブロードキャスト・MAC | 可 | `ip addr`、`ifconfig`、`/sys/class/net/wlan0/` |
| ゲートウェイ・サブネット | 可 | `/proc/net/route`、`ip route`、`route -n` |
| DNSサーバー | 可 | `/tmp/resolv.conf`、`/etc/resolv.conf`（`/var/run/resolv.conf` へのシンボリックリンク）、`/var/run/resolv.conf` の3か所が同一内容だった |
| SSID・BSSID・周波数・信号強度(dBm)・TXビットレート | 可 | `iw wlan0 link` と `wpa_cli status`。astroframe で不可だったのは `iwgetid` と lipc `ssid` を使っていたためである |
| 暗号方式・WPA状態 | 可 | `wpa_cli status`（key_mgmt、pairwise/group cipher、wpa_state） |
| lipc wifid | 一部可 | `cmState`、`macAddress`、`signalStrength`（n/5）のみ。`ssid`、`bssid`、`ipAddress`、`rssi`、`channel`、`frequency`、`dhcpServer`、`leaseTime`、`gateway`、`dnsServer`、`connected`、`interface` は存在しない。失敗時も終了コードは0で、本文に `lipcErrNoSuchProperty` が出る |
| DHCPサーバー・リース期限 | 不可 | リースファイルは無く、`udhcpc` は pid ファイルのみ残す。推測で埋めず「不明」とする |
| ARPテーブル | 可 | `/proc/net/arp`、`ip neigh`、`arp -an`。プローブ時点ではゲートウェイのみが載っていた |
| ping・nslookup | 可 | ゲートウェイ／DNSへの ping は成功（応答時間は数ms〜数百msとばらつく）。`nslookup` は DNS サーバー名も返す |
| IPv6 | 不可 | `/proc/net/if_inet6` と `/proc/net/ipv6_route` が無く、`ip -6 route` は IPv4 のルートを返す |
| LuaSocket | 可 | 3.1.0。tcp/udp/select、dns.gethostname/toip/tohostname/getaddrinfo/getnameinfo あり。UDP の broadcast オプションは未bind状態では nil が返ったため、bind 後の再確認は未実施である |
| 実行権限 | root | `id` は uid=0。ただし設計上、権限を前提にした取得はしない |
| その他 | — | `iwconfig` は wireless extensions 無し、`iwgetid` は失敗、`/proc/net/wireless` は見出しのみ、`Device.firmware_rev` は空（`/etc/prettyversion.txt` で代替可） |

プローブ自体の不具合も2件見つかり、後続版で修正した（`sh -c` 経由の実行と lipc エラー本文判定は現行コードにも残る）。`timeout` 経由ではシェル組み込みの `command -v` が実行できずコマンド有無の判定が無効だったこと（`sh -c` 経由へ変更）と、lipc の失敗が終了コード0のため OK と数えられていたこと（本文のエラー文字列で判定）である。

残る未確定は、標準走査（TCP接続誘発＋ARP再読）の所要時間と取りこぼし、UDP broadcast／マルチキャストの bind 後挙動、クライアント分離や VLAN のあるネットワークでの見え方である。

## 参考

- KOReader プラグインは `koreader/plugins/<name>.koplugin/` に置く Lua モジュールであり、LuaSocket は同期ブロッキングである: https://tome.bndct.sh/blog/building-a-koreader-plugin/
- Kindle の DHCP DNS は `/tmp/resolv.conf` に書かれ、`/etc/resolv.conf` が空の場合があるという報告（FW 5.18.1、PW3 とは異なる機種・版のため要実機確認）: https://skillmd.com/skills/cernoh/kindle-resolv-conf-and-dns
- Kindle のネットワーク診断では `lipc-get-prop -s com.lab126.wifid cmState`、`ifconfig wlan0`、`route -n` が使われている: https://github.com/angelife/hermes-skills/blob/HEAD/hardware/kindle-troubleshooting/SKILL.md
