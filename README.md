# Kindle NetProbe

LAN inventory for a jailbroken Kindle Paperwhite running KOReader:
what network information the device can see — its own IP, gateway,
DNS and DHCP-supplied values, and the neighbouring devices it can
observe — kept as a labelled history with diffs and
CSV / JSON / Markdown export.

## Status

v0.1.0: overview of the current network (SSID, BSSID, IP, gateway,
DNS, signal), devices observed in the ARP cache, and
CSV / JSON / Markdown export (with a masked variant) to
`documents/netprobe/` on the device. The Phase 0 capability probe
remains in the menu; its on-device findings are recorded in
[SPEC.md](SPEC.md) section 8. History, diff, labels and active
discovery are specified but not yet implemented. DHCP server and
lease time are not obtainable on this device and are reported as
unknown.

## Install the probe

1. Copy the `netprobe.koplugin` folder into `koreader/plugins/` on
   the Kindle.
2. Restart KOReader.
3. With Wi-Fi connected, open the menu **NetProbe** for the
   overview, export, probe and update items. See
   [README-PROBE.md](README-PROBE.md) for the probe procedure
   (Japanese).

Self-update is built in: the menu item **アップデート確認** checks
GitHub Releases of this repository, downloads the
`netprobe.koplugin.zip` asset, verifies the extracted version is
newer, and swaps the plugin folder, keeping the previous version as
`netprobe.koplugin.bak`. Restart KOReader to apply. Releases must
attach an asset named exactly `netprobe.koplugin.zip` containing the
`netprobe.koplugin` folder.

The passive probe sends no network traffic. The active variant pings
the gateway and DNS server three times each and runs one nslookup.
Nothing changes device settings, and Wi-Fi credentials are never read.

## Privacy

Probe reports and exports contain IP addresses, MAC addresses and
possibly the SSID of a real network. They are written only to the
device, are never uploaded by this plugin, and must not be committed
to this repository or shared as-is. `.gitignore` excludes report and
export filenames as a guardrail, but the responsibility stays with
whoever handles the files.

Only scan networks you administer or have permission to scan. The
planned discovery features are limited to private / link-local
address ranges, do not attempt authentication, and do not perform
vulnerability checks.

## Layout

- `netprobe.koplugin/` — the KOReader plugin (`main.lua` UI,
  `netprobe_probe.lua` pure collection logic with injectable
  command/file runners)
- `tests/run_tests.lua` — host-side unit tests for the pure logic
  (`lua tests/run_tests.lua`, Lua 5.1 / LuaJIT, no KOReader needed)
- `SPEC.md` — specification and decision record (Japanese)
- `README-PROBE.md` — Phase 0 probe procedure (Japanese)

## License

MIT License. See [LICENSE](LICENSE).
