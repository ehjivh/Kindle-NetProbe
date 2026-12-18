# Kindle NetProbe

LAN inventory for a jailbroken Kindle Paperwhite running KOReader:
what network information the device can see — its own IP, gateway,
DNS and DHCP-supplied values, and the neighbouring devices it can
observe — kept as a labelled history with diffs and
CSV / JSON / Markdown export.

## Status

Phase 0 (capability probe) — v0.0.1. The probe inventories, read-only,
which network commands, files and properties this device actually
provides, and writes a text report to `documents/netprobe/` on the
device. The full application (overview, device list, history, diff,
export) is specified in [SPEC.md](SPEC.md) and not yet implemented.
On-device verification of the probe is pending.

## Install the probe

1. Copy the `netprobe.koplugin` folder into `koreader/plugins/` on
   the Kindle.
2. Restart KOReader.
3. With Wi-Fi connected, open the menu **NetProbe プローブ** and run
   the passive probe, then the variant including ping / nslookup.
   See [README-PROBE.md](README-PROBE.md) for details (Japanese).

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

Not yet decided. Until a license file is added, no rights are
granted beyond viewing this repository.
