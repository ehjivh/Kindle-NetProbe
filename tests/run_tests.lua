-- Host-side unit tests for the pure core/update logic.
-- Run from ~/workspace/kindle-netprobe:  lua tests/run_tests.lua
-- (lua5.1 / luajit; KOReader itself is not required.)

package.path = "netprobe.koplugin/?.lua;" .. package.path

local Update = require("netprobe_update")
local Core = require("netprobe_core")

local failures = 0
local function check(name, cond)
    if cond then
        print("ok   " .. name)
    else
        failures = failures + 1
        print("FAIL " .. name)
    end
end
local function eq(name, got, want)
    check(string.format("%s (got %s, want %s)",
        name, tostring(got), tostring(want)), got == want)
end

for _, fn in ipairs({ "trim", "valid_ipv4",
    "parse_gateway_from_proc_route", "parse_dns_servers",
    "is_error_body" }) do
    check("Core." .. fn .. " defined",
        type(Core[fn]) == "function")
end

eq("trim", Core.trim("  x \n"), "x")
eq("trim empty", Core.trim("  \n"), nil)
eq("trim non-string", Core.trim(nil), nil)

check("valid_ipv4 ok", Core.valid_ipv4("192.168.1.1"))
check("valid_ipv4 range", not Core.valid_ipv4("192.168.1.256"))
check("valid_ipv4 leading zero",
    not Core.valid_ipv4("192.168.01.1"))
check("valid_ipv4 junk", not Core.valid_ipv4("1.2.3"))
check("valid_ipv4 nil", not Core.valid_ipv4(nil))

-- 192.168.1.1 little-endian hex is 0101A8C0.
local route = table.concat({
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
        .. "\tMask\tMTU\tWindow\tIRTT",
    "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
    "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
}, "\n")
eq("gateway parse",
    Core.parse_gateway_from_proc_route(route), "192.168.1.1")
eq("gateway none",
    Core.parse_gateway_from_proc_route("wlan0\t0001A8C0\t0"), nil)
eq("gateway nil input",
    Core.parse_gateway_from_proc_route(nil), nil)

local dns = Core.parse_dns_servers(table.concat({
    "# comment",
    "nameserver 192.168.1.53",
    "nameserver 1.1.1.1",
    "search example.local",
    "nameserver not-an-ip",
}, "\n"))
eq("dns count", #dns, 2)
eq("dns first", dns[1], "192.168.1.53")
eq("dns empty", #Core.parse_dns_servers(""), 0)

-- Self-update logic.
for _, fn in ipairs({ "compare_versions", "parse_release",
    "meta_version" }) do
    check("Update." .. fn .. " defined",
        type(Update[fn]) == "function")
end
eq("version newer", Update.compare_versions("v0.1.0", "0.0.1"), 1)
eq("version older", Update.compare_versions("0.0.1", "v0.1.0"), -1)
eq("version equal", Update.compare_versions("v0.0.1", "0.0.1"), 0)
eq("version pad", Update.compare_versions("1.0", "1.0.0"), 0)
local release = Update.parse_release(
    '{"tag_name":"v0.1.0","zipball_url":"https://example.invalid/zip",'
    .. '"assets":[{"name":"other.zip",'
    .. '"browser_download_url":"https://example.invalid/other"},'
    .. '{"name":"netprobe.koplugin.zip",'
    .. '"browser_download_url":"https://example.invalid/netprobe"}]}')
check("release parsed", release ~= nil)
eq("release tag", release and release.tag, "v0.1.0")
eq("release asset preferred", release and release.url,
    "https://example.invalid/netprobe")
local fallback = Update.parse_release(
    '{"tag_name":"v0.1.0",'
    .. '"zipball_url":"https://example.invalid/zip","assets":[]}')
eq("release zipball fallback", fallback and fallback.url,
    "https://example.invalid/zip")
eq("release junk", Update.parse_release("not json"), nil)
eq("meta version",
    Update.meta_version('return { version = "0.2.3" }'), "0.2.3")
eq("meta version none", Update.meta_version("return {}"), nil)

-- Core parsers and export, with generic fixtures shaped like the
-- Phase 0 device outputs.
for _, fn in ipairs({ "parse_ip_addr", "parse_arp",
    "parse_iw_link", "parse_wpa_status", "subnet",
    "is_private_ipv4", "build_snapshot", "scan_targets", "merge_arp",
    "export_csv", "export_json", "export_markdown" }) do
    check("Core." .. fn .. " defined",
        type(Core[fn]) == "function")
end
check("lipc error body",
    Core.is_error_body(
        "com.lab126.wifid failed to access property ssid "
        .. "(0x8 lipcErrNoSuchProperty)"))
check("normal body not error",
    not Core.is_error_body("CONNECTED"))

local ifaces = Core.parse_ip_addr(table.concat({
    "1: lo: <LOOPBACK,UP> mtu 16436",
    "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00",
    "    inet 127.0.0.1/8 scope host lo",
    "3: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500",
    "    link/ether AA:BB:CC:DD:EE:FF brd ff:ff:ff:ff:ff:ff",
    "    inet 192.168.1.50/24 brd 192.168.1.255 scope global wlan0",
}, "\n"))
eq("iface count", #ifaces, 2)
eq("wlan ip", ifaces[2].ipv4, "192.168.1.50")
eq("wlan prefix", ifaces[2].prefix, 24)
eq("wlan mac lower", ifaces[2].mac, "aa:bb:cc:dd:ee:ff")

local arp = Core.parse_arp(table.concat({
    "IP address HW type Flags HW address Mask Device",
    "192.168.1.1 0x1 0x2 11:22:33:44:55:66 * wlan0",
    "192.168.1.99 0x1 0x0 00:00:00:00:00:00 * wlan0",
}, "\n"))
eq("arp count", #arp, 2)
check("arp complete", arp[1].complete)
check("arp incomplete", not arp[2].complete)

local iw = Core.parse_iw_link(table.concat({
    "Connected to 11:22:33:44:55:77 (on wlan0)",
    "\tSSID: example-net",
    "\tfreq: 2462",
    "\tsignal: -71 dBm",
    "\ttx bitrate: 39.0 MBit/s MCS 4",
}, "\n"))
eq("iw ssid", iw.ssid, "example-net")
eq("iw bssid", iw.bssid, "11:22:33:44:55:77")
eq("iw signal", iw.signal_dbm, -71)

local sub = Core.subnet("192.168.1.50", 24)
eq("subnet network", sub.network, "192.168.1.0")
eq("subnet broadcast", sub.broadcast, "192.168.1.255")
check("private 192.168", Core.is_private_ipv4("192.168.1.1"))
check("private 172.16", Core.is_private_ipv4("172.16.0.1"))
check("public not private",
    not Core.is_private_ipv4("8.8.8.8"))

local snapshot = Core.build_snapshot{
    ip_addr = table.concat({
        "3: wlan0: <UP> mtu 1500",
        "    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff",
        "    inet 192.168.1.50/24 brd 192.168.1.255 scope global wlan0",
    }, "\n"),
    iw_link = "Connected to 11:22:33:44:55:77 (on wlan0)\n"
        .. "\tSSID: example-net\n\tfreq: 2462\n"
        .. "\tsignal: -71 dBm",
    wpa_status = "ssid=example-net\nwpa_state=COMPLETED\n"
        .. "key_mgmt=WPA2-PSK",
    arp = "192.168.1.1 0x1 0x2 11:22:33:44:55:66 * wlan0",
    route = "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0"
        .. "\t00000000\t0\t0\t0",
    resolv = { ["/tmp/resolv.conf"] = "nameserver 192.168.1.1" },
    lipc_state = "CONNECTED", lipc_signal = "3/5",
    now_str = "2026-12-18 15:00:00 +0900",
}
eq("snapshot ssid", snapshot.overview.ssid, "example-net")
eq("snapshot gateway", snapshot.overview.gateway, "192.168.1.1")
eq("snapshot dns", snapshot.overview.dns[1], "192.168.1.1")
eq("snapshot subnet", snapshot.overview.subnet, "192.168.1.0/24")
eq("snapshot devices", #snapshot.devices, 2)
eq("gateway role", snapshot.devices[1].role, "ゲートウェイ")
eq("self role", snapshot.devices[2].role, "Kindle（この端末）")
eq("dhcp unknown", snapshot.overview.dhcp_server, nil)

local csv = Core.export_csv(snapshot)
check("csv has gateway", csv:find("192.168.1.1", 1, true) ~= nil)
check("csv BOM", csv:sub(1, 3) == "\239\187\191")
local json = Core.export_json(snapshot)
check("json schema", json:find('"schema_version": 1', 1, true)
    ~= nil)
check("json ssid", json:find("example-net", 1, true) ~= nil)
local md = Core.export_markdown(snapshot)
check("md overview", md:find("## 概要", 1, true) ~= nil)
check("md dhcp unknown", md:find("DHCPサーバー", 1, true) ~= nil)

-- Standard scan targets: private only, wider than /22 narrowed.
local targets, info = Core.scan_targets("192.168.1.50", 24)
eq("scan /24 count", #targets, 253)
eq("scan /24 network", info.network, "192.168.1.0")
check("scan excludes self", (function()
    for _, t in ipairs(targets) do
        if t == "192.168.1.50" then return false end
    end
    return true
end)())
local wide, wide_info = Core.scan_targets("10.0.5.50", 8)
eq("scan wide limited count", #wide, 253)
eq("scan wide limited prefix", wide_info.prefix, 24)
check("scan wide limited flag", wide_info.limited)
eq("scan public refused",
    Core.scan_targets("8.8.8.8", 24), nil)
eq("scan cgnat refused",
    Core.scan_targets("100.70.1.2", 10), nil)
eq("scan loopback refused",
    Core.scan_targets("127.0.0.1", 8), nil)
eq("scan /32 refused",
    Core.scan_targets("192.168.1.50", 32), nil)

-- Merge after scan: complete entries only, roles kept.
local merged = Core.build_snapshot{
    ip_addr = "3: wlan0: <UP> mtu 1500\n"
        .. "    link/ether aa:bb:cc:dd:ee:ff"
        .. " brd ff:ff:ff:ff:ff:ff\n"
        .. "    inet 192.168.1.50/24"
        .. " brd 192.168.1.255 scope global wlan0",
    arp = "192.168.1.1 0x1 0x2 11:22:33:44:55:66 * wlan0\n"
        .. "192.168.1.99 0x1 0x0 00:00:00:00:00:00 * wlan0",
    route = "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0"
        .. "\t00000000\t0\t0\t0",
    now_str = "2026-12-18 16:00:00 +0900",
}
eq("pre-merge devices", #merged.devices, 3)
local added = Core.merge_arp(merged, table.concat({
    "192.168.1.1 0x1 0x2 11:22:33:44:55:66 * wlan0",
    "192.168.1.20 0x1 0x2 22:33:44:55:66:77 * wlan0",
    "192.168.1.99 0x1 0x0 00:00:00:00:00:00 * wlan0",
}, "\n"), "standard_scan")
eq("merge added", added, 1)
eq("merge devices", #merged.devices, 3)
eq("merge gateway role kept", merged.devices[1].role,
    "ゲートウェイ")
eq("merge new device", merged.devices[2].ip, "192.168.1.20")
check("merge method recorded", (function()
    for _, m in ipairs(merged.devices[2].methods) do
        if m == "standard_scan" then return true end
    end
    return false
end)())


if failures > 0 then
    print(failures .. " failures")
    os.exit(1)
end
print("all tests passed")
