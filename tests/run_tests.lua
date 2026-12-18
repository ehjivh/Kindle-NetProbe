-- Host-side unit tests for the pure probe logic.
-- Run from ~/workspace/kindle-netprobe:  lua tests/run_tests.lua
-- (lua5.1 / luajit; KOReader itself is not required.)

package.path = "netprobe.koplugin/?.lua;" .. package.path

local Probe = require("netprobe_probe")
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

for _, fn in ipairs({ "trim", "cap", "valid_ipv4",
    "parse_gateway_from_proc_route", "parse_dns_servers",
    "filter_ps", "collect" }) do
    check("Probe." .. fn .. " defined",
        type(Probe[fn]) == "function")
end

eq("trim", Probe.trim("  x \n"), "x")
eq("trim empty", Probe.trim("  \n"), nil)
eq("trim non-string", Probe.trim(nil), nil)
check("cap truncates", Probe.cap(string.rep("a", 5000))
    :find("truncated", 1, true) ~= nil)
eq("cap short", Probe.cap("abc"), "abc")

check("valid_ipv4 ok", Probe.valid_ipv4("192.168.1.1"))
check("valid_ipv4 range", not Probe.valid_ipv4("192.168.1.256"))
check("valid_ipv4 leading zero",
    not Probe.valid_ipv4("192.168.01.1"))
check("valid_ipv4 junk", not Probe.valid_ipv4("1.2.3"))
check("valid_ipv4 nil", not Probe.valid_ipv4(nil))

-- 192.168.1.1 little-endian hex is 0101A8C0.
local route = table.concat({
    "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
        .. "\tMask\tMTU\tWindow\tIRTT",
    "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0",
    "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0",
}, "\n")
eq("gateway parse",
    Probe.parse_gateway_from_proc_route(route), "192.168.1.1")
eq("gateway none",
    Probe.parse_gateway_from_proc_route("wlan0\t0001A8C0\t0"), nil)
eq("gateway nil input",
    Probe.parse_gateway_from_proc_route(nil), nil)

local dns = Probe.parse_dns_servers(table.concat({
    "# comment",
    "nameserver 192.168.1.53",
    "nameserver 1.1.1.1",
    "search example.local",
    "nameserver not-an-ip",
}, "\n"))
eq("dns count", #dns, 2)
eq("dns first", dns[1], "192.168.1.53")
eq("dns empty", #Probe.parse_dns_servers(""), 0)

local ps = Probe.filter_ps(table.concat({
    "  100 root udhcpc -i wlan0",
    "  200 root /usr/sbin/wifid",
    "  300 root koreader",
}, "\n"))
check("ps filter keeps udhcpc",
    ps ~= nil and ps:find("udhcpc", 1, true) ~= nil)
check("ps filter drops others",
    ps ~= nil and ps:find("koreader", 1, true) == nil)
eq("ps filter none", Probe.filter_ps("1 root init"), nil)

-- Full collect with fakes: passive mode must not ping.
local ran = {}
local function fake_run(cmd)
    ran[#ran + 1] = cmd
    if cmd == "command -v ip" then return "/sbin/ip" end
    if cmd == "ls -1 /sys/class/net" then return "lo\nwlan0" end
    if cmd == "ps" then return "1 root udhcpc -i wlan0" end
    return nil
end
local function fake_read(path)
    if path == "/proc/net/route" then return route end
    if path == "/tmp/resolv.conf" then
        return "nameserver 192.168.1.53\n"
    end
    if path == "/sys/class/net/wlan0/address" then
        return "aa:bb:cc:dd:ee:ff\n"
    end
    return nil
end
local report, summary = Probe.collect{
    run = fake_run, read_file = fake_read, active = false,
    now_str = "2026-12-18 14:00:00 +0900",
    extra = { { label = "Device.model", value = "KindlePW3" } },
    socket_info = "socket._VERSION=LuaSocket 3.0",
}
eq("summary gateway", summary.gateway, "192.168.1.1")
eq("summary dns", summary.dns[1], "192.168.1.53")
check("summary counts", summary.ok > 0 and summary.ng > 0)
check("report header",
    report:find("Phase 0 probe", 1, true) ~= nil)
check("report passive note",
    report:find("passive only", 1, true) ~= nil)
check("report has MAC", report:find("aa:bb:cc", 1, true) ~= nil)
local pinged = false
for _, cmd in ipairs(ran) do
    if cmd:find("^ping") then pinged = true end
end
check("passive mode does not ping", not pinged)

-- Active mode pings the parsed gateway and DNS.
ran = {}
local _, summary2 = Probe.collect{
    run = fake_run, read_file = fake_read, active = true,
}
eq("active gateway", summary2.gateway, "192.168.1.1")
local ping_gateway, ping_dns = false, false
for _, cmd in ipairs(ran) do
    if cmd == "ping -c 3 -W 2 192.168.1.1" then
        ping_gateway = true
    end
    if cmd == "ping -c 3 -W 2 192.168.1.53" then
        ping_dns = true
    end
end
check("active pings gateway", ping_gateway)
check("active pings DNS", ping_dns)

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
    "is_private_ipv4", "build_snapshot", "mask_mac",
    "export_csv", "export_json", "export_markdown" }) do
    check("Core." .. fn .. " defined",
        type(Core[fn]) == "function")
end
check("lipc error body",
    Probe.is_error_body(
        "com.lab126.wifid failed to access property ssid "
        .. "(0x8 lipcErrNoSuchProperty)"))
check("normal body not error",
    not Probe.is_error_body("CONNECTED"))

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
eq("gateway role", snapshot.devices[1].role, "gateway")
eq("self role", snapshot.devices[2].role, "self")
eq("dhcp unknown", snapshot.overview.dhcp_server, nil)

local csv = Core.export_csv(snapshot, false)
check("csv has gateway", csv:find("192.168.1.1", 1, true) ~= nil)
check("csv BOM", csv:sub(1, 3) == "\239\187\191")
local csv_masked = Core.export_csv(snapshot, true)
check("csv masked mac",
    csv_masked:find("11:22:33:xx:xx:xx", 1, true) ~= nil)
check("csv masked hides full mac",
    csv_masked:find("11:22:33:44:55:66", 1, true) == nil)
local json = Core.export_json(snapshot, false)
check("json schema", json:find('"schema_version": 1', 1, true)
    ~= nil)
check("json ssid", json:find("example-net", 1, true) ~= nil)
local json_masked = Core.export_json(snapshot, true)
check("json masked ssid",
    json_masked:find("example-net", 1, true) == nil)
local md = Core.export_markdown(snapshot, false)
check("md overview", md:find("## Overview", 1, true) ~= nil)
check("md dhcp unknown", md:find("DHCP server", 1, true) ~= nil)

if failures > 0 then
    print(failures .. " failures")
    os.exit(1)
end
print("all tests passed")
