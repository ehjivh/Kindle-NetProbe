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


-- Phase 3: naming parsers, labels, history, diff (synthetic data)
for _, fn in ipairs({ "build_dns_query", "ptr_qname",
    "parse_dns_message", "ptr_hostname", "mdns_observations",
    "build_ssdp_search", "parse_ssdp_response",
    "parse_ssdp_description", "build_netbios_query",
    "parse_netbios_response", "vendor_for_mac",
    "is_randomized_mac", "apply_names", "display_name",
    "apply_labels", "encode_labels", "decode_labels",
    "network_key", "diff_snapshots", "diff_summary",
    "add_history", "previous_snapshot", "json_decode" }) do
    check("Core." .. fn .. " defined",
        type(Core[fn]) == "function")
end

local function u16t(n)
    return string.char(math.floor(n / 256) % 256, n % 256)
end
local function enc_name(name)
    local parts = {}
    for label in name:gmatch("[^%.]+") do
        parts[#parts + 1] = string.char(#label) .. label
    end
    parts[#parts + 1] = "\0"
    return table.concat(parts)
end

eq("ptr qname", Core.ptr_qname("192.168.1.20"),
    "20.1.168.192.in-addr.arpa")
eq("ptr qname junk", Core.ptr_qname("999.1.1.1"), nil)

-- PTR response with compression pointer to the question name.
local ptr_query = Core.build_dns_query(0x1234,
    Core.ptr_qname("192.168.1.20"), 12, { recursion = true })
check("ptr query header", ptr_query:byte(3) == 0x01)
local ptr_resp = u16t(0x1234) .. u16t(0x8180) .. u16t(1)
    .. u16t(1) .. u16t(0) .. u16t(0)
    .. enc_name("20.1.168.192.in-addr.arpa") .. u16t(12)
    .. u16t(1)
    .. "\192\12" .. u16t(12) .. u16t(1)
    .. "\0\0\0\60" .. u16t(#enc_name("nas.example.local"))
    .. enc_name("nas.example.local")
eq("ptr hostname", Core.ptr_hostname(ptr_resp),
    "nas.example.local")
eq("ptr broken packet", Core.ptr_hostname("\1\2\3"), nil)
eq("dns broken packet", Core.parse_dns_message(
    string.rep("\255", 40)), nil)
eq("dns empty", Core.parse_dns_message(""), nil)

-- mDNS response: PTR + SRV + A for a synthetic printer.
local mdns_resp = u16t(0) .. u16t(0x8400) .. u16t(0)
    .. u16t(3) .. u16t(0) .. u16t(0)
    .. enc_name("_ipp._tcp.local") .. u16t(12) .. u16t(1)
    .. "\0\0\0\60"
    .. u16t(#enc_name("Printer._ipp._tcp.local"))
    .. enc_name("Printer._ipp._tcp.local")
    .. enc_name("Printer._ipp._tcp.local") .. u16t(33)
    .. u16t(1) .. "\0\0\0\60"
    .. u16t(6 + #enc_name("printer.local"))
    .. u16t(0) .. u16t(0) .. u16t(631)
    .. enc_name("printer.local")
    .. enc_name("printer.local") .. u16t(1) .. u16t(1)
    .. "\0\0\0\60" .. u16t(4)
    .. string.char(192, 168, 1, 30)
local mdns_obs = Core.mdns_observations(mdns_resp)
eq("mdns obs count", #mdns_obs, 1)
eq("mdns obs ip", mdns_obs[1] and mdns_obs[1].ip, "192.168.1.30")
eq("mdns obs host", mdns_obs[1] and mdns_obs[1].hostname,
    "printer")
eq("mdns obs service", mdns_obs[1]
    and mdns_obs[1].services[1], "_ipp._tcp.local")
eq("mdns broken", #Core.mdns_observations("junk"), 0)

-- SSDP response + description.
local ssdp = Core.parse_ssdp_response(table.concat({
    "HTTP/1.1 200 OK",
    "ST: urn:schemas-upnp-org:device:MediaRenderer:1",
    "USN: uuid:synthetic-1::urn:schemas-upnp-org:device:"
        .. "MediaRenderer:1",
    "LOCATION: http://192.168.1.40:49152/desc.xml",
    "SERVER: SyntheticOS/1.0 UPnP/1.0",
    "", "",
}, "\r\n"), "192.168.1.40")
check("ssdp parsed", ssdp ~= nil)
eq("ssdp ip", ssdp and ssdp.ip, "192.168.1.40")
eq("ssdp hostname unknown in headers",
    ssdp and ssdp.hostname, nil)
eq("ssdp junk", Core.parse_ssdp_response("hello",
    "192.168.1.40"), nil)
local desc = Core.parse_ssdp_description(
    "<root><device><friendlyName>Living &amp; TV</friendlyName>"
    .. "<manufacturer>Synthetic</manufacturer>"
    .. "<modelName>TV-1</modelName></device></root>")
eq("ssdp friendly", desc and desc.hostname, "Living & TV")
eq("ssdp model", desc and desc.model, "TV-1")
check("ssdp search shape",
    Core.build_ssdp_search():find("M-SEARCH", 1, true) ~= nil)

-- NetBIOS NBSTAT response with a workstation name.
local function nb_name_entry(name, suffix, flags)
    local padded = name .. string.rep(" ", 15 - #name)
    return padded .. string.char(suffix) .. u16t(flags)
end
local nb_query = Core.build_netbios_query(0x4242)
check("netbios query built", #nb_query > 40)
local nb_rdata = string.char(2)
    .. nb_name_entry("SYNTH-PC", 0x00, 0x0400)
    .. nb_name_entry("WORKGROUP", 0x00, 0x8400)
    .. string.rep("\0", 6)
local nb_resp = u16t(0x4242) .. u16t(0x8400) .. u16t(0)
    .. u16t(1) .. u16t(0) .. u16t(0)
    .. nb_query:sub(13, 46) -- encoded name only
    .. u16t(0x0021) .. u16t(0x0001) .. "\0\0\0\0"
    .. u16t(#nb_rdata) .. nb_rdata
eq("netbios name", Core.parse_netbios_response(nb_resp),
    "SYNTH-PC")
eq("netbios broken", Core.parse_netbios_response("x"), nil)

-- Vendor / randomized MAC.
eq("vendor raspberry pi",
    Core.vendor_for_mac("b8:27:eb:00:00:01"), "Raspberry Pi")
eq("vendor unknown oui",
    Core.vendor_for_mac("11:22:33:44:55:66"), nil)
check("randomized mac", Core.is_randomized_mac("02:11:22:33:44:55"))
check("global mac not randomized",
    not Core.is_randomized_mac("b8:27:eb:00:00:01"))
local rv, rnote = Core.vendor_for_mac("02:11:22:33:44:55")
eq("randomized vendor none", rv, nil)
check("randomized note", rnote ~= nil)

-- apply_names: sources kept apart, unknown stays unknown.
local named_snap = {
    generated_at = "2026-12-25 10:00:00",
    overview = { ssid = "example-net",
        subnet = "192.168.1.0/24", gateway = "192.168.1.1" },
    devices = {
        { ip = "192.168.1.1", mac = "11:22:33:44:55:66",
            methods = { "arp" } },
        { ip = "192.168.1.20", mac = "b8:27:eb:00:00:01",
            methods = { "arp" } },
        { ip = "192.168.1.30", mac = "22:33:44:55:66:77",
            methods = { "arp" } },
        { ip = "192.168.1.99", mac = "02:11:22:33:44:55",
            methods = { "arp" } },
    },
}
local named_count = Core.apply_names(named_snap, {
    { ip = "192.168.1.20", hostname = "nas.example.local",
        source = "ptr", services = {} },
    { ip = "192.168.1.20", hostname = "nas",
        source = "mdns", services = { "_smb._tcp.local" } },
    { ip = "192.168.1.30", hostname = "printer",
        source = "mdns", services = { "_ipp._tcp.local" } },
    { ip = "192.168.1.99", hostname = nil,
        source = "ssdp", services = { "ssdp:all" } },
})
eq("apply_names count", named_count, 2)
eq("mdns wins display", named_snap.devices[2].hostname, "nas")
eq("hostname source", named_snap.devices[2].hostname_source,
    "mdns")
eq("ptr kept apart", named_snap.devices[2].names.ptr,
    "nas.example.local")
eq("vendor applied", named_snap.devices[2].vendor,
    "Raspberry Pi")
eq("unknown hostname stays nil",
    named_snap.devices[4].hostname, nil)
local disp, disp_src = Core.display_name(named_snap.devices[4])
eq("display unknown", disp, "名前不明")
eq("display unknown source", disp_src, nil)
check("ssdp method recorded", (function()
    for _, m in ipairs(named_snap.devices[4].methods) do
        if m == "ssdp" then return true end
    end
    return false
end)())

-- Labels round-trip (tab/newline in values must survive).
local labels = {
    ["b8:27:eb:00:00:01"] = { label = "書斎のPi",
        note = "固定IP\t要確認" },
}
local labels_back = Core.decode_labels(Core.encode_labels(labels))
eq("label roundtrip",
    labels_back["b8:27:eb:00:00:01"].label, "書斎のPi")
eq("label note roundtrip",
    labels_back["b8:27:eb:00:00:01"].note, "固定IP\t要確認")
Core.apply_labels(named_snap, labels_back)
eq("label applied", named_snap.devices[2].label, "書斎のPi")
eq("label display wins",
    (Core.display_name(named_snap.devices[2])), "書斎のPi")
eq("decode labels junk", next(Core.decode_labels("junk")), nil)

-- Diff: new / missing / ip change / hostname change.
local prev_snap = {
    generated_at = "2026-12-24 10:00:00",
    overview = named_snap.overview,
    devices = {
        { ip = "192.168.1.1", mac = "11:22:33:44:55:66" },
        { ip = "192.168.1.20", mac = "b8:27:eb:00:00:01",
            hostname = "old-nas" },
        { ip = "192.168.1.50", mac = "33:44:55:66:77:88",
            hostname = "gone" },
    },
}
local curr_snap = {
    generated_at = "2026-12-25 10:00:00",
    overview = named_snap.overview,
    devices = {
        { ip = "192.168.1.1", mac = "11:22:33:44:55:66" },
        { ip = "192.168.1.21", mac = "b8:27:eb:00:00:01",
            hostname = "nas" },
        { ip = "192.168.1.30", mac = "22:33:44:55:66:77",
            hostname = "printer" },
    },
}
local diff = Core.diff_snapshots(prev_snap, curr_snap)
eq("diff new", #diff.new, 1)
eq("diff missing", #diff.missing, 1)
eq("diff ip changed", #diff.ip_changed, 1)
eq("diff ip from", diff.ip_changed[1].from, "192.168.1.20")
eq("diff hostname changed", #diff.hostname_changed, 1)
eq("diff state new", curr_snap.devices[3].state, "新規")
eq("diff state known", curr_snap.devices[2].state, "既知")
local summary = Core.diff_summary(diff)
check("diff summary missing wording", (function()
    for _, line in ipairs(summary) do
        if line:find("今回未観測", 1, true)
            and line:find("消えたとは限らない", 1, true) then
            return true
        end
    end
    return false
end)())
local diff_first = Core.diff_snapshots(nil, curr_snap)
eq("diff first run all new", #diff_first.new, 3)

-- History: same-network previous, pruning.
local history = {}
local function hist_snap(at, ssid)
    return { generated_at = at,
        overview = { ssid = ssid,
            subnet = "192.168.1.0/24",
            gateway = "192.168.1.1" },
        devices = { { ip = "192.168.1.1",
            mac = "11:22:33:44:55:66" } } }
end
eq("history first prev nil",
    Core.add_history(history, hist_snap("t1", "net-a"), 3), nil)
local prev_found = Core.add_history(history,
    hist_snap("t2", "net-a"), 3)
eq("history prev same network",
    prev_found and prev_found.generated_at, "t1")
eq("history other network prev nil",
    Core.add_history(history, hist_snap("t3", "net-b"), 3), nil)
Core.add_history(history, hist_snap("t4", "net-a"), 3)
eq("history pruned", #history, 3)
eq("history oldest dropped", history[1].generated_at, "t2")
check("network key differs by ssid",
    Core.network_key(hist_snap("x", "net-a"))
        ~= Core.network_key(hist_snap("x", "net-b")))

-- JSON round-trip through our own encoder/decoder.
local encoded = Core.export_json({
    schema_version = 1, name = "例 \"quoted\"",
    list = { 1, 2.5, true }, nested = { a = "b" },
})
local decoded = Core.json_decode(encoded)
eq("json roundtrip name", decoded and decoded.name,
    "例 \"quoted\"")
eq("json roundtrip number", decoded and decoded.list[2], 2.5)
eq("json roundtrip bool", decoded and decoded.list[3], true)
eq("json roundtrip nested",
    decoded and decoded.nested.a, "b")
eq("json decode junk", Core.json_decode("{oops"), nil)

-- Export carries name/source/label/vendor now.
curr_snap.devices[2].label = "書斎のPi"
curr_snap.devices[2].hostname_source = "mdns"
curr_snap.diff_summary = summary
local csv2 = Core.export_csv(curr_snap)
check("csv header phase3",
    csv2:find("hostname,hostname_source,label", 1, true) ~= nil)
check("csv label", csv2:find("書斎のPi", 1, true) ~= nil)
local md2 = Core.export_markdown({
    generated_at = "2026-12-25 10:00:00",
    overview = { ssid = "example-net", dns = {} },
    devices = curr_snap.devices,
    diff_summary = summary,
    note = "note", unknown = { "DHCPサーバー" },
})
check("md diff section",
    md2:find("## 前回との差分", 1, true) ~= nil)
check("md name with source",
    md2:find("書斎のPi（ラベル）", 1, true) ~= nil)


-- Light mode (Kindle Basic 7th gen class).
eq("dpi basic", Core.estimate_dpi(600, 800), 167)
eq("dpi pw3", Core.estimate_dpi(1072, 1448), 300)
check("low res basic", Core.is_low_res(600, 800, nil))
check("low res pw3 no", not Core.is_low_res(1072, 1448, nil))
check("low res model", Core.is_low_res(1072, 1448, "Kindle Basic"))
check("light auto basic", Core.light_mode("auto", 600, 800, nil))
check("light auto pw3",
    not Core.light_mode("auto", 1072, 1448, nil))
check("light on pw3", Core.light_mode("on", 1072, 1448, nil))
check("light off basic",
    not Core.light_mode("off", 600, 800, nil))
check("light junk auto", Core.light_mode("junk", 600, 800, nil))
eq("font factor pw3", Core.font_factor(300), 1)
check("font factor basic",
    math.abs(Core.font_factor(167) - 300 / 167) < 0.001)
eq("font factor cap", Core.font_factor(100), 1.8)
eq("font factor nil", Core.font_factor(nil), 1)
-- Physical text size on Basic: layout scale 600/1072 with the
-- DPI factor restores ~the nominal point size.
check("basic physical size restored",
    math.abs((600 / 1072) * Core.font_factor(167) - 1) < 0.02)

-- Older-firmware fallbacks (Basic 7th gen: no ip / iw).
local ifc = Core.parse_ifconfig(table.concat({
    "lo        Link encap:Local Loopback",
    "          inet addr:127.0.0.1  Mask:255.0.0.0",
    "",
    "wlan0     Link encap:Ethernet  HWaddr 02:11:22:33:44:55",
    "          inet addr:192.168.1.50  Bcast:192.168.1.255"
        .. "  Mask:255.255.255.0",
}, "\n"))
eq("ifconfig count", #ifc, 2)
eq("ifconfig ip", ifc[2].ipv4, "192.168.1.50")
eq("ifconfig prefix", ifc[2].prefix, 24)
eq("ifconfig mac", ifc[2].mac, "02:11:22:33:44:55")
local iwc = Core.parse_iwconfig(table.concat({
    'wlan0     IEEE 802.11  ESSID:"example-net"',
    "          Frequency:2.437 GHz  Access Point:"
        .. " 02:aa:bb:cc:dd:ee",
    "          Bit Rate=54 Mb/s   Signal level=-45 dBm",
}, "\n"))
eq("iwconfig ssid", iwc.ssid, "example-net")
eq("iwconfig bssid", iwc.bssid, "02:aa:bb:cc:dd:ee")
eq("iwconfig freq", iwc.freq_mhz, 2437)
eq("iwconfig signal", iwc.signal_dbm, -45)
local gw2, iface2 = Core.parse_default_route(table.concat({
    "Iface Destination Gateway Flags RefCnt Use Metric Mask",
    "wlan0 00000000 0101A8C0 0003 0 0 0 00000000",
}, "\n"))
eq("route gw", gw2, "192.168.1.1")
eq("route iface", iface2, "wlan0")
-- Snapshot built from fallbacks only (no ip/iw/wpa output).
local snap_old = Core.build_snapshot{
    ifconfig = table.concat({
        "wlan0     Link encap:Ethernet  HWaddr 02:11:22:33:44:55",
        "          inet addr:192.168.1.50"
            .. "  Bcast:192.168.1.255  Mask:255.255.255.0",
    }, "\n"),
    iwconfig = 'wlan0 IEEE 802.11 ESSID:"example-net"',
    route = "wlan0 00000000 0101A8C0 0003 0 0 0 00000000",
    resolv = { ["/etc/resolv.conf"] = "nameserver 192.168.1.1" },
    now_str = "2026-12-30 12:00:00",
}
eq("fallback ssid", snap_old.overview.ssid, "example-net")
eq("fallback ip", snap_old.overview.ipv4, "192.168.1.50")
eq("fallback subnet", snap_old.overview.subnet, "192.168.1.0/24")
eq("fallback iface", snap_old.overview.interface, "wlan0")
-- sys_net + lipc MAC fill in when nothing else reports them.
local snap_sys = Core.build_snapshot{
    sys_net = { wlan0 = { mac = "02:11:22:33:44:55",
        operstate = "up" } },
    lipc_mac = "02:66:77:88:99:aa",
    now_str = "2026-12-30 12:00:00",
}
eq("sys mac", snap_sys.overview.mac, "02:11:22:33:44:55")
eq("sys iface", snap_sys.overview.interface, "wlan0")


if failures > 0 then
    print(failures .. " failures")
    os.exit(1)
end
print("all tests passed")
