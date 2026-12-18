--[[--
Kindle NetProbe core logic (pure, host-testable).

Parsers for the device outputs confirmed in Phase 0 on a PW3
(FW 5.16.2.1.1, KOReader 2026.07.1): `ip addr`, `iw wlan0 link`,
`wpa_cli status`, /proc/net/arp, /proc/net/route and resolv.conf.
SSID/BSSID/signal come from iw/wpa_cli: lipc wifid has no ssid
property and iwgetid fails on this device. DHCP server and lease
time are not obtainable (no lease file; udhcpc keeps only a pid
file), so snapshots record them as unknown rather than guessing.
--]]--

local Core = {}

Core.VERSION = "0.3.1"

--------------------------------------------------------------------------
-- Small helpers (formerly in the Phase 0 probe module, removed in
-- v0.2.0 after its findings were recorded in SPEC.md section 8)
--------------------------------------------------------------------------

function Core.trim(s)
    if type(s) ~= "string" then return nil end
    s = s:gsub("^%s+", ""):gsub("%s+$", "")
    if s == "" then return nil end
    return s
end

function Core.valid_ipv4(s)
    if type(s) ~= "string" then return false end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return false end
    for _, part in ipairs({ a, b, c, d }) do
        if #part > 1 and part:sub(1, 1) == "0" then
            return false
        end
        if tonumber(part) > 255 then return false end
    end
    return true
end

-- Default gateway from /proc/net/route (little-endian hex).
function Core.parse_gateway_from_proc_route(text)
    if type(text) ~= "string" then return nil end
    for line in text:gmatch("[^\n]+") do
        local dest, gw = line:match("^%S+%s+(%x+)%s+(%x+)")
        if dest == "00000000" and gw and gw ~= "00000000"
            and #gw == 8 then
            local parts = {}
            for i = 7, 1, -2 do
                parts[#parts + 1] = tostring(
                    tonumber(gw:sub(i, i + 1), 16))
            end
            local ip = table.concat(parts, ".")
            if Core.valid_ipv4(ip) then return ip end
        end
    end
    return nil
end

function Core.parse_dns_servers(text)
    local servers = {}
    if type(text) ~= "string" then return servers end
    for line in text:gmatch("[^\n]+") do
        local ip = line:match("^%s*nameserver%s+(%S+)")
        if ip and Core.valid_ipv4(ip) then
            servers[#servers + 1] = ip
        end
    end
    return servers
end

-- Some Kindle tools report failure in the body while exiting 0
-- (lipc-get-prop for a nonexistent property, seen on device
-- 2026-12-18).
function Core.is_error_body(body)
    if type(body) ~= "string" then return false end
    return body:find("failed to access property", 1, true) ~= nil
        or body:find("lipcErr", 1, true) ~= nil
        or body:find("can't execute", 1, true) ~= nil
end

--------------------------------------------------------------------------
-- Parsers
--------------------------------------------------------------------------

function Core.parse_ip_addr(text)
    local ifaces, current = {}, nil
    if type(text) ~= "string" then return ifaces end
    for line in text:gmatch("[^\n]+") do
        local name = line:match("^%d+:%s+([%w_%-%.]+)[:@]")
        if name then
            current = { name = name }
            ifaces[#ifaces + 1] = current
        elseif current then
            local mac = line:match("link/ether%s+([%x:]+)")
            if mac then current.mac = mac:lower() end
            local ip, prefix, brd = line:match(
                "inet%s+(%d+%.%d+%.%d+%.%d+)/(%d+)%s+brd%s+(%S+)")
            if not ip then
                ip, prefix = line:match(
                    "inet%s+(%d+%.%d+%.%d+%.%d+)/(%d+)")
            end
            if ip and not current.ipv4 then
                current.ipv4 = ip
                current.prefix = tonumber(prefix)
                current.broadcast = brd
            end
        end
    end
    return ifaces
end

function Core.parse_arp(text)
    local devices = {}
    if type(text) ~= "string" then return devices end
    for line in text:gmatch("[^\n]+") do
        local ip, flags, mac, dev = line:match(
            "^(%d+%.%d+%.%d+%.%d+)%s+0x%x+%s+(0x%x+)%s+([%x:]+)%s+%S+%s+(%S+)")
        if ip and mac then
            mac = mac:lower()
            local complete = flags == "0x2"
                and mac ~= "00:00:00:00:00:00"
            devices[#devices + 1] = {
                ip = ip, mac = mac, interface = dev,
                arp_flags = flags, complete = complete,
                methods = { "arp" },
            }
        end
    end
    return devices
end

function Core.parse_iw_link(text)
    local out = {}
    if type(text) ~= "string" then return out end
    out.bssid = text:match("Connected to%s+([%x:]+)")
    if out.bssid then out.bssid = out.bssid:lower() end
    out.ssid = Core.trim(text:match("\n%s*SSID:%s*([^\n]+)"))
    out.freq_mhz = tonumber(text:match("freq:%s*(%d+)"))
    out.signal_dbm = tonumber(text:match("signal:%s*(-?%d+)%s*dBm"))
    out.tx_bitrate = Core.trim(
        text:match("tx bitrate:%s*([^\n]+)"))
    return out
end

function Core.parse_wpa_status(text)
    local out = {}
    if type(text) ~= "string" then return out end
    for line in text:gmatch("[^\n]+") do
        local k, v = line:match("^([%w_]+)=(.*)$")
        if k then out[k] = Core.trim(v) end
    end
    return out
end

--------------------------------------------------------------------------
-- Subnet arithmetic
--------------------------------------------------------------------------

local function ip_to_num(ip)
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    return ((tonumber(a) * 256 + tonumber(b)) * 256
        + tonumber(c)) * 256 + tonumber(d)
end

local function num_to_ip(n)
    local parts = {}
    for i = 3, 0, -1 do
        local p = math.floor(n / 256 ^ i) % 256
        parts[#parts + 1] = tostring(p)
    end
    return table.concat(parts, ".")
end

function Core.subnet(ip, prefix)
    if not Core.valid_ipv4(ip) or not prefix
        or prefix < 0 or prefix > 32 then
        return nil
    end
    local size = 2 ^ (32 - prefix)
    local base = math.floor(ip_to_num(ip) / size) * size
    return {
        network = num_to_ip(base),
        broadcast = num_to_ip(base + size - 1),
        prefix = prefix,
        addresses = size,
    }
end

function Core.is_private_ipv4(ip)
    if not Core.valid_ipv4(ip) then return false end
    local a, b = ip:match("^(%d+)%.(%d+)%.")
    a, b = tonumber(a), tonumber(b)
    if a == 10 or a == 127 then return true end
    if a == 172 and b >= 16 and b <= 31 then return true end
    if a == 192 and b == 168 then return true end
    if a == 169 and b == 254 then return true end
    if a == 100 and b >= 64 and b <= 127 then return true end
    return false
end

-- Scan targets for the standard profile. Only RFC1918 and
-- link-local ranges are scannable; loopback and the CGNAT range
-- (100.64.0.0/10, e.g. Tailscale) are excluded even though
-- is_private_ipv4 counts them as non-public. A subnet wider than
-- /22 is narrowed to the /24 containing this device, and the
-- caller must say so. Returns targets, info or nil, reason.
function Core.scan_targets(ip, prefix)
    if not Core.valid_ipv4(ip) or not prefix then
        return nil, "自IPが取得できていない"
    end
    local a, b = ip:match("^(%d+)%.(%d+)%.")
    a, b = tonumber(a), tonumber(b)
    local scannable = a == 10
        or (a == 172 and b >= 16 and b <= 31)
        or (a == 192 and b == 168)
        or (a == 169 and b == 254)
    if not scannable then
        return nil, "プライベート／リンクローカル以外は走査しない"
    end
    local effective = prefix
    local limited = false
    if prefix < 22 then
        effective = 24
        limited = true
    end
    if effective >= 31 then
        return nil, "サブネットが小さすぎる"
    end
    local sub = Core.subnet(ip, effective)
    local base = ip_to_num(sub.network)
    local targets = {}
    for n = base + 1, base + sub.addresses - 2 do
        local target = num_to_ip(n)
        if target ~= ip then
            targets[#targets + 1] = target
        end
    end
    return targets, {
        network = sub.network, prefix = effective,
        limited = limited,
    }
end

-- Merge a re-read ARP table into a snapshot after a standard
-- scan. Only complete entries count as observed; incomplete
-- entries (no ARP reply) are dropped, including ones that were
-- already in the snapshot. Roles already assigned are kept.
-- Returns the number of newly observed devices.
function Core.merge_arp(snapshot, arp_text, method)
    local by_ip = {}
    local kept = {}
    for _, d in ipairs(snapshot.devices) do
        if d.complete ~= false or d.role then
            by_ip[d.ip] = d
            kept[#kept + 1] = d
        end
    end
    local added = 0
    for _, entry in ipairs(Core.parse_arp(arp_text)) do
        if entry.complete then
            local d = by_ip[entry.ip]
            if not d then
                d = entry
                kept[#kept + 1] = d
                by_ip[entry.ip] = d
                added = added + 1
            else
                d.mac = entry.mac
                d.interface = entry.interface
                d.arp_flags = entry.arp_flags
                d.complete = true
            end
            d.methods = d.methods or {}
            local seen = false
            for _, m in ipairs(d.methods) do
                if m == method then seen = true end
            end
            if method and not seen then
                d.methods[#d.methods + 1] = method
            end
        end
    end
    table.sort(kept, function(x, y)
        return (ip_to_num(x.ip) or 0) < (ip_to_num(y.ip) or 0)
    end)
    snapshot.devices = kept
    return added
end

--------------------------------------------------------------------------
-- Snapshot
--------------------------------------------------------------------------

-- inputs: raw texts {ip_addr, iw_link, wpa_status, arp, route,
-- resolv = {path -> text}, lipc_state, lipc_signal}, now_str.
function Core.build_snapshot(inputs)
    inputs = inputs or {}
    local ifaces = Core.parse_ip_addr(inputs.ip_addr)
    local wlan = nil
    for _, iface in ipairs(ifaces) do
        if iface.name == "wlan0" then wlan = iface end
    end
    if not wlan then
        for _, iface in ipairs(ifaces) do
            if iface.ipv4 and iface.ipv4 ~= "127.0.0.1" then
                wlan = iface
                break
            end
        end
    end
    wlan = wlan or {}
    local iw = Core.parse_iw_link(inputs.iw_link)
    local wpa = Core.parse_wpa_status(inputs.wpa_status)
    local gateway = Core.parse_gateway_from_proc_route(inputs.route)
    local dns, dns_sources = {}, {}
    for _, path in ipairs({ "/tmp/resolv.conf",
        "/etc/resolv.conf", "/var/run/resolv.conf" }) do
        local servers = Core.parse_dns_servers(
            inputs.resolv and inputs.resolv[path])
        if #servers > 0 then
            dns_sources[path] = servers
            for _, ip in ipairs(servers) do
                local seen = false
                for _, have in ipairs(dns) do
                    if have == ip then seen = true end
                end
                if not seen then dns[#dns + 1] = ip end
            end
        end
    end
    local subnet = wlan.ipv4
        and Core.subnet(wlan.ipv4, wlan.prefix) or nil

    local devices = Core.parse_arp(inputs.arp)
    local by_ip = {}
    for _, d in ipairs(devices) do by_ip[d.ip] = d end
    local function mark(ip, role, mac)
        if not ip then return end
        local d = by_ip[ip]
        if not d then
            d = { ip = ip, mac = mac, methods = {} }
            devices[#devices + 1] = d
            by_ip[ip] = d
        end
        d.role = role
        if mac and not d.mac then d.mac = mac end
    end
    mark(gateway, "ゲートウェイ")
    mark(wlan.ipv4, "Kindle（この端末）", wlan.mac)
    table.sort(devices, function(x, y)
        return (ip_to_num(x.ip) or 0) < (ip_to_num(y.ip) or 0)
    end)

    return {
        schema_version = 1,
        generated_at = inputs.now_str,
        overview = {
            interface = wlan.name,
            ipv4 = wlan.ipv4,
            prefix = wlan.prefix,
            mac = wlan.mac,
            subnet = subnet and (subnet.network .. "/"
                .. subnet.prefix) or nil,
            broadcast = wlan.broadcast
                or (subnet and subnet.broadcast),
            gateway = gateway,
            dns = dns,
            dns_sources = dns_sources,
            ssid = iw.ssid or wpa.ssid,
            bssid = iw.bssid or wpa.bssid,
            freq_mhz = iw.freq_mhz
                or tonumber(wpa.freq or ""),
            signal_dbm = iw.signal_dbm,
            signal_lipc = Core.trim(inputs.lipc_signal),
            tx_bitrate = iw.tx_bitrate,
            wpa_state = wpa.wpa_state,
            key_mgmt = wpa.key_mgmt,
            lipc_state = Core.trim(inputs.lipc_state),
            dhcp_server = nil, -- not obtainable on this device
            dhcp_lease = nil,  -- not obtainable on this device
        },
        devices = devices,
        unknown = {
            "DHCPサーバー", "DHCPリース期限",
            "他機器のDHCPリース（クライアントからは読めない）",
        },
        note = "機器一覧は観測できた範囲（ARPキャッシュ）であり、"
            .. "完全な一覧ではない。スリープ中の機器、クライアント"
            .. "分離や別VLANの機器は現れない場合がある。",
    }
end

--------------------------------------------------------------------------
-- Export
--------------------------------------------------------------------------

local function csv_escape(v)
    v = tostring(v == nil and "" or v)
    if v:find('[",\n]') then
        v = '"' .. v:gsub('"', '""') .. '"'
    end
    return v
end

function Core.export_csv(snapshot)
    local lines = {
        "ip,mac,role,interface,arp_flags,complete,methods",
    }
    for _, d in ipairs(snapshot.devices) do
        lines[#lines + 1] = table.concat({
            csv_escape(d.ip),
            csv_escape(d.mac),
            csv_escape(d.role),
            csv_escape(d.interface),
            csv_escape(d.arp_flags),
            csv_escape(d.complete == nil and ""
                or tostring(d.complete)),
            csv_escape(table.concat(d.methods or {}, "+")),
        }, ",")
    end
    -- UTF-8 BOM for spreadsheet tools.
    return "\239\187\191" .. table.concat(lines, "\n") .. "\n"
end

local function json_escape(s)
    return '"' .. tostring(s):gsub('[%z\1-\31\\"]', function(c)
        if c == '"' then return '\\"' end
        if c == "\\" then return "\\\\" end
        if c == "\n" then return "\\n" end
        if c == "\r" then return "\\r" end
        if c == "\t" then return "\\t" end
        return string.format("\\u%04x", c:byte())
    end) .. '"'
end

local function json_encode(v, indent)
    indent = indent or ""
    local inner = indent .. "  "
    if v == nil then return "null" end
    if type(v) == "boolean" or type(v) == "number" then
        return tostring(v)
    end
    if type(v) == "string" then return json_escape(v) end
    if type(v) == "table" then
        local is_array = #v > 0
        if not is_array then
            for _ in pairs(v) do is_array = false break end
        end
        local parts = {}
        if is_array then
            for _, item in ipairs(v) do
                parts[#parts + 1] = inner
                    .. json_encode(item, inner)
            end
            if #parts == 0 then return "[]" end
            return "[\n" .. table.concat(parts, ",\n")
                .. "\n" .. indent .. "]"
        end
        local keys = {}
        for k in pairs(v) do keys[#keys + 1] = k end
        table.sort(keys)
        for _, k in ipairs(keys) do
            parts[#parts + 1] = inner .. json_escape(k) .. ": "
                .. json_encode(v[k], inner)
        end
        if #parts == 0 then return "{}" end
        return "{\n" .. table.concat(parts, ",\n")
            .. "\n" .. indent .. "}"
    end
    return json_escape(tostring(v))
end

function Core.export_json(snapshot)
    return json_encode(snapshot) .. "\n"
end

function Core.export_markdown(snapshot)
    local o = snapshot.overview
    local function row(label, value)
        return "| " .. label .. " | "
            .. tostring(value == nil and "不明" or value) .. " |"
    end
    local lines = {
        "# Kindle NetProbe スナップショット",
        "",
        "取得日時: " .. tostring(snapshot.generated_at),
        "",
        "## 概要",
        "",
        "| 項目 | 値 |",
        "|---|---|",
        row("SSID", o.ssid),
        row("BSSID", o.bssid),
        row("インターフェース", o.interface),
        row("IPv4", o.ipv4 and (o.ipv4 .. "/"
            .. tostring(o.prefix)) or nil),
        row("MAC", o.mac),
        row("サブネット", o.subnet),
        row("ゲートウェイ", o.gateway),
        row("DNS", #o.dns > 0
            and table.concat(o.dns, ", ") or nil),
        row("DHCPサーバー", o.dhcp_server),
        row("DHCPリース期限", o.dhcp_lease),
        row("周波数（MHz）", o.freq_mhz),
        row("信号強度（dBm）", o.signal_dbm),
        row("送信ビットレート", o.tx_bitrate),
        row("WPA状態", o.wpa_state),
        "",
        "## 機器一覧（観測できた範囲）",
        "",
        "| IP | MAC | 役割 | 取得方法 |",
        "|---|---|---|---|",
    }
    for _, d in ipairs(snapshot.devices) do
        lines[#lines + 1] = "| " .. d.ip .. " | "
            .. tostring(d.mac or "不明")
            .. " | " .. tostring(d.role or "")
            .. " | " .. table.concat(d.methods or {}, "+")
            .. " |"
    end
    lines[#lines + 1] = ""
    lines[#lines + 1] = snapshot.note
    lines[#lines + 1] = ""
    lines[#lines + 1] = "この端末では取得できない項目: "
        .. table.concat(snapshot.unknown, "、") .. "。"
    lines[#lines + 1] = ""
    return table.concat(lines, "\n")
end

return Core
