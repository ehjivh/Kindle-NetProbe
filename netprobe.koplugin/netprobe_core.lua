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

Core.VERSION = "0.4.2"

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

-- Older firmware (Kindle Basic 7th gen class) may lack `ip` and
-- `iw`; fall back to busybox ifconfig / iwconfig output and to
-- /sys/class/net. Formats vary, so parse permissively.
function Core.mask_to_prefix(mask)
    if not Core.valid_ipv4(mask) then return nil end
    local bits = 0
    for part in mask:gmatch("%d+") do
        local n = tonumber(part)
        while n > 0 do
            bits = bits + (n % 2)
            n = math.floor(n / 2)
        end
    end
    return bits
end

function Core.parse_ifconfig(text)
    local ifaces, current = {}, nil
    if type(text) ~= "string" then return ifaces end
    for line in text:gmatch("[^\n]+") do
        local name = line:match("^([%w_%-%.]+)%s+Link encap")
            or line:match("^([%w_%-%.]+):%s+flags=")
        if name then
            current = { name = name }
            ifaces[#ifaces + 1] = current
        end
        if current then
            local mac = line:match("HWaddr%s+([%x:]+)")
                or line:match("ether%s+([%x:]+)")
            if mac then current.mac = mac:lower() end
            local ip = line:match("inet addr:(%d+%.%d+%.%d+%.%d+)")
                or line:match("inet%s+(%d+%.%d+%.%d+%.%d+)")
            if ip and not current.ipv4 then
                current.ipv4 = ip
                local mask = line:match(
                    "Mask:(%d+%.%d+%.%d+%.%d+)")
                    or line:match(
                        "netmask%s+(%d+%.%d+%.%d+%.%d+)")
                current.prefix = Core.mask_to_prefix(mask)
                current.broadcast = line:match(
                    "Bcast:(%d+%.%d+%.%d+%.%d+)")
                    or line:match(
                        "broadcast%s+(%d+%.%d+%.%d+%.%d+)")
            end
        end
    end
    return ifaces
end

function Core.parse_iwconfig(text)
    local out = {}
    if type(text) ~= "string" then return out end
    local ssid = text:match('ESSID:"([^"]*)"')
    if ssid and ssid ~= "" then out.ssid = ssid end
    local bssid = text:match("Access Point:%s+([%x:]+)")
    if bssid and bssid ~= "00:00:00:00:00:00" then
        out.bssid = bssid:lower()
    end
    local ghz = tonumber(text:match("Frequency:([%d%.]+)%s*GHz"))
    if ghz then out.freq_mhz = math.floor(ghz * 1000 + 0.5) end
    out.signal_dbm = tonumber(
        text:match("Signal level[=:]%s*(-%d+)%s*dBm"))
    out.tx_bitrate = Core.trim(
        text:match("Bit Rate[=:]%s*([^%s]+%s*%S+/s)"))
    return out
end

-- Default route with its interface name (first column).
function Core.parse_default_route(text)
    if type(text) ~= "string" then return nil, nil end
    for line in text:gmatch("[^\n]+") do
        local iface, dest, gw = line:match(
            "^(%S+)%s+(%x+)%s+(%x+)")
        if dest == "00000000" and gw and gw ~= "00000000"
            and #gw == 8 then
            local parts = {}
            for i = 7, 1, -2 do
                parts[#parts + 1] = tostring(
                    tonumber(gw:sub(i, i + 1), 16))
            end
            local ip = table.concat(parts, ".")
            if Core.valid_ipv4(ip) then return ip, iface end
        end
    end
    return nil, nil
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
    local by_name = {}
    for _, iface in ipairs(ifaces) do by_name[iface.name] = iface end
    local function merge_iface(extra)
        local cur = by_name[extra.name]
        if not cur then
            cur = { name = extra.name }
            ifaces[#ifaces + 1] = cur
            by_name[extra.name] = cur
        end
        for _, k in ipairs({ "ipv4", "prefix", "mac",
            "broadcast", "operstate" }) do
            if cur[k] == nil and extra[k] ~= nil then
                cur[k] = extra[k]
            end
        end
    end
    for _, iface in ipairs(
        Core.parse_ifconfig(inputs.ifconfig)) do
        merge_iface(iface)
    end
    if type(inputs.sys_net) == "table" then
        for name, info in pairs(inputs.sys_net) do
            if type(info) == "table" then
                merge_iface{ name = name, mac = info.mac,
                    operstate = info.operstate }
            end
        end
    end
    local gateway, route_iface =
        Core.parse_default_route(inputs.route)
    local wlan = route_iface and by_name[route_iface] or nil
    if not (wlan and wlan.ipv4) then
        for _, iface in ipairs(ifaces) do
            if iface.name == "wlan0" and iface.ipv4 then
                wlan = iface
                break
            end
        end
    end
    if not (wlan and wlan.ipv4) then
        for _, iface in ipairs(ifaces) do
            if iface.ipv4 and iface.ipv4 ~= "127.0.0.1"
                and iface.name ~= "lo" then
                wlan = iface
                break
            end
        end
    end
    wlan = wlan or by_name["wlan0"] or {}
    if not wlan.mac and type(inputs.lipc_mac) == "string" then
        local mac = inputs.lipc_mac:match("([%x][%x:]+[%x])")
        if mac and #mac == 17 then wlan.mac = mac:lower() end
    end
    local iw = Core.parse_iw_link(inputs.iw_link)
    local iwc = Core.parse_iwconfig(inputs.iwconfig)
    local wpa = Core.parse_wpa_status(inputs.wpa_status)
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
            ssid = iw.ssid or wpa.ssid or iwc.ssid,
            bssid = iw.bssid or wpa.bssid or iwc.bssid,
            freq_mhz = iw.freq_mhz
                or tonumber(wpa.freq or "") or iwc.freq_mhz,
            signal_dbm = iw.signal_dbm or iwc.signal_dbm,
            signal_lipc = Core.trim(inputs.lipc_signal),
            tx_bitrate = iw.tx_bitrate or iwc.tx_bitrate,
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
        "ip,mac,vendor,hostname,hostname_source,label,role,"
            .. "services,first_seen,last_seen,methods,note",
    }
    for _, d in ipairs(snapshot.devices) do
        lines[#lines + 1] = table.concat({
            csv_escape(d.ip),
            csv_escape(d.mac),
            csv_escape(d.vendor or d.mac_note),
            csv_escape(d.hostname),
            csv_escape(d.hostname_source),
            csv_escape(d.label),
            csv_escape(d.role),
            csv_escape(table.concat(d.services or {}, "+")),
            csv_escape(d.first_seen),
            csv_escape(d.last_seen),
            csv_escape(table.concat(d.methods or {}, "+")),
            csv_escape(d.note),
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
        "| IP | 名前（出典） | MAC | ベンダー推定 | 状態 | 取得方法 |",
        "|---|---|---|---|---|---|",
    }
    for _, d in ipairs(snapshot.devices) do
        local name, source = Core.display_name(d)
        if source then
            name = name .. "（"
                .. (Core.NAME_SOURCES[source] or source) .. "）"
        end
        lines[#lines + 1] = "| " .. d.ip .. " | " .. name
            .. " | " .. tostring(d.mac or "不明")
            .. " | " .. tostring(d.vendor or d.mac_note or "")
            .. " | " .. tostring(d.state or d.role or "")
            .. " | " .. table.concat(d.methods or {}, "+")
            .. " |"
    end
    if snapshot.diff_summary then
        lines[#lines + 1] = ""
        lines[#lines + 1] = "## 前回との差分"
        lines[#lines + 1] = ""
        for _, line in ipairs(snapshot.diff_summary) do
            lines[#lines + 1] = "- " .. line
        end
    end
    lines[#lines + 1] = ""
    lines[#lines + 1] = snapshot.note
    lines[#lines + 1] = ""
    lines[#lines + 1] = "この端末では取得できない項目: "
        .. table.concat(snapshot.unknown, "、") .. "。"
    lines[#lines + 1] = ""
    return table.concat(lines, "\n")
end

--------------------------------------------------------------------------
-- Phase 3: naming (PTR / mDNS / SSDP / NetBIOS), labels, history,
-- diff. All parsers are defensive: a broken packet yields nil or
-- an empty result, never an error. Names keep their source; a
-- device with no name stays explicitly unknown.
--------------------------------------------------------------------------

Core.NAME_SOURCES = {
    ptr = "逆引き（DNS PTR）",
    mdns = "mDNS",
    ssdp = "SSDP",
    netbios = "NetBIOS",
    label = "ラベル",
}

local function u16(n)
    return string.char(math.floor(n / 256) % 256, n % 256)
end

local function read_u16(s, pos)
    if pos + 1 > #s then return nil end
    return s:byte(pos) * 256 + s:byte(pos + 1)
end

local function encode_dns_name(name)
    local parts = {}
    for part in tostring(name):gmatch("[^%.]+") do
        local label = part
        if #label > 63 then label = label:sub(1, 63) end
        parts[#parts + 1] = string.char(#label) .. label
    end
    parts[#parts + 1] = "\0"
    return table.concat(parts)
end

-- Read a possibly-compressed DNS name at pos (1-based).
-- Returns name, next_pos (after the name in the original stream)
-- or nil on malformed input. Compression loops are bounded.
local function read_dns_name(s, pos)
    local labels, jumped, next_pos = {}, false, nil
    local guard = 0
    while true do
        guard = guard + 1
        if guard > 64 or pos > #s then return nil end
        local len = s:byte(pos)
        if len == 0 then
            if not jumped then next_pos = pos + 1 end
            break
        elseif len >= 0xC0 then
            local b2 = s:byte(pos + 1)
            if not b2 then return nil end
            if not jumped then next_pos = pos + 2 end
            jumped = true
            pos = (len - 0xC0) * 256 + b2 + 1
        elseif len <= 63 then
            if pos + len > #s then return nil end
            labels[#labels + 1] = s:sub(pos + 1, pos + len)
            pos = pos + len + 1
        else
            return nil
        end
    end
    return table.concat(labels, "."), next_pos
end

-- Build a DNS query. qtype: 12=PTR, 1=A, 33=SRV, 16=TXT.
-- opts: { recursion = bool, unicast_response = bool (mDNS QU bit) }
function Core.build_dns_query(id, qname, qtype, opts)
    opts = opts or {}
    local flags = opts.recursion and 0x0100 or 0x0000
    local qclass = opts.unicast_response and 0x8001 or 0x0001
    return u16(id % 65536) .. u16(flags) .. u16(1)
        .. u16(0) .. u16(0) .. u16(0)
        .. encode_dns_name(qname) .. u16(qtype) .. u16(qclass)
end

function Core.ptr_qname(ip)
    if not Core.valid_ipv4(ip) then return nil end
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    return string.format("%s.%s.%s.%s.in-addr.arpa", d, c, b, a)
end

-- Parse a DNS/mDNS message. Returns
-- { id, rcode, questions = {{name,type}}, records =
--   {{name,type,class,ttl, ptr|a|srv_target|srv_port|txt}} }
-- or nil when the packet is too broken to trust.
function Core.parse_dns_message(data)
    if type(data) ~= "string" or #data < 12 then return nil end
    local id = read_u16(data, 1)
    local flags = read_u16(data, 3)
    local qd = read_u16(data, 5)
    local counts = { read_u16(data, 7), read_u16(data, 9),
        read_u16(data, 11) }
    if not id or qd > 64 then return nil end
    for _, n in ipairs(counts) do
        if n > 256 then return nil end
    end
    local pos = 13
    local questions = {}
    for _ = 1, qd do
        local name, nxt = read_dns_name(data, pos)
        if not name or not nxt then return nil end
        local qtype = read_u16(data, nxt)
        if not qtype then return nil end
        questions[#questions + 1] = { name = name, type = qtype }
        pos = nxt + 4
        if pos > #data + 1 then return nil end
    end
    local records = {}
    for section = 1, 3 do
        for _ = 1, counts[section] do
            local name, nxt = read_dns_name(data, pos)
            if not name or not nxt then return nil end
            local rtype = read_u16(data, nxt)
            local rclass = read_u16(data, nxt + 2)
            local rdlen = read_u16(data, nxt + 8)
            if not rtype or not rdlen then return nil end
            local rdata = nxt + 10
            if rdata + rdlen - 1 > #data then return nil end
            local rec = { name = name, type = rtype,
                class = rclass and (rclass % 32768) or nil }
            if rtype == 12 or rtype == 5 or rtype == 2 then
                rec.ptr = read_dns_name(data, rdata)
            elseif rtype == 1 and rdlen == 4 then
                rec.a = string.format("%d.%d.%d.%d",
                    data:byte(rdata), data:byte(rdata + 1),
                    data:byte(rdata + 2), data:byte(rdata + 3))
            elseif rtype == 33 and rdlen >= 7 then
                rec.srv_port = read_u16(data, rdata + 4)
                rec.srv_target = read_dns_name(data, rdata + 6)
            elseif rtype == 16 then
                local texts, p = {}, rdata
                local limit = rdata + rdlen
                while p < limit do
                    local len = data:byte(p)
                    if not len or p + len >= limit + 1 then
                        break
                    end
                    texts[#texts + 1] =
                        data:sub(p + 1, p + len)
                    p = p + len + 1
                end
                rec.txt = texts
            end
            records[#records + 1] = rec
            pos = rdata + rdlen
        end
    end
    return { id = id, rcode = flags % 16,
        questions = questions, records = records }
end

-- Hostname from a PTR response, or nil.
function Core.ptr_hostname(data)
    local msg = Core.parse_dns_message(data)
    if not msg or msg.rcode ~= 0 then return nil end
    for _, rec in ipairs(msg.records) do
        if rec.type == 12 and rec.ptr and rec.ptr ~= "" then
            return rec.ptr
        end
    end
    return nil
end

-- Observations from an mDNS response:
-- {{ ip, hostname, source="mdns", services={...} }, ...}
-- A records give ip<->name; SRV gives service instance -> host.
function Core.mdns_observations(data)
    local msg = Core.parse_dns_message(data)
    if not msg then return {} end
    local by_ip, order = {}, {}
    local function entry(ip)
        if not by_ip[ip] then
            by_ip[ip] = { ip = ip, source = "mdns",
                services = {} }
            order[#order + 1] = by_ip[ip]
        end
        return by_ip[ip]
    end
    local host_services = {}
    for _, rec in ipairs(msg.records) do
        if rec.type == 33 and rec.srv_target then
            local svc = rec.name:match("^[^%.]+%.(.+)$")
                or rec.name
            host_services[rec.srv_target] =
                host_services[rec.srv_target] or {}
            table.insert(host_services[rec.srv_target], svc)
        end
    end
    for _, rec in ipairs(msg.records) do
        if rec.type == 1 and rec.a then
            local e = entry(rec.a)
            e.hostname = rec.name:gsub("%.local$", "")
            for _, svc in ipairs(
                    host_services[rec.name] or {}) do
                e.services[#e.services + 1] = svc
            end
        end
    end
    -- SRV targets without an A record still name a service host,
    -- but with no IP they cannot join a device; keep them out.
    return order
end

--------------------------------------------------------------------------
-- SSDP
--------------------------------------------------------------------------

function Core.build_ssdp_search()
    return table.concat({
        "M-SEARCH * HTTP/1.1",
        "HOST: 239.255.255.250:1900",
        "MAN: \"ssdp:discover\"",
        "MX: 2",
        "ST: ssdp:all",
        "", "",
    }, "\r\n")
end

local function xml_unescape(s)
    if not s then return nil end
    s = s:gsub("&lt;", "<"):gsub("&gt;", ">")
        :gsub("&quot;", '"'):gsub("&apos;", "'")
        :gsub("&amp;", "&")
    return Core.trim(s)
end

-- Parse an SSDP response (headers only). friendlyName is not in
-- the headers; it needs the LOCATION description document, so
-- hostname stays nil here and the caller may fill it from
-- parse_ssdp_description. Source is recorded either way.
function Core.parse_ssdp_response(text, from_ip)
    if type(text) ~= "string" then return nil end
    if not text:match("^HTTP/1%.[01] 200")
        and not text:match("^NOTIFY") then
        return nil
    end
    local headers = {}
    for line in text:gmatch("[^\r\n]+") do
        local k, v = line:match("^([%w%-]+)%s*:%s*(.*)$")
        if k then headers[k:lower()] = Core.trim(v) end
    end
    if not headers.st and not headers.nt
        and not headers.usn then
        return nil
    end
    local services = {}
    local st = headers.st or headers.nt
    if st then services[#services + 1] = st end
    return {
        ip = from_ip, source = "ssdp", hostname = nil,
        location = headers.location,
        server = headers.server,
        usn = headers.usn,
        services = services,
    }
end

function Core.parse_ssdp_description(xml)
    if type(xml) ~= "string" then return nil end
    local friendly = xml_unescape(
        xml:match("<friendlyName>([^<]*)</friendlyName>"))
    if not friendly then return nil end
    return {
        hostname = friendly,
        manufacturer = xml_unescape(
            xml:match("<manufacturer>([^<]*)</manufacturer>")),
        model = xml_unescape(
            xml:match("<modelName>([^<]*)</modelName>")),
    }
end

--------------------------------------------------------------------------
-- NetBIOS node status (NBSTAT, UDP 137)
--------------------------------------------------------------------------

local function netbios_encode_name(raw16)
    local out = { string.char(32) }
    for i = 1, 16 do
        local b = raw16:byte(i) or 0
        out[#out + 1] = string.char(65 + math.floor(b / 16))
        out[#out + 1] = string.char(65 + (b % 16))
    end
    out[#out + 1] = "\0"
    return table.concat(out)
end

function Core.build_netbios_query(id)
    local wildcard = "*" .. string.rep("\0", 15)
    return u16(id % 65536) .. u16(0) .. u16(1)
        .. u16(0) .. u16(0) .. u16(0)
        .. netbios_encode_name(wildcard)
        .. u16(0x0021) .. u16(0x0001)
end

-- Returns the workstation/server name from an NBSTAT response,
-- or nil. Group names and the MAC-statistics tail are ignored.
function Core.parse_netbios_response(data)
    if type(data) ~= "string" or #data < 12 then return nil end
    local an = read_u16(data, 7)
    if not an or an < 1 then return nil end
    -- Skip question(s).
    local qd = read_u16(data, 5) or 0
    local pos = 13
    for _ = 1, qd do
        local _, nxt = read_dns_name(data, pos)
        if not nxt then return nil end
        pos = nxt + 4
    end
    local _, nxt = read_dns_name(data, pos)
    if not nxt then return nil end
    local rdlen = read_u16(data, nxt + 8)
    if not rdlen then return nil end
    local rdata = nxt + 10
    if rdata + rdlen - 1 > #data or rdlen < 1 then
        return nil
    end
    local count = data:byte(rdata)
    local p = rdata + 1
    local fallback = nil
    for _ = 1, count do
        if p + 17 > rdata + rdlen then break end
        local name = Core.trim(data:sub(p, p + 14))
        local suffix = data:byte(p + 15)
        local flags = read_u16(data, p + 16) or 0
        local is_group = flags >= 0x8000
        if name and not is_group then
            if suffix == 0x00 then return name end
            if suffix == 0x20 and not fallback then
                fallback = name
            end
        end
        p = p + 18
    end
    return fallback
end

--------------------------------------------------------------------------
-- Vendor estimate (small built-in OUI table; unknown stays OUI)
--------------------------------------------------------------------------

local OUI_VENDORS = {
    ["b8:27:eb"] = "Raspberry Pi",
    ["dc:a6:32"] = "Raspberry Pi",
    ["e4:5f:01"] = "Raspberry Pi",
    ["00:50:56"] = "VMware",
    ["00:0c:29"] = "VMware",
    ["08:00:27"] = "VirtualBox",
    ["00:15:5d"] = "Microsoft (Hyper-V)",
    ["00:1c:42"] = "Parallels",
    ["52:54:00"] = "QEMU/KVM",
    ["00:11:32"] = "Synology",
    ["00:90:a9"] = "Western Digital",
    ["00:14:22"] = "Dell",
    ["3c:d9:2b"] = "HP",
    ["00:1b:21"] = "Intel",
    ["8c:16:45"] = "Intel",
    ["a4:c3:f0"] = "Intel",
    ["f0:9f:c2"] = "Ubiquiti",
    ["24:5a:4c"] = "Ubiquiti",
    ["00:0d:b9"] = "PC Engines",
    ["00:e0:4c"] = "Realtek",
    ["00:1e:06"] = "WIBRAIN",
    ["d8:3a:dd"] = "Raspberry Pi",
    ["2c:cf:67"] = "Raspberry Pi",
}

function Core.is_randomized_mac(mac)
    if type(mac) ~= "string" then return false end
    local first = tonumber(mac:sub(1, 2), 16)
    if not first then return false end
    -- Locally administered bit (0x02), not multicast (0x01).
    return first % 4 >= 2
end

-- Returns vendor name or nil, plus a note for randomized MACs.
function Core.vendor_for_mac(mac)
    if type(mac) ~= "string" then return nil end
    mac = mac:lower()
    if Core.is_randomized_mac(mac) then
        return nil, "ランダム化MAC（ベンダー推定なし）"
    end
    return OUI_VENDORS[mac:sub(1, 8)]
end

--------------------------------------------------------------------------
-- Applying names / labels to a snapshot
--------------------------------------------------------------------------

local NAME_PRIORITY = { "mdns", "ptr", "netbios", "ssdp" }

local function add_unique(list, value)
    for _, v in ipairs(list) do
        if v == value then return end
    end
    list[#list + 1] = value
end

-- observations: {{ip, hostname, source, services, server,
-- location}, ...}. Devices not in the snapshot are added only
-- when they carry an IP inside the snapshot subnet is NOT
-- checked here; the caller passes observed devices only.
-- Returns count of devices that gained a hostname.
function Core.apply_names(snapshot, observations)
    local by_ip = {}
    for _, d in ipairs(snapshot.devices) do by_ip[d.ip] = d end
    local named = 0
    for _, obs in ipairs(observations or {}) do
        local d = obs.ip and by_ip[obs.ip]
        if d and obs.source then
            d.names = d.names or {}
            if obs.hostname and obs.hostname ~= "" then
                if not d.names[obs.source] then
                    d.names[obs.source] = obs.hostname
                end
            end
            d.services = d.services or {}
            for _, svc in ipairs(obs.services or {}) do
                add_unique(d.services, svc)
            end
            if obs.server and not d.ssdp_server then
                d.ssdp_server = obs.server
            end
            d.methods = d.methods or {}
            add_unique(d.methods, obs.source)
        end
    end
    for _, d in ipairs(snapshot.devices) do
        local before = d.hostname
        for _, source in ipairs(NAME_PRIORITY) do
            if d.names and d.names[source] then
                d.hostname = d.names[source]
                d.hostname_source = source
                break
            end
        end
        if d.hostname and not before then named = named + 1 end
        local vendor, note = Core.vendor_for_mac(d.mac)
        d.vendor = vendor
        d.mac_note = note
    end
    return named
end

function Core.display_name(device)
    if device.label and device.label ~= "" then
        return device.label, "label"
    end
    if device.hostname and device.hostname ~= "" then
        return device.hostname, device.hostname_source
    end
    if device.role then return device.role, nil end
    return "名前不明", nil
end

-- Labels keyed by MAC (lowercase): { [mac] = {label, note} }.
function Core.apply_labels(snapshot, labels)
    labels = labels or {}
    for _, d in ipairs(snapshot.devices) do
        local entry = d.mac and labels[d.mac:lower()]
        if entry then
            d.label = entry.label
            d.note = entry.note
        end
    end
end

local function field_escape(s)
    return (tostring(s or ""):gsub("[%%\t\n\r]", function(c)
        return string.format("%%%02X", c:byte())
    end))
end

local function field_unescape(s)
    return (s:gsub("%%(%x%x)", function(h)
        return string.char(tonumber(h, 16))
    end))
end

function Core.encode_labels(labels)
    local macs = {}
    for mac in pairs(labels or {}) do macs[#macs + 1] = mac end
    table.sort(macs)
    local lines = { "# netprobe labels v1 (mac, label, note)" }
    for _, mac in ipairs(macs) do
        local e = labels[mac]
        lines[#lines + 1] = table.concat({
            mac, field_escape(e.label), field_escape(e.note),
        }, "\t")
    end
    return table.concat(lines, "\n") .. "\n"
end

function Core.decode_labels(text)
    local labels = {}
    if type(text) ~= "string" then return labels end
    for line in text:gmatch("[^\n]+") do
        if line:sub(1, 1) ~= "#" then
            local mac, label, note =
                line:match("^([%x:]+)\t([^\t]*)\t?(.*)$")
            if mac then
                labels[mac:lower()] = {
                    label = Core.trim(field_unescape(label)),
                    note = Core.trim(
                        field_unescape(note or "")),
                }
            end
        end
    end
    return labels
end

--------------------------------------------------------------------------
-- History and diff
--------------------------------------------------------------------------

function Core.network_key(snapshot)
    local o = snapshot.overview or {}
    local gw_mac = nil
    for _, d in ipairs(snapshot.devices or {}) do
        if d.ip == o.gateway and d.mac then gw_mac = d.mac end
    end
    return table.concat({
        o.ssid or "?", o.subnet or "?", gw_mac or o.bssid or "?",
    }, "|")
end

-- Identity: MAC first; randomized MACs fall back to ip+hostname
-- and are marked ambiguous by the caller-visible flag.
local function device_key(d)
    if d.mac and not Core.is_randomized_mac(d.mac) then
        return "mac:" .. d.mac:lower(), false
    end
    return "ip:" .. tostring(d.ip) .. "|"
        .. tostring(d.hostname or ""), true
end

-- Diff current vs previous snapshot of the same network.
-- Returns { new = {...}, missing = {...}, ip_changed = {...},
-- hostname_changed = {...} } with device references / summaries.
-- "missing" means not observed this time, not proven gone.
function Core.diff_snapshots(prev, curr)
    local diff = { new = {}, missing = {},
        ip_changed = {}, hostname_changed = {} }
    if not prev then
        for _, d in ipairs(curr.devices) do
            diff.new[#diff.new + 1] = d
            d.state = "新規"
        end
        return diff
    end
    local prev_by_key, curr_keys = {}, {}
    for _, d in ipairs(prev.devices) do
        local key = device_key(d)
        prev_by_key[key] = d
    end
    for _, d in ipairs(curr.devices) do
        local key, ambiguous = device_key(d)
        curr_keys[key] = true
        local old = prev_by_key[key]
        if not old then
            d.state = "新規"
            d.match_ambiguous = ambiguous or nil
            diff.new[#diff.new + 1] = d
        else
            d.state = "既知"
            d.first_seen = old.first_seen or prev.generated_at
            if old.ip ~= d.ip then
                diff.ip_changed[#diff.ip_changed + 1] = {
                    mac = d.mac, from = old.ip, to = d.ip,
                    name = d.hostname or old.hostname,
                }
            end
            if (old.hostname or nil) ~= (d.hostname or nil)
                and old.hostname and d.hostname then
                diff.hostname_changed[
                    #diff.hostname_changed + 1] = {
                    mac = d.mac, ip = d.ip,
                    from = old.hostname, to = d.hostname,
                }
            end
        end
        d.last_seen = curr.generated_at
    end
    for _, d in ipairs(prev.devices) do
        local key = device_key(d)
        if not curr_keys[key] then
            diff.missing[#diff.missing + 1] = d
        end
    end
    return diff
end

-- Append a snapshot to the history list (oldest first), prune to
-- limit, and return the previous snapshot of the same network
-- (before this one) or nil.
function Core.add_history(history, snapshot, limit)
    history = history or {}
    limit = limit or 50
    local key = Core.network_key(snapshot)
    snapshot.network_key = key
    local prev = nil
    for i = #history, 1, -1 do
        if history[i].network_key == key then
            prev = history[i]
            break
        end
    end
    history[#history + 1] = snapshot
    while #history > limit do
        table.remove(history, 1)
    end
    return prev
end

function Core.previous_snapshot(history, snapshot)
    local key = Core.network_key(snapshot)
    for i = #(history or {}), 1, -1 do
        local h = history[i]
        if h.network_key == key
            and h.generated_at ~= snapshot.generated_at then
            return h
        end
    end
    return nil
end

--------------------------------------------------------------------------
-- Minimal JSON decoder (for our own history file)
--------------------------------------------------------------------------

function Core.json_decode(text)
    if type(text) ~= "string" then return nil end
    local pos, len = 1, #text
    local parse_value
    local function skip_ws()
        while pos <= len
            and text:sub(pos, pos):match("%s") do
            pos = pos + 1
        end
    end
    local function parse_string()
        -- assumes text:sub(pos,pos) == '"'
        pos = pos + 1
        local parts = {}
        while pos <= len do
            local c = text:sub(pos, pos)
            if c == '"' then
                pos = pos + 1
                return table.concat(parts)
            elseif c == "\\" then
                local esc = text:sub(pos + 1, pos + 1)
                if esc == "u" then
                    local hex = text:sub(pos + 2, pos + 5)
                    local code = tonumber(hex, 16)
                    if not code then return nil end
                    if code < 0x80 then
                        parts[#parts + 1] = string.char(code)
                    elseif code < 0x800 then
                        parts[#parts + 1] = string.char(
                            0xC0 + math.floor(code / 64),
                            0x80 + code % 64)
                    else
                        parts[#parts + 1] = string.char(
                            0xE0 + math.floor(code / 4096),
                            0x80 + math.floor(code / 64) % 64,
                            0x80 + code % 64)
                    end
                    pos = pos + 6
                else
                    local map = { n = "\n", t = "\t",
                        r = "\r", b = "\b", f = "\f",
                        ["/"] = "/", ["\\"] = "\\",
                        ['"'] = '"' }
                    if not map[esc] then return nil end
                    parts[#parts + 1] = map[esc]
                    pos = pos + 2
                end
            else
                parts[#parts + 1] = c
                pos = pos + 1
            end
        end
        return nil
    end
    parse_value = function()
        skip_ws()
        local c = text:sub(pos, pos)
        if c == "{" then
            pos = pos + 1
            local obj = {}
            skip_ws()
            if text:sub(pos, pos) == "}" then
                pos = pos + 1
                return obj
            end
            while true do
                skip_ws()
                if text:sub(pos, pos) ~= '"' then
                    return nil
                end
                local key = parse_string()
                if key == nil then return nil end
                skip_ws()
                if text:sub(pos, pos) ~= ":" then
                    return nil
                end
                pos = pos + 1
                local value = parse_value()
                if value == nil
                    and text:sub(pos - 4, pos - 1) ~= "null"
                then
                    -- null values are simply absent in our data
                end
                obj[key] = value
                skip_ws()
                local sep = text:sub(pos, pos)
                if sep == "}" then
                    pos = pos + 1
                    return obj
                elseif sep ~= "," then
                    return nil
                end
                pos = pos + 1
            end
        elseif c == "[" then
            pos = pos + 1
            local arr = {}
            skip_ws()
            if text:sub(pos, pos) == "]" then
                pos = pos + 1
                return arr
            end
            while true do
                local value = parse_value()
                arr[#arr + 1] = value
                skip_ws()
                local sep = text:sub(pos, pos)
                if sep == "]" then
                    pos = pos + 1
                    return arr
                elseif sep ~= "," then
                    return nil
                end
                pos = pos + 1
            end
        elseif c == '"' then
            return parse_string()
        elseif text:sub(pos, pos + 3) == "true" then
            pos = pos + 4
            return true
        elseif text:sub(pos, pos + 4) == "false" then
            pos = pos + 5
            return false
        elseif text:sub(pos, pos + 3) == "null" then
            pos = pos + 4
            return nil
        else
            local num = text:match("^%-?%d+%.?%d*[eE]?[%+%-]?%d*",
                pos)
            if not num or num == "" or num == "-" then
                return nil
            end
            pos = pos + #num
            return tonumber(num)
        end
    end
    local ok, result = pcall(parse_value)
    if not ok then return nil end
    return result
end

-- Human-readable diff lines for UI / Markdown export.
function Core.diff_summary(diff)
    local lines = {}
    if not diff then return lines end
    for _, d in ipairs(diff.new) do
        local name = Core.display_name(d)
        lines[#lines + 1] = string.format(
            "新規: %s %s (%s)", d.ip, name,
            tostring(d.mac or "MAC不明"))
    end
    for _, d in ipairs(diff.missing) do
        local name = Core.display_name(d)
        lines[#lines + 1] = string.format(
            "今回未観測: %s %s (%s)"
            .. " ※消えたとは限らない（スリープ・分離等）",
            d.ip, name, tostring(d.mac or "MAC不明"))
    end
    for _, c in ipairs(diff.ip_changed) do
        lines[#lines + 1] = string.format(
            "IP変更: %s %s -> %s (%s)",
            tostring(c.name or "名前不明"), c.from, c.to,
            tostring(c.mac or "MAC不明"))
    end
    for _, c in ipairs(diff.hostname_changed) do
        lines[#lines + 1] = string.format(
            "ホスト名変更: %s %s -> %s",
            c.ip, c.from, c.to)
    end
    if #lines == 0 then
        lines[1] = "前回から変化なし"
    end
    return lines
end

--------------------------------------------------------------------------
-- Light mode for low-resolution / low-DPI devices (Kindle Basic
-- 7th gen: 600x800, 167 ppi). Layout positions scale by pixel
-- ratio from the 1072x1448 PW3 reference, but font sizes are
-- points that KOReader converts through the panel DPI, so text
-- would shrink twice without font_factor. Pure and unit-tested;
-- same approach as astroframe.
--------------------------------------------------------------------------

function Core.estimate_dpi(width, height)
    local long = math.max(width or 0, height or 0)
    if long <= 1000 then return 167 end
    if long <= 1200 then return 212 end
    return 300
end

function Core.is_low_res(width, height, model)
    if math.max(width or 0, height or 0) < 1000 then
        return true
    end
    if type(model) == "string"
        and model:lower():find("basic", 1, true) then
        return true
    end
    return false
end

-- setting: "auto" / "on" / "off"; unknown behaves as "auto".
function Core.light_mode(setting, width, height, model)
    if setting == "on" then return true end
    if setting == "off" then return false end
    return Core.is_low_res(width, height, model)
end

-- 300/dpi restores the physical text size of the 300 ppi
-- reference panel (600x800/167ppi: 0.55 * 300/167 = 0.99 of the
-- nominal point size). Capped at 1.8, floored at 1 so the PW3
-- renders exactly as before.
function Core.font_factor(dpi)
    if not dpi or dpi <= 0 then return 1 end
    local factor = 300 / dpi
    if factor < 1 then return 1 end
    if factor > 1.8 then return 1.8 end
    return factor
end

return Core
