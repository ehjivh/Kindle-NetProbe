--[[--
Kindle NetProbe Phase 0 probe: read-only inventory of what network
information this device can actually provide.

Nothing here changes device state. Wi-Fi credentials are never read:
wpa_supplicant configuration files are deliberately not in the file
list, and wpa_cli is only asked for its status output. The passive
probe sends no network traffic at all; the optional active checks
(ping / nslookup to the gateway and DNS server) run only when the
caller passes active = true.

The module is pure Lua with injectable run/read_file functions so it
can be unit-tested on a host without KOReader.
--]]--

local Probe = {}

Probe.VERSION = "0.1.0"

-- Commands whose mere existence decides later design choices.
Probe.COMMANDS = {
    "ip", "ifconfig", "route", "arp", "netstat", "ss",
    "iw", "iwconfig", "iwgetid", "wpa_cli",
    "ping", "nslookup", "dig", "host",
    "lipc-get-prop", "lipc-probe", "udhcpc", "busybox",
    "hostname", "uname", "timeout", "ps", "ls", "cat",
}

-- Files read verbatim (capped). resolv.conf is read from every
-- location Kindle firmware is known to use, because which one holds
-- the DHCP-supplied DNS differs by firmware; the report keeps the
-- sources separate instead of merging them.
Probe.FILES = {
    "/proc/net/arp",
    "/proc/net/route",
    "/proc/net/dev",
    "/proc/net/wireless",
    "/proc/net/if_inet6",
    "/proc/net/ipv6_route",
    "/etc/resolv.conf",
    "/tmp/resolv.conf",
    "/var/run/resolv.conf",
    "/etc/hosts",
    "/etc/hostname",
    "/proc/sys/kernel/hostname",
    "/etc/prettyversion.txt",
    "/proc/version",
    "/proc/uptime",
}

-- wifid properties worth trying. Unknown names simply error out;
-- that error is itself the Phase 0 finding.
Probe.LIPC_PROPS = {
    "cmState", "ssid", "bssid", "macAddress", "ipAddress",
    "signalStrength", "rssi", "channel", "frequency",
    "dhcpServer", "leaseTime", "gateway", "dnsServer",
    "connected", "interface",
}

-- Command outputs captured verbatim (capped). Every command is
-- read-only. Missing commands produce an NG item, not a failure.
Probe.OUTPUT_COMMANDS = {
    { label = "ip addr", cmd = "ip addr" },
    { label = "ip route", cmd = "ip route" },
    { label = "ip -6 route", cmd = "ip -6 route" },
    { label = "ip neigh", cmd = "ip neigh" },
    { label = "ifconfig", cmd = "ifconfig" },
    { label = "ifconfig wlan0", cmd = "ifconfig wlan0" },
    { label = "route -n", cmd = "route -n" },
    { label = "arp -an", cmd = "arp -an" },
    { label = "netstat -rn", cmd = "netstat -rn" },
    { label = "iw dev", cmd = "iw dev" },
    { label = "iw wlan0 link", cmd = "iw wlan0 link" },
    { label = "iw wlan0 info", cmd = "iw wlan0 info" },
    { label = "iwconfig", cmd = "iwconfig" },
    { label = "iwgetid", cmd = "iwgetid" },
    { label = "iwgetid -r", cmd = "iwgetid -r" },
    { label = "wpa_cli status", cmd = "wpa_cli status" },
    { label = "wpa_cli -i wlan0 status",
      cmd = "wpa_cli -i wlan0 status" },
    { label = "hostname", cmd = "hostname" },
    { label = "uname -a", cmd = "uname -a" },
    { label = "id", cmd = "id" },
    { label = "DHCP lease candidates (names)",
      cmd = "ls -lad /var/lib/dhcp* /var/lib/udhcpc* "
          .. "/var/run/*dhcp* /var/run/*lease* /tmp/*dhcp* "
          .. "/tmp/*lease* /etc/udhcpc* 2>/dev/null; true" },
    { label = "DHCP lease candidates (contents)",
      cmd = "cat /var/lib/dhcp/*lease* /var/lib/udhcpc/* "
          .. "/tmp/*lease* 2>/dev/null; true" },
    { label = "resolv.conf symlinks",
      cmd = "ls -la /etc/resolv.conf /tmp/resolv.conf "
          .. "/var/run/resolv.conf 2>/dev/null; true" },
}

local CAP = 4000

function Probe.trim(s)
    if type(s) ~= "string" then return nil end
    s = s:gsub("^%s+", ""):gsub("%s+$", "")
    if s == "" then return nil end
    return s
end

function Probe.cap(s, limit)
    limit = limit or CAP
    if type(s) ~= "string" then return nil end
    if #s <= limit then return s end
    return s:sub(1, limit)
        .. string.format("\n... [truncated: %d bytes total]", #s)
end

-- Some Kindle tools report failure in the body while exiting 0
-- (lipc-get-prop for a nonexistent property, seen on device
-- 2026-12-18). Such items count as not obtainable.
function Probe.is_error_body(body)
    if type(body) ~= "string" then return false end
    return body:find("failed to access property", 1, true) ~= nil
        or body:find("lipcErr", 1, true) ~= nil
        or body:find("can't execute", 1, true) ~= nil
end

function Probe.valid_ipv4(s)
    if type(s) ~= "string" then return false end
    local a, b, c, d = s:match(
        "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return false end
    for _, part in ipairs({ a, b, c, d }) do
        local n = tonumber(part)
        if not n or n > 255 then return false end
        if #part > 1 and part:sub(1, 1) == "0" then
            return false
        end
    end
    return true
end

-- /proc/net/route: gateway is little-endian hex, destination
-- 00000000 is the default route.
function Probe.parse_gateway_from_proc_route(text)
    if type(text) ~= "string" then return nil end
    for line in text:gmatch("[^\n]+") do
        local iface, dest, gw = line:match(
            "^(%S+)%s+(%x+)%s+(%x+)%s")
        if iface and dest == "00000000" and gw
            and gw ~= "00000000" and #gw == 8 then
            local bytes = {}
            for i = 7, 1, -2 do
                bytes[#bytes + 1] =
                    tonumber(gw:sub(i, i + 1), 16)
            end
            local ip = table.concat(bytes, ".")
            if Probe.valid_ipv4(ip) then return ip end
        end
    end
    return nil
end

function Probe.parse_dns_servers(text)
    local out = {}
    if type(text) ~= "string" then return out end
    for line in text:gmatch("[^\n]+") do
        local ip = line:match("^%s*nameserver%s+(%S+)")
        if ip and Probe.valid_ipv4(ip) then
            out[#out + 1] = ip
        end
    end
    return out
end

-- Keep only ps lines that say something about networking, so the
-- report does not carry the whole process table.
function Probe.filter_ps(text)
    if type(text) ~= "string" then return nil end
    local keep = {}
    for line in text:gmatch("[^\n]+") do
        local low = line:lower()
        if low:find("udhcpc", 1, true)
            or low:find("wifid", 1, true)
            or low:find("wpa_supplicant", 1, true)
            or low:find("dhcp", 1, true)
            or low:find("connman", 1, true) then
            keep[#keep + 1] = line
        end
    end
    if #keep == 0 then return nil end
    return table.concat(keep, "\n")
end

--------------------------------------------------------------------------
-- Collection
--------------------------------------------------------------------------

-- opts:
--   run(cmd) -> output string or nil, success boolean or nil
--   read_file(path) -> content string or nil
--   active (boolean): also ping gateway/DNS and nslookup
--   now_str: timestamp string for the header
--   extra: list of {label=, value=} device facts from the caller
--   socket_info: string describing LuaSocket capabilities
-- Returns report text and a summary table.
function Probe.collect(opts)
    opts = opts or {}
    local run = opts.run or function() return nil end
    local read_file = opts.read_file or function() return nil end
    local items = {}
    -- force_ng marks a command that ran but failed (e.g. an
    -- unknown lipc property): its error text is kept in the
    -- report, but the item counts as not obtainable.
    local function add(section, label, source, body, force_ng)
        body = Probe.trim(body)
        local status = (body and not force_ng) and "OK" or "NG"
        items[#items + 1] = {
            section = section, label = label, source = source,
            status = status, body = Probe.cap(body),
        }
        return body
    end

    for _, fact in ipairs(opts.extra or {}) do
        add("device", fact.label, "caller", fact.value)
    end
    add("device", "LuaSocket", "require socket", opts.socket_info)
    add("device", "PATH", "os.getenv", os.getenv("PATH"))
    add("device", "HOME", "os.getenv", os.getenv("HOME"))

    for _, cmd in ipairs(Probe.COMMANDS) do
        local out, ok_run = run("command -v " .. cmd)
        add("commands", cmd, "command -v " .. cmd, out,
            ok_run == false)
    end

    local file_bodies = {}
    for _, path in ipairs(Probe.FILES) do
        local body = read_file(path)
        file_bodies[path] = body
        add("files", path, "read", body)
    end

    -- Per-interface sysfs facts.
    local ifaces, ifaces_ok = run("ls -1 /sys/class/net")
    add("interfaces", "interface list", "ls /sys/class/net",
        ifaces, ifaces_ok == false)
    if ifaces then
        for raw_iface in ifaces:gmatch("[^\n]+") do
            local iface = Probe.trim(raw_iface)
            if iface and iface:match("^[%w_%-%.]+$") then
                local parts = {}
                for _, name in ipairs(
                    { "address", "operstate", "mtu", "carrier" }) do
                    local v = Probe.trim(read_file(
                        "/sys/class/net/" .. iface .. "/" .. name))
                    parts[#parts + 1] =
                        name .. "=" .. (v or "不明")
                end
                add("interfaces", iface, "/sys/class/net/" .. iface,
                    table.concat(parts, " "))
            end
        end
    end

    for _, entry in ipairs(Probe.OUTPUT_COMMANDS) do
        local out, ok_run = run(entry.cmd)
        add("outputs", entry.label, entry.cmd, out,
            ok_run == false)
    end

    local ps = run("ps")
    add("outputs", "network processes", "ps (filtered)",
        Probe.filter_ps(ps))

    for _, prop in ipairs(Probe.LIPC_PROPS) do
        local cmd = "lipc-get-prop -s com.lab126.wifid " .. prop
        local out, ok_run = run(cmd)
        add("lipc wifid", prop, cmd, out,
            ok_run == false or Probe.is_error_body(out))
    end

    -- Derived values, with their sources kept visible.
    local gateway = Probe.parse_gateway_from_proc_route(
        file_bodies["/proc/net/route"])
    add("derived", "gateway", "/proc/net/route", gateway)

    local dns_all, dns_seen = {}, {}
    for _, path in ipairs({ "/tmp/resolv.conf",
        "/etc/resolv.conf", "/var/run/resolv.conf" }) do
        local servers = Probe.parse_dns_servers(file_bodies[path])
        if #servers > 0 then
            add("derived", "DNS from " .. path, path,
                table.concat(servers, ", "))
            for _, ip in ipairs(servers) do
                if not dns_seen[ip] then
                    dns_seen[ip] = true
                    dns_all[#dns_all + 1] = ip
                end
            end
        else
            add("derived", "DNS from " .. path, path, nil)
        end
    end

    if opts.active then
        if gateway and Probe.valid_ipv4(gateway) then
            local cmd = "ping -c 3 -W 2 " .. gateway
            local out, ok_run = run(cmd)
            add("active", "ping gateway", cmd, out,
                ok_run == false)
        else
            add("active", "ping gateway", "gateway unknown", nil)
        end
        if dns_all[1] then
            local cmd = "ping -c 3 -W 2 " .. dns_all[1]
            local out, ok_run = run(cmd)
            add("active", "ping DNS", cmd, out, ok_run == false)
        else
            add("active", "ping DNS", "DNS unknown", nil)
        end
        local out, ok_run = run("nslookup example.com")
        add("active", "nslookup example.com",
            "nslookup example.com", out, ok_run == false)
    end

    local counts = { OK = 0, NG = 0 }
    for _, item in ipairs(items) do
        counts[item.status] = counts[item.status] + 1
    end

    local lines = {}
    lines[#lines + 1] = "Kindle NetProbe Phase 0 probe v"
        .. Probe.VERSION
    lines[#lines + 1] = "generated: "
        .. (opts.now_str or "unknown")
    lines[#lines + 1] = "mode: "
        .. (opts.active and "passive + active checks"
            or "passive only (no network traffic sent)")
    lines[#lines + 1] = string.format(
        "items: %d OK / %d NG (NG = not obtainable on this device)",
        counts.OK, counts.NG)
    lines[#lines + 1] =
        "note: this file contains IP/MAC addresses and possibly "
        .. "the SSID. Do not share it as-is. "
        .. "Wi-Fi credentials were not read."
    lines[#lines + 1] = ""

    local section = nil
    for _, item in ipairs(items) do
        if item.section ~= section then
            section = item.section
            lines[#lines + 1] = "## " .. section
            lines[#lines + 1] = ""
        end
        lines[#lines + 1] = string.format("[%s] %s  (%s)",
            item.status, item.label, item.source)
        if item.body then
            for line in (item.body .. "\n"):gmatch("([^\n]*)\n") do
                lines[#lines + 1] = "    " .. line
            end
        end
        lines[#lines + 1] = ""
    end

    local summary = {
        ok = counts.OK, ng = counts.NG,
        gateway = gateway, dns = dns_all,
    }
    return table.concat(lines, "\n"), summary
end

return Probe
