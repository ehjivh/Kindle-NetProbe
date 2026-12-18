--[[--
Kindle NetProbe.

LAN inventory from the Kindle itself: overview of the current
network (SSID, IP, gateway, DNS, signal), devices observed in the
ARP cache, and CSV / JSON / Markdown export to documents/netprobe/.
The Phase 0 capability probe remains in the menu. No settings are
changed and no Wi-Fi credentials are read.

Self-update: menu item checks GitHub Releases of the public
repository, downloads netprobe.koplugin.zip, verifies the extracted
version is newer, then swaps the plugin folder keeping the previous
version as netprobe.koplugin.bak. A KOReader restart applies it.
--]]--

local DataStorage = require("datastorage")
local Device = require("device")
local ConfirmBox = require("ui/widget/confirmbox")
local InfoMessage = require("ui/widget/infomessage")
local UIManager = require("ui/uimanager")
local WidgetContainer = require("ui/widget/container/widgetcontainer")
local logger = require("logger")
local _ = require("gettext")

-- Internal modules must be required while main.lua loads, and carry
-- the netprobe_ prefix: package.loaded is shared across plugins, so
-- a generic module name collides with other plugins (astroframe /
-- iscremote lesson, 2026-12-17).
local Probe = require("netprobe_probe")
local Update = require("netprobe_update")
local Core = require("netprobe_core")

local VERSION = Probe.VERSION

local NetProbe = WidgetContainer:extend{
    name = "netprobe",
    is_doc_only = false,
}

function NetProbe:init()
    if self.ui and self.ui.menu then
        self.ui.menu:registerToMainMenu(self)
    end
end

--------------------------------------------------------------------------
-- Device-side runners injected into Probe.collect
--------------------------------------------------------------------------

local function make_runner()
    -- Prefix with timeout when available so a hanging command
    -- cannot freeze the UI; each command gets at most 4 seconds.
    local has_timeout = false
    local ok, pipe = pcall(io.popen,
        "command -v timeout 2>/dev/null")
    if ok and pipe then
        local out = pipe:read("*a") or ""
        pipe:close()
        has_timeout = out:match("%S") ~= nil
    end
    return function(cmd)
        local inner = cmd:gsub("'", "'\\''")
        local full = (has_timeout and "timeout 4 " or "")
            .. "sh -c '" .. inner .. "'"
            .. " 2>&1; echo; echo __NETPROBE_EXIT__:$?"
        local ok2, p = pcall(io.popen, full)
        if not ok2 or not p then return nil, false end
        local out = p:read("*a") or ""
        p:close()
        local body, code = out:match(
            "^(.*)\n__NETPROBE_EXIT__:(%d+)%s*$")
        if not body then
            body, code = out:match(
                "^__NETPROBE_EXIT__:(%d+)%s*$"), nil
            if body then
                code, body = body, ""
            else
                return Probe.trim(out), true
            end
        end
        code = tonumber(code)
        body = Probe.trim(body)
        if code and code ~= 0 then
            -- Keep the error text: which properties/commands fail,
            -- and how, is the Phase 0 finding. But a bare failure
            -- with no output counts as not obtainable.
            if body then
                return body .. "\n[exit " .. code .. "]", false
            end
            return nil, false
        end
        return body, true
    end
end

local function read_file(path)
    local ok, content = pcall(function()
        local f = io.open(path, "rb")
        if not f then return nil end
        local data = f:read("*a")
        f:close()
        return data
    end)
    if not ok then return nil end
    return content
end

local function socket_info()
    local ok, socket = pcall(require, "socket")
    if not ok or type(socket) ~= "table" then
        return nil
    end
    local parts = {}
    parts[#parts + 1] = "socket._VERSION="
        .. tostring(socket._VERSION)
    for _, name in ipairs({ "tcp", "udp", "select", "gettime",
        "connect", "bind" }) do
        parts[#parts + 1] = name .. "="
            .. type(socket[name])
    end
    if type(socket.dns) == "table" then
        for _, name in ipairs({ "gethostname", "toip",
            "tohostname", "getaddrinfo", "getnameinfo" }) do
            parts[#parts + 1] = "dns." .. name .. "="
                .. type(socket.dns[name])
        end
        local ok2, host = pcall(socket.dns.gethostname)
        parts[#parts + 1] = "dns.gethostname()="
            .. (ok2 and tostring(host) or "error")
    else
        parts[#parts + 1] = "dns=" .. type(socket.dns)
    end
    -- Can we create UDP/TCP sockets and set broadcast? No packets
    -- are sent here.
    local ok3, udp = pcall(socket.udp)
    if ok3 and udp then
        local okb, bres = pcall(udp.setsockname, udp, "*", 0)
        parts[#parts + 1] = "udp bind="
            .. (okb and tostring(bres) or "error")
        local ok4, res = pcall(udp.setoption, udp,
            "broadcast", true)
        parts[#parts + 1] = "udp broadcast option="
            .. (ok4 and tostring(res) or "error")
        local ok5, mres = pcall(udp.setoption, udp,
            "ip-add-membership",
            { multiaddr = "224.0.0.251", interface = "*" })
        parts[#parts + 1] = "udp multicast join="
            .. (ok5 and tostring(mres) or "error")
        udp:close()
    else
        parts[#parts + 1] = "udp create=error"
    end
    return table.concat(parts, "\n")
end

local function device_facts()
    local facts = {}
    local function add(label, value)
        facts[#facts + 1] = {
            label = label,
            value = value and tostring(value) or nil,
        }
    end
    add("netprobe", "v" .. VERSION)
    local ok, version = pcall(require, "version")
    local koreader = nil
    if ok and type(version) == "table"
        and version.getShortVersion then
        local ok2, v = pcall(function()
            return version:getShortVersion()
        end)
        if ok2 then koreader = v end
    elseif ok and type(version) == "string" then
        koreader = version
    end
    add("KOReader", koreader)
    add("Device.model", Device.model)
    add("Device.firmware_rev", Device.firmware_rev)
    add("screen", string.format("%dx%d",
        Device.screen:getWidth(), Device.screen:getHeight()))
    add("data dir", DataStorage:getFullDataDir())
    return facts
end

--------------------------------------------------------------------------
-- Report output
--------------------------------------------------------------------------

-- documents/netprobe/ next to the koreader folder, visible over
-- USB (same convention as astroframe photos).
local function output_dir()
    local data_dir = DataStorage:getFullDataDir()
    local root = data_dir:gsub("/koreader$", "")
    return root .. "/documents/netprobe"
end

local function ensure_dir(dir)
    -- mkdir -p through the shell; lfs may not be loaded here.
    os.execute("mkdir -p '" .. dir:gsub("'", "'\\''") .. "'")
end

function NetProbe:run_probe(active)
    UIManager:show(InfoMessage:new{
        text = active
            and "プローブ実行中（ping / nslookup を含む）…"
            or "プローブ実行中…",
        timeout = 2,
    })
    -- Let the message paint before the synchronous collection.
    UIManager:scheduleIn(0.3, function()
        local ok, report, summary = pcall(function()
            return Probe.collect{
                run = make_runner(),
                read_file = read_file,
                active = active,
                now_str = os.date("%Y-%m-%d %H:%M:%S %z"),
                extra = device_facts(),
                socket_info = socket_info(),
            }
        end)
        if not ok then
            logger.warn("netprobe: probe failed:", report)
            UIManager:show(InfoMessage:new{
                text = "プローブに失敗した。\n" .. tostring(report),
            })
            return
        end
        local dir = output_dir()
        ensure_dir(dir)
        local name = "probe_" .. os.date("%Y%m%d-%H%M%S")
            .. (active and "_active" or "") .. ".txt"
        local path = dir .. "/" .. name
        local f = io.open(path, "wb")
        if not f then
            UIManager:show(InfoMessage:new{
                text = "保存できなかった: " .. path,
            })
            return
        end
        f:write(report)
        f:close()
        logger.info("netprobe: wrote", path)
        UIManager:show(InfoMessage:new{
            text = string.format(
                "プローブ完了\n取得 %d 件 / 取得不可 %d 件\n"
                .. "ゲートウェイ: %s\nDNS: %s\n\n保存先:\n%s\n\n"
                .. "USBで取り出して、このファイルを見せてほしい。"
                .. "IP・MAC・SSIDを含み得るため、そのまま"
                .. "外部へ共有しないこと。",
                summary.ok, summary.ng,
                summary.gateway or "不明",
                #summary.dns > 0
                    and table.concat(summary.dns, ", ")
                    or "不明",
                path),
        })
    end)
end


--------------------------------------------------------------------------
-- Self-update (GitHub Releases, public repository, no credentials)
--------------------------------------------------------------------------

-- Synchronous HTTPS GET following redirects. A fresh ltn12 sink is
-- created per request: reusing one across redirects fails on
-- device (astroframe lesson).
local function http_get_follow(url, timeout)
    for _ = 1, 6 do
        local is_https = url:sub(1, 6) == "https:"
        local ok_mod, http = pcall(require,
            is_https and "ssl.https" or "socket.http")
        if not ok_mod then
            return nil, "http module unavailable"
        end
        local ltn12 = require("ltn12")
        if http.TIMEOUT then
            http.TIMEOUT = timeout or 30
        end
        local chunks = {}
        local ok, code, headers = http.request{
            url = url,
            sink = ltn12.sink.table(chunks),
            redirect = false,
            headers = {
                ["User-Agent"] = "netprobe (Kindle)",
                ["Accept"] = "application/vnd.github+json",
            },
        }
        if not ok then
            return nil, tostring(code)
        end
        if code == 200 then
            return table.concat(chunks)
        end
        local location = headers
            and (headers.location or headers.Location)
        if (code == 301 or code == 302 or code == 303
            or code == 307 or code == 308) and location then
            url = location
        else
            return nil, "HTTP " .. tostring(code)
        end
    end
    return nil, "redirect loop"
end

function NetProbe:check_update()
    UIManager:show(InfoMessage:new{
        text = "アップデートを確認しています…", timeout = 2 })
    UIManager:scheduleIn(0.5, function()
        local ok, err = pcall(self._check_update_now, self)
        if not ok then
            logger.warn("netprobe update check failed:", err)
            UIManager:show(InfoMessage:new{
                text = "アップデート確認に失敗した。\n"
                    .. tostring(err),
            })
        end
    end)
end

function NetProbe:_check_update_now()
    local body, err = http_get_follow(
        "https://api.github.com/repos/" .. Update.REPO
            .. "/releases/latest", 15)
    if not body then
        UIManager:show(InfoMessage:new{
            text = "アップデート確認に失敗した。\n"
                .. tostring(err)
                .. "\n（ネットワーク接続と、リリースが"
                .. "公開されているかを確認してほしい）",
        })
        return
    end
    local release = Update.parse_release(body)
    if not release then
        UIManager:show(InfoMessage:new{
            text = "リリース情報を読み取れなかった。" })
        return
    end
    if Update.compare_versions(release.tag, VERSION) <= 0 then
        UIManager:show(InfoMessage:new{
            text = string.format(
                "最新版である（現在 v%s、最新 %s）。",
                VERSION, release.tag),
        })
        return
    end
    UIManager:show(ConfirmBox:new{
        text = string.format(
            "新しいバージョン %s がある（現在 v%s）。\n"
                .. "ダウンロードして更新するか。\n"
                .. "更新後はKOReaderの再起動が必要である。",
            release.tag, VERSION),
        ok_text = "更新する",
        cancel_text = "やめる",
        ok_callback = function()
            self:_apply_update(release.url)
        end,
    })
end

function NetProbe:_apply_update(url)
    UIManager:show(InfoMessage:new{
        text = "ダウンロードしています…", timeout = 2 })
    UIManager:scheduleIn(0.5, function()
        local ok, err = pcall(self._apply_update_now, self, url)
        if not ok then
            logger.warn("netprobe update failed:", err)
            UIManager:show(InfoMessage:new{
                text = "アップデートに失敗した。\n"
                    .. tostring(err)
                    .. "\n現在の版はそのままである。",
            })
        end
    end)
end

function NetProbe:_apply_update_now(url)
    local base = DataStorage:getFullDataDir()
    local zip_path = base .. "/netprobe_update.zip"
    local tmp_dir = base .. "/netprobe_update_tmp"
    local plugin_dir = base .. "/plugins/netprobe.koplugin"
    local backup_dir = plugin_dir .. ".bak"
    local function fail(msg)
        UIManager:show(InfoMessage:new{
            text = "アップデートに失敗した。\n" .. msg
                .. "\n現在の版はそのままである。",
        })
    end
    local body, err = http_get_follow(url, 60)
    if not body then
        fail("ダウンロード失敗: " .. tostring(err))
        return
    end
    local file = io.open(zip_path, "wb")
    if not file then
        fail("保存先を開けない。")
        return
    end
    file:write(body)
    file:close()
    os.execute(string.format(
        "rm -rf '%s' && mkdir -p '%s' && unzip -o -q '%s' -d '%s'",
        tmp_dir, tmp_dir, zip_path, tmp_dir))
    local found
    local candidates = { tmp_dir .. "/netprobe.koplugin" }
    local ls = io.popen("ls -1 '" .. tmp_dir .. "' 2>/dev/null")
    if ls then
        for name in ls:lines() do
            candidates[#candidates + 1] =
                tmp_dir .. "/" .. name .. "/netprobe.koplugin"
        end
        ls:close()
    end
    for _, cand in ipairs(candidates) do
        local f = io.open(cand .. "/main.lua", "rb")
        if f then
            f:close()
            found = cand
            break
        end
    end
    if not found then
        fail("展開できなかった（unzip不可の可能性）。")
        return
    end
    local meta = io.open(found .. "/_meta.lua", "rb")
    local meta_text = meta and meta:read("*a") or nil
    if meta then meta:close() end
    local new_version = Update.meta_version(meta_text)
    if not new_version then
        fail("展開した版の版数を読み取れない。")
        return
    end
    if Update.compare_versions(new_version, VERSION) <= 0 then
        fail("展開した版が新しくない（v" .. new_version .. "）。")
        return
    end
    os.execute(string.format("rm -rf '%s'", backup_dir))
    if not os.rename(plugin_dir, backup_dir) then
        fail("現在のプラグインを退避できない。")
        return
    end
    if not os.rename(found, plugin_dir) then
        os.rename(backup_dir, plugin_dir)
        fail("新しいプラグインを配置できない。")
        return
    end
    os.execute(string.format("rm -rf '%s'", tmp_dir))
    os.remove(zip_path)
    UIManager:show(InfoMessage:new{
        text = string.format(
            "v%s へ更新した。\n"
                .. "KOReaderを再起動すると反映される。\n"
                .. "旧版は netprobe.koplugin.bak に残してある。",
            new_version),
    })
end


--------------------------------------------------------------------------
-- Snapshot (v0.1: overview + ARP devices + export)
--------------------------------------------------------------------------

function NetProbe:collect_snapshot()
    local run = make_runner()
    local resolv = {}
    for _, path in ipairs({ "/tmp/resolv.conf",
        "/etc/resolv.conf", "/var/run/resolv.conf" }) do
        resolv[path] = read_file(path)
    end
    return Core.build_snapshot{
        ip_addr = run("ip addr"),
        iw_link = run("iw wlan0 link"),
        wpa_status = run("wpa_cli status"),
        arp = read_file("/proc/net/arp"),
        route = read_file("/proc/net/route"),
        resolv = resolv,
        lipc_state = run(
            "lipc-get-prop -s com.lab126.wifid cmState"),
        lipc_signal = run(
            "lipc-get-prop -s com.lab126.wifid signalStrength"),
        now_str = os.date("%Y-%m-%d %H:%M:%S %z"),
    }
end

function NetProbe:show_snapshot()
    UIManager:scheduleIn(0.2, function()
        local ok, snapshot = pcall(self.collect_snapshot, self)
        if not ok then
            UIManager:show(InfoMessage:new{
                text = "取得に失敗した。\n" .. tostring(snapshot),
            })
            return
        end
        local text = Core.export_markdown(snapshot, false)
        local ok_tv, TextViewer = pcall(
            require, "ui/widget/textviewer")
        if ok_tv and TextViewer then
            UIManager:show(TextViewer:new{
                title = "NetProbe 概要と機器一覧",
                text = text,
                justified = false,
                add_default_buttons = true,
            })
        else
            UIManager:show(InfoMessage:new{ text = text })
        end
    end)
end

function NetProbe:export_snapshot(mask)
    UIManager:scheduleIn(0.2, function()
        local ok, snapshot = pcall(self.collect_snapshot, self)
        if not ok then
            UIManager:show(InfoMessage:new{
                text = "取得に失敗した。\n" .. tostring(snapshot),
            })
            return
        end
        local dir = output_dir()
        ensure_dir(dir)
        local stamp = os.date("%Y%m%d-%H%M%S")
            .. (mask and "_masked" or "")
        local files = {
            { name = "netprobe_" .. stamp .. ".csv",
              body = Core.export_csv(snapshot, mask) },
            { name = "netprobe_" .. stamp .. ".json",
              body = Core.export_json(snapshot, mask) },
            { name = "netprobe_" .. stamp .. ".md",
              body = Core.export_markdown(snapshot, mask) },
        }
        local written = {}
        for _, file in ipairs(files) do
            local path = dir .. "/" .. file.name
            local f = io.open(path, "wb")
            if not f then
                UIManager:show(InfoMessage:new{
                    text = "保存できなかった: " .. path,
                })
                return
            end
            f:write(file.body)
            f:close()
            written[#written + 1] = file.name
        end
        logger.info("netprobe: exported", table.concat(written, ", "))
        UIManager:show(InfoMessage:new{
            text = string.format(
                "エクスポート完了（機器 %d 件）\n%s\n\n"
                .. "保存先: %s\n"
                .. "IP・MAC・SSIDを含み得るため、そのまま"
                .. "外部へ共有しないこと。",
                #snapshot.devices,
                table.concat(written, "\n"), dir),
        })
    end)
end

function NetProbe:addToMainMenu(menu_items)
    menu_items.netprobe = {
        text = _("NetProbe"),
        sorting_hint = "more_tools",
        sub_item_table = {
            {
                text = _("概要と機器一覧"),
                callback = function() self:show_snapshot() end,
            },
            {
                text = _("エクスポート（CSV/JSON/Markdown）"),
                callback = function()
                    self:export_snapshot(false)
                end,
            },
            {
                text = _("マスク付きエクスポート"),
                callback = function()
                    self:export_snapshot(true)
                end,
            },
            {
                text = _("プローブ実行（受動のみ）"),
                callback = function() self:run_probe(false) end,
            },
            {
                text = _("プローブ実行（ping / nslookup 含む）"),
                callback = function() self:run_probe(true) end,
            },
            {
                text = _("アップデート確認（v") .. VERSION .. "）",
                callback = function() self:check_update() end,
            },
            {
                text = _("情報"),
                callback = function()
                    UIManager:show(InfoMessage:new{
                        text = "Kindle NetProbe v" .. VERSION
                            .. "\n"
                            .. "接続中ネットワークの概要と観測"
                            .. "できた機器を一覧化し、CSV/JSON/"
                            .. "Markdownで documents/netprobe/ "
                            .. "へ保存する。\n"
                            .. "設定変更なし、Wi-Fi資格情報は"
                            .. "読まない。",
                    })
                end,
            },
        },
    }
end

return NetProbe
