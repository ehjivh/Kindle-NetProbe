--[[--
Kindle NetProbe.

Full-screen Japanese UI for LAN inventory from the Kindle itself:
overview of the current network, devices observed in the ARP
cache (plus an explicit standard scan that induces ARP replies
with short TCP connect attempts), and CSV / JSON / Markdown
export to koreader/settings/netprobe/.
No settings are changed and no Wi-Fi credentials are read. The
Phase 0 capability probe was removed in v0.2.0 after its findings
were recorded in SPEC.md section 8.
--]]--

local Blitbuffer = require("ffi/blitbuffer")
local ConfirmBox = require("ui/widget/confirmbox")
local DataStorage = require("datastorage")
local Device = require("device")
local Font = require("ui/font")
local Geom = require("ui/geometry")
local InfoMessage = require("ui/widget/infomessage")
local InputContainer = require("ui/widget/container/inputcontainer")
local InputDialog = require("ui/widget/inputdialog")
local TextWidget = require("ui/widget/textwidget")
local UIManager = require("ui/uimanager")
local WidgetContainer = require("ui/widget/container/widgetcontainer")
local logger = require("logger")
local _ = require("gettext")

local Core = require("netprobe_core")
local Update = require("netprobe_update")

local Screen = Device.screen
local VERSION = Core.VERSION

local BLACK = Blitbuffer.COLOR_BLACK
local WHITE = Blitbuffer.COLOR_WHITE
local GRAY = Blitbuffer.COLOR_GRAY or Blitbuffer.COLOR_DARK_GRAY
    or BLACK
local LIGHT_GRAY = Blitbuffer.COLOR_LIGHT_GRAY or GRAY
local DARK_GRAY = Blitbuffer.COLOR_DARK_GRAY or GRAY

local TABS = {
    { id = "overview", label = "概要" },
    { id = "devices", label = "機器" },
    { id = "history", label = "履歴" },
    { id = "export", label = "出力" },
    { id = "settings", label = "設定" },
    { id = "close", label = "閉じる" },
}

--------------------------------------------------------------------------
-- Device access
--------------------------------------------------------------------------

local function make_runner()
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
        if not ok2 or not p then return nil end
        local out = p:read("*a") or ""
        p:close()
        local body = out:match("^(.*)\n__NETPROBE_EXIT__:%d+%s*$")
        if not body then return Core.trim(out) end
        body = Core.trim(body)
        if Core.is_error_body(body) then return nil end
        return body
    end
end

local function read_file(path)
    local f = io.open(path, "rb")
    if not f then return nil end
    local text = f:read("*a")
    f:close()
    return text
end

-- koreader/settings/netprobe/: outside the plugin folder so
-- self-update keeps it, and not under documents/ (2026-12-18).
local function output_dir()
    return DataStorage:getFullDataDir() .. "/settings/netprobe"
end

local function ensure_dir(dir)
    os.execute("mkdir -p '" .. dir:gsub("'", "'\\''") .. "'")
end

local function collect_snapshot()
    local run = make_runner()
    local resolv = {}
    for _, path in ipairs({ "/tmp/resolv.conf",
        "/etc/resolv.conf", "/var/run/resolv.conf" }) do
        resolv[path] = read_file(path)
    end
    -- Older firmware (Kindle Basic 7th gen class) may lack `ip`
    -- and `iw`, which left every field unknown on device
    -- (2026-12-30). Fall back only when the primary route
    -- produced nothing usable.
    local ip_addr = run("ip addr")
    local ifconfig = nil
    if not (ip_addr and ip_addr:match("inet%s+%d")) then
        ifconfig = run("ifconfig -a")
    end
    local iw_link = run("iw wlan0 link")
    local wpa_status = run("wpa_cli status")
    if not wpa_status then
        wpa_status = run("wpa_cli -i wlan0 status")
    end
    local iwconfig = nil
    local have_ssid = (iw_link and iw_link:match("SSID:"))
        or (wpa_status and wpa_status:match("ssid="))
    if not have_ssid then
        iwconfig = run("iwconfig")
    end
    local sys_net = {}
    local listing = run("ls /sys/class/net")
    if listing then
        for name in listing:gmatch("[%w_%-%.]+") do
            sys_net[name] = {
                mac = Core.trim(read_file(
                    "/sys/class/net/" .. name .. "/address")),
                operstate = Core.trim(read_file(
                    "/sys/class/net/" .. name .. "/operstate")),
            }
        end
    end
    return Core.build_snapshot{
        ip_addr = ip_addr,
        ifconfig = ifconfig,
        iw_link = iw_link,
        iwconfig = iwconfig,
        wpa_status = wpa_status,
        sys_net = sys_net,
        arp = read_file("/proc/net/arp"),
        route = read_file("/proc/net/route"),
        resolv = resolv,
        lipc_state = run(
            "lipc-get-prop -s com.lab126.wifid cmState"),
        lipc_signal = run(
            "lipc-get-prop -s com.lab126.wifid signalStrength"),
        lipc_mac = run(
            "lipc-get-prop -s com.lab126.wifid macAddress"),
        now_str = os.date("%Y-%m-%d %H:%M:%S"),
    }
end

local function export_snapshot(snapshot)
    local dir = output_dir()
    ensure_dir(dir)
    local stamp = os.date("%Y%m%d-%H%M%S")
    local files = {
        { name = "netprobe_" .. stamp .. ".csv",
          body = Core.export_csv(snapshot) },
        { name = "netprobe_" .. stamp .. ".json",
          body = Core.export_json(snapshot) },
        { name = "netprobe_" .. stamp .. ".md",
          body = Core.export_markdown(snapshot) },
    }
    local written = {}
    for _, file in ipairs(files) do
        local path = dir .. "/" .. file.name
        local f = io.open(path, "wb")
        if not f then return nil, path end
        f:write(file.body)
        f:close()
        written[#written + 1] = file.name
    end
    return written, dir
end

--------------------------------------------------------------------------
-- Labels and history (outside the plugin folder, kept on update)
--------------------------------------------------------------------------

local function labels_path()
    return output_dir() .. "/labels.txt"
end

local function history_path()
    return output_dir() .. "/history.json"
end

local function write_file(path, body)
    ensure_dir(output_dir())
    local f = io.open(path, "wb")
    if not f then return false end
    f:write(body)
    f:close()
    return true
end

local function load_labels()
    return Core.decode_labels(read_file(labels_path()))
end

local function light_mode_path()
    return output_dir() .. "/light_mode.txt"
end

local function load_light_mode_setting()
    local v = Core.trim(read_file(light_mode_path()) or "")
    if v == "on" or v == "off" then return v end
    return "auto"
end

local function load_history()
    local data = Core.json_decode(read_file(history_path()))
    if data and type(data.snapshots) == "table" then
        return data.snapshots
    end
    return {}
end

--------------------------------------------------------------------------
-- Drawing helpers
--------------------------------------------------------------------------

-- Font point-size multiplier for low-DPI panels, set by
-- Frame:_layout. Callers pass size * layout_scale (pixel ratio);
-- without this the point size is converted through the panel DPI
-- a second time and text on a 600x800/167ppi Kindle Basic
-- renders at about half the physical size. PW3 factor is 1.
local font_factor = 1
local face_cache = {}
local function face_for(bold, size)
    local pts = math.max(6, math.floor(size * font_factor + 0.5))
    local key = (bold and "t" or "c") .. pts
    if not face_cache[key] then
        face_cache[key] = Font:getFace(
            bold and "tfont" or "cfont", pts)
    end
    return face_cache[key]
end

local function draw_text(bb, text, x, y, size, bold, color)
    local face = face_for(bold, size)
    local w = TextWidget:new{
        text = text, face = face, fgcolor = color or BLACK,
    }
    local dimen = w:getSize()
    w:paintTo(bb, x, y)
    if w.free then w:free() end
    return dimen
end

local dimen_cache = {}
local dimen_cache_n = 0
local function text_dimen(text, size, bold)
    local key = (bold and "t" or "c") .. size .. "\0" .. text
    local cached = dimen_cache[key]
    if cached then return cached end
    local w = TextWidget:new{
        text = text, face = face_for(bold, size) }
    local dimen = w:getSize()
    if w.free then w:free() end
    if dimen_cache_n > 600 then
        dimen_cache, dimen_cache_n = {}, 0
    end
    dimen_cache[key] = dimen
    dimen_cache_n = dimen_cache_n + 1
    return dimen
end

local function draw_centered(bb, text, cx, y, size, bold, color)
    local dimen = text_dimen(text, size, bold)
    draw_text(bb, text, math.floor(cx - dimen.w / 2), y,
        size, bold, color)
    return dimen
end

-- Shrink until the text fits max_w (font points render larger in
-- pixels on this panel; measuring is the only safe way).
local function draw_fit(bb, text, x, y, max_w, size, bold, color,
                        centered_cx)
    while size > 10 do
        local dimen = text_dimen(text, size, bold)
        if dimen.w <= max_w then
            local dx = centered_cx
                and math.floor(centered_cx - dimen.w / 2) or x
            draw_text(bb, text, dx, y, size, bold, color)
            return dimen
        end
        size = math.floor(size * 0.9)
    end
    return draw_text(bb, text, x, y, size, bold, color)
end

local function draw_button(bb, rect, label, scale, filled, font_size)
    if filled then
        bb:paintRect(rect.x, rect.y, rect.w, rect.h, BLACK)
    else
        bb:paintRect(rect.x, rect.y, rect.w, 3, BLACK)
        bb:paintRect(rect.x, rect.y + rect.h - 3, rect.w, 3, BLACK)
        bb:paintRect(rect.x, rect.y, 3, rect.h, BLACK)
        bb:paintRect(rect.x + rect.w - 3, rect.y, 3, rect.h, BLACK)
    end
    local size = math.floor((font_size or 30) * scale)
    local dimen = text_dimen(label, size, true)
    draw_fit(bb, label, rect.x, rect.y
        + math.floor((rect.h - dimen.h) / 2),
        rect.w - math.floor(24 * scale), size, true,
        filled and WHITE or BLACK, rect.x + rect.w / 2)
end

local function in_rect(x, y, rect)
    return rect and x >= rect.x and x < rect.x + rect.w
        and y >= rect.y and y < rect.y + rect.h
end

--------------------------------------------------------------------------
-- Frame widget (full-screen UI)
--------------------------------------------------------------------------

local Frame = InputContainer:extend{
    name = "netprobe_frame",
    plugin = nil,
    on_close = nil,
}

function Frame:init()
    self.dimen = Geom:new{
        x = 0, y = 0,
        w = Screen:getWidth(), h = Screen:getHeight(),
    }
    self.tab = "overview"
    self.snapshot = nil
    self.detail = nil
    self.naming = nil
    self.light_setting = load_light_mode_setting()
    self.dirty_count = 0
    self.labels = load_labels()
    self.history = load_history()
    self.scan = nil
    self.scan_status = nil
    self.device_page = 1
    self.status = "取得しています…"
    self.buttons = {}
    self:registerTouchZones({
        {
            id = "netprobe_tap",
            ges = "tap",
            screen_zone = { ratio_x = 0, ratio_y = 0,
                ratio_w = 1, ratio_h = 1 },
            handler = function(ges) return self:onTap(ges) end,
        },
    })
    UIManager:scheduleIn(0.3, function() self:refresh_data() end)
end

function Frame:_dpi(w, h)
    local dpi = nil
    if Screen.getDPI then
        local ok, v = pcall(function() return Screen:getDPI() end)
        if ok then dpi = tonumber(v) end
    end
    dpi = dpi or tonumber(Screen.dpi) or tonumber(Device.dpi)
    if not dpi or dpi <= 0 then
        dpi = Core.estimate_dpi(w, h)
    end
    return dpi
end

function Frame:_light(w, h)
    return Core.light_mode(self.light_setting or "auto",
        w or Screen:getWidth(), h or Screen:getHeight(),
        Device.model)
end

-- Layout scaled from the PW3 portrait panel (1072x1448).
-- Positions use the pixel ratio; font sizes additionally get
-- the DPI factor so physical text size matches on low-DPI
-- panels. Light mode also trims redraws and concurrency.
function Frame:_layout()
    local w, h = Screen:getWidth(), Screen:getHeight()
    local scale = math.min(w / 1072, h / 1448)
    local bar_h = math.floor(96 * scale)
    font_factor = Core.font_factor(self:_dpi(w, h))
    return {
        w = w, h = h, scale = scale,
        bar_h = bar_h, content_h = h - bar_h,
        margin = math.floor(48 * scale),
        light = self:_light(w, h),
    }
end

-- Routine redraws: full refresh is slow on the Basic panel, so
-- light mode uses the UI waveform and only forces a full
-- refresh every tenth redraw to clear ghosting.
function Frame:_dirty(force_full)
    self.dirty_count = (self.dirty_count or 0) + 1
    if force_full or not self:_light()
        or self.dirty_count % 10 == 0 then
        UIManager:setDirty(self, "full")
    else
        UIManager:setDirty(self, "ui")
    end
end

function Frame:_apply_local_data()
    if not self.snapshot then return end
    Core.apply_names(self.snapshot, {})
    Core.apply_labels(self.snapshot, self.labels)
    local prev = Core.previous_snapshot(
        self.history, self.snapshot)
    if prev then
        local diff = Core.diff_snapshots(prev, self.snapshot)
        self.snapshot.diff_summary = Core.diff_summary(diff)
    end
end

-- Save the current snapshot to history (deep copy via JSON so
-- later naming edits do not mutate the stored entry), replacing
-- an entry from the same collection, and refresh the diff.
function Frame:_save_history()
    if not self.snapshot then return end
    local entry = Core.json_decode(
        Core.export_json(self.snapshot))
    if not entry then return end
    entry.diff_summary = nil
    local key = Core.network_key(entry)
    local last = self.history[#self.history]
    if last and last.network_key == key
        and last.generated_at == entry.generated_at then
        table.remove(self.history)
    end
    local prev = Core.add_history(self.history, entry, 50)
    write_file(history_path(), Core.export_json{
        snapshots = self.history })
    if prev then
        local diff = Core.diff_snapshots(prev, self.snapshot)
        self.snapshot.diff_summary = Core.diff_summary(diff)
    end
end

function Frame:refresh_data()
    self:_cancel_scan(true)
    self:_cancel_naming(true)
    self.detail = nil
    self.scan_status = nil
    self.device_page = 1
    local ok, snapshot = pcall(collect_snapshot)
    if ok and snapshot then
        self.snapshot = snapshot
        self:_apply_local_data()
        self.status = nil
    else
        logger.warn("netprobe: collect failed:", snapshot)
        self.status = "取得に失敗した。再読み込みを試してほしい。"
    end
    self:_dirty()
end

function Frame:onTap(ges)
    local L = self:_layout()
    local x, y = ges.pos.x, ges.pos.y
    if y >= L.content_h then
        local idx = math.floor(x / (L.w / #TABS)) + 1
        local tab = TABS[idx]
        if not tab then return true end
        if tab.id == "close" then
            self:_cancel_scan(true)
            self:_cancel_naming(true)
            if self.on_close then self.on_close() end
        else
            self.tab = tab.id
            self.detail = nil
            self:_dirty(true)
        end
        return true
    end
    for _, button in ipairs(self.buttons) do
        if in_rect(x, y, button.rect) then
            button.action()
            return true
        end
    end
    return true
end

function Frame:_header(bb, L)
    local y = math.floor(40 * L.scale)
    draw_text(bb, "NetProbe", L.margin, y,
        math.floor(30 * L.scale), true, DARK_GRAY)
    local line_y = y + math.floor(64 * L.scale)
    bb:paintRect(L.margin, line_y, L.w - 2 * L.margin, 3, BLACK)
    return line_y + math.floor(36 * L.scale)
end

function Frame:_row(bb, L, y, label, value)
    local label_size = math.floor(24 * L.scale)
    local value_size = math.floor(27 * L.scale)
    draw_text(bb, label, L.margin, y, label_size, false, DARK_GRAY)
    local label_w = math.floor(340 * L.scale)
    draw_fit(bb, value or "不明", L.margin + label_w, y
        - math.floor(4 * L.scale),
        L.w - 2 * L.margin - label_w, value_size, false, BLACK)
    return y + math.floor(60 * L.scale)
end

function Frame:_action_button(bb, L, y, label, action, filled, small)
    local rect = {
        x = L.margin, y = y,
        w = small and math.floor((L.w - 2 * L.margin) * 0.42)
            or (L.w - 2 * L.margin),
        h = math.floor((small and 64 or 104) * L.scale),
    }
    draw_button(bb, rect, label, L.scale, filled,
        small and 25 or nil)
    self.buttons[#self.buttons + 1] = { rect = rect, action = action }
    return y + rect.h + math.floor(28 * L.scale)
end

function Frame:_half_buttons(bb, L, y, left_label, left_action,
        right_label, right_action)
    local gap = math.floor(16 * L.scale)
    local w = math.floor((L.w - 2 * L.margin - gap) / 2)
    local h = math.floor(76 * L.scale)
    local left = { x = L.margin, y = y, w = w, h = h }
    local right = { x = L.margin + w + gap, y = y, w = w, h = h }
    draw_button(bb, left, left_label, L.scale, false)
    draw_button(bb, right, right_label, L.scale, false)
    self.buttons[#self.buttons + 1] =
        { rect = left, action = left_action }
    self.buttons[#self.buttons + 1] =
        { rect = right, action = right_action }
    return y + h + math.floor(20 * L.scale)
end

--------------------------------------------------------------------------
-- Standard scan: short TCP connect attempts across the subnet to
-- induce ARP replies, then re-read the ARP table. Explicit action
-- only; private / link-local ranges only (Core.scan_targets).
-- Non-blocking sockets, at most 32 in flight, 0.8 s per attempt,
-- chunked through UIManager:scheduleIn so taps (cancel, tabs,
-- close) keep working between chunks.
--------------------------------------------------------------------------

local SCAN_PORT = 80
local SCAN_IN_FLIGHT = 32
local SCAN_TIMEOUT = 0.8

function Frame:_scan_flag_path()
    return DataStorage:getFullDataDir()
        .. "/settings/netprobe_scan_confirmed"
end

function Frame:request_scan()
    if self.scan then
        self:_cancel_scan(false)
        return
    end
    local snap = self.snapshot
    if not snap then return end
    local targets, info = Core.scan_targets(
        snap.overview.ipv4, snap.overview.prefix)
    if not targets then
        self.scan_status = "標準走査できない: " .. tostring(info)
        self:_dirty()
        return
    end
    local flag = io.open(self:_scan_flag_path(), "rb")
    if flag then
        flag:close()
        self:_start_scan(targets, info)
        return
    end
    UIManager:show(ConfirmBox:new{
        text = "標準走査は、サブネット内の各アドレスへ"
            .. "短いTCP接続を試みてARP応答を集める。\n"
            .. "自分が管理する、または許可を得た"
            .. "ネットワークでのみ実行してほしい。\n"
            .. "対象: " .. info.network .. "/"
            .. tostring(info.prefix) .. "（"
            .. tostring(#targets) .. "件）",
        ok_text = "走査する",
        cancel_text = "やめる",
        ok_callback = function()
            local f = io.open(self:_scan_flag_path(), "wb")
            if f then f:write("confirmed\n") f:close() end
            self:_start_scan(targets, info)
        end,
    })
end

function Frame:_start_scan(targets, info)
    local ok, socket = pcall(require, "socket")
    if not ok or not socket or not socket.tcp then
        self.scan_status = "標準走査できない: socket不可"
        self:_dirty()
        return
    end
    self.scan = {
        targets = targets, info = info, index = 1,
        pending = {}, socket = socket, last_paint = 0,
    }
    self.scan_status = string.format(
        "標準走査中 0/%d（%s/%d%s）", #targets,
        info.network, info.prefix,
        info.limited and "、広いため/24に限定" or "")
    self:_dirty()
    UIManager:scheduleIn(0.1, function() self:_scan_step() end)
end

function Frame:_cancel_scan(silent)
    if not self.scan then return end
    for _, entry in ipairs(self.scan.pending) do
        pcall(function() entry.sock:close() end)
    end
    self.scan = nil
    if not silent then
        self.scan_status = "標準走査を中止した。"
            .. "機器一覧は中止時点のARPのままである。"
        self:_dirty()
    end
end

function Frame:_scan_step()
    local scan = self.scan
    if not scan then return end
    local ok, err = pcall(function()
        local socket = scan.socket
        local now = socket.gettime and socket.gettime()
            or os.time()
        local in_flight = self:_light()
            and 12 or SCAN_IN_FLIGHT
        while #scan.pending < in_flight
                and scan.index <= #scan.targets do
            local ip = scan.targets[scan.index]
            scan.index = scan.index + 1
            local tcp = socket.tcp()
            if tcp then
                tcp:settimeout(0)
                local connected, cerr = tcp:connect(ip, SCAN_PORT)
                if connected then
                    tcp:close()
                elseif cerr == "timeout"
                        or cerr == "Operation already in progress" then
                    scan.pending[#scan.pending + 1] = {
                        sock = tcp,
                        deadline = now + SCAN_TIMEOUT,
                    }
                else
                    -- Refused etc.: the host answered ARP, which
                    -- is all this scan needs.
                    tcp:close()
                end
            end
        end
        if #scan.pending > 0 then
            local socks, by_sock = {}, {}
            for _, entry in ipairs(scan.pending) do
                socks[#socks + 1] = entry.sock
                by_sock[entry.sock] = entry
            end
            local _, writable = socket.select(nil, socks,
                self:_light() and 0.1 or 0.2)
            local done = {}
            if writable then
                for _, sock in ipairs(writable) do
                    done[sock] = true
                end
            end
            now = socket.gettime and socket.gettime() or os.time()
            local kept = {}
            for _, entry in ipairs(scan.pending) do
                if done[entry.sock] or now >= entry.deadline then
                    pcall(function() entry.sock:close() end)
                else
                    kept[#kept + 1] = entry
                end
            end
            scan.pending = kept
        end
    end)
    if not ok then
        logger.warn("netprobe scan failed:", err)
        self:_cancel_scan(true)
        self.scan_status = "標準走査に失敗した: " .. tostring(err)
        self:_dirty()
        return
    end
    if scan.index > #scan.targets and #scan.pending == 0 then
        self:_finish_scan()
        return
    end
    local socket = scan.socket
    local now = socket.gettime and socket.gettime() or os.time()
    if now - scan.last_paint >= (self:_light() and 2 or 1) then
        scan.last_paint = now
        self.scan_status = string.format(
            "標準走査中 %d/%d（%s/%d%s）",
            math.min(scan.index - 1, #scan.targets),
            #scan.targets, scan.info.network,
            scan.info.prefix,
            scan.info.limited and "、広いため/24に限定" or "")
        self:_dirty()
    end
    UIManager:scheduleIn(self:_light() and 0.15 or 0.05,
        function() self:_scan_step() end)
end

function Frame:_finish_scan()
    local scan = self.scan
    self.scan = nil
    local added = 0
    if self.snapshot then
        added = Core.merge_arp(self.snapshot,
            read_file("/proc/net/arp"), "standard_scan")
        self.snapshot.scan = {
            profile = "標準",
            network = scan.info.network .. "/"
                .. tostring(scan.info.prefix),
            targets = #scan.targets,
            limited_to_24 = scan.info.limited or nil,
            finished_at = os.date("%Y-%m-%d %H:%M:%S"),
        }
        self.snapshot.note =
            "機器一覧は観測できた範囲（ARP＋標準走査）であり、"
            .. "完全な一覧ではない。スリープ中の機器、"
            .. "クライアント分離や別VLANの機器は"
            .. "現れない場合がある。"
    end
    self:_apply_local_data()
    self:_save_history()
    self.device_page = 1
    self.scan_status = string.format(
        "標準走査が終わった。観測 %d 件（新規 %d 件）。",
        self.snapshot and #self.snapshot.devices or 0, added)
    self:_dirty()
end

--------------------------------------------------------------------------
-- Naming discovery (explicit action only): DNS PTR reverse
-- lookup, NetBIOS node status, mDNS and SSDP queries, in that
-- order, each with a short collection window. Names keep their
-- source; devices that answer nothing stay "名前不明".
-- DHCP lease data cannot be read from this client (SPEC 2/8),
-- so it is never inferred from naming results.
--------------------------------------------------------------------------

local NAMING_PHASES = {
    { id = "ptr", label = "逆引き", seconds = 1.5 },
    { id = "netbios", label = "NetBIOS", seconds = 1.5 },
    { id = "mdns", label = "mDNS", seconds = 2.0 },
    { id = "ssdp", label = "SSDP", seconds = 2.5 },
}

function Frame:request_naming()
    if self.naming then
        self:_cancel_naming(false)
        return
    end
    if not self.snapshot then return end
    local ok, socket = pcall(require, "socket")
    if not ok or not socket or not socket.udp then
        self.scan_status = "名前調査できない: socket不可"
        self:_dirty()
        return
    end
    self.naming = {
        socket = socket, phase = 0, observations = {},
        ssdp_locations = {}, by_id = {},
    }
    self:_naming_next_phase()
end

function Frame:_cancel_naming(silent)
    if not self.naming then return end
    if self.naming.udp then
        pcall(function() self.naming.udp:close() end)
    end
    self.naming = nil
    if not silent then
        self.scan_status = "名前調査を中止した。"
        self:_dirty()
    end
end

function Frame:_naming_send(udp, data, ip, port)
    pcall(function() udp:sendto(data, ip, port) end)
end

function Frame:_naming_next_phase()
    local naming = self.naming
    if not naming then return end
    if naming.udp then
        pcall(function() naming.udp:close() end)
        naming.udp = nil
    end
    naming.phase = naming.phase + 1
    local phase = NAMING_PHASES[naming.phase]
    if not phase then
        self:_naming_fetch_ssdp_names()
        return
    end
    local socket = naming.socket
    local udp = socket.udp()
    if not udp then
        self:_cancel_naming(true)
        self.scan_status = "名前調査できない: UDP不可"
        self:_dirty()
        return
    end
    udp:settimeout(0)
    pcall(function() udp:setsockname("*", 0) end)
    pcall(function() udp:setoption("broadcast", true) end)
    naming.udp = udp
    naming.by_id = {}
    local snap = self.snapshot
    if phase.id == "ptr" then
        local dns = snap.overview.dns
            and snap.overview.dns[1]
        if dns then
            for i, d in ipairs(snap.devices) do
                naming.by_id[i] = d.ip
                self:_naming_send(udp, Core.build_dns_query(
                    i, Core.ptr_qname(d.ip), 12,
                    { recursion = true }), dns, 53)
            end
        end
    elseif phase.id == "netbios" then
        for i, d in ipairs(snap.devices) do
            naming.by_id[i] = d.ip
            self:_naming_send(udp,
                Core.build_netbios_query(i), d.ip, 137)
        end
    elseif phase.id == "mdns" then
        local services = self:_light()
            and { "_services._dns-sd._udp", "_http._tcp" }
            or { "_services._dns-sd._udp",
                "_http._tcp", "_smb._tcp", "_ipp._tcp",
                "_airplay._tcp", "_googlecast._tcp" }
        for _, svc in ipairs(services) do
            self:_naming_send(udp, Core.build_dns_query(
                0, svc .. ".local", 12,
                { unicast_response = true }),
                "224.0.0.251", 5353)
        end
    elseif phase.id == "ssdp" then
        self:_naming_send(udp, Core.build_ssdp_search(),
            "239.255.255.250", 1900)
    end
    local now = socket.gettime and socket.gettime() or os.time()
    naming.deadline = now + phase.seconds
    self.scan_status = string.format(
        "名前調査中: %s（%d/%d）…", phase.label,
        naming.phase, #NAMING_PHASES)
    self:_dirty()
    UIManager:scheduleIn(0.1,
        function() self:_naming_step() end)
end

function Frame:_naming_step()
    local naming = self.naming
    if not naming then return end
    local phase = NAMING_PHASES[naming.phase]
    local socket = naming.socket
    local ok, err = pcall(function()
        while true do
            local data, from_ip = naming.udp:receivefrom()
            if not data then break end
            if phase.id == "ptr" then
                local msg = Core.parse_dns_message(data)
                local host = Core.ptr_hostname(data)
                local ip = msg and naming.by_id[msg.id]
                if host and ip then
                    naming.observations[
                        #naming.observations + 1] = {
                        ip = ip, hostname = host,
                        source = "ptr", services = {} }
                end
            elseif phase.id == "netbios" then
                local name =
                    Core.parse_netbios_response(data)
                if name and from_ip then
                    naming.observations[
                        #naming.observations + 1] = {
                        ip = from_ip, hostname = name,
                        source = "netbios", services = {} }
                end
            elseif phase.id == "mdns" then
                for _, obs in ipairs(
                        Core.mdns_observations(data)) do
                    naming.observations[
                        #naming.observations + 1] = obs
                end
            elseif phase.id == "ssdp" then
                local obs = Core.parse_ssdp_response(
                    data, from_ip)
                if obs then
                    naming.observations[
                        #naming.observations + 1] = obs
                    if obs.location then
                        naming.ssdp_locations[from_ip] =
                            obs.location
                    end
                end
            end
        end
    end)
    if not ok then
        logger.warn("netprobe naming failed:", err)
    end
    local now = socket.gettime and socket.gettime() or os.time()
    if now >= naming.deadline then
        self:_naming_next_phase()
        return
    end
    UIManager:scheduleIn(self:_light() and 0.3 or 0.15,
        function() self:_naming_step() end)
end

-- SSDP friendlyName lives in the LOCATION description document;
-- fetch at most 8, one per scheduled step, short timeout.
function Frame:_naming_fetch_ssdp_names()
    local naming = self.naming
    if not naming then return end
    naming.ssdp_queue = naming.ssdp_queue or (function()
        local queue = {}
        for ip, url in pairs(naming.ssdp_locations) do
            queue[#queue + 1] = { ip = ip, url = url }
            if #queue >= (self:_light() and 3 or 8) then
                break
            end
        end
        return queue
    end)()
    local item = table.remove(naming.ssdp_queue, 1)
    if not item then
        self:_finish_naming()
        return
    end
    self.scan_status = "名前調査中: SSDP機器名…"
    self:_dirty()
    UIManager:scheduleIn(0.1, function()
        if not self.naming then return end
        local ok, body = pcall(function()
            local http = require("socket.http")
            local ltn12 = require("ltn12")
            if http.TIMEOUT then http.TIMEOUT = 2 end
            local chunks = {}
            local _, code = http.request{
                url = item.url,
                sink = ltn12.sink.table(chunks),
            }
            if code == 200 then
                return table.concat(chunks)
            end
            return nil
        end)
        if ok and body then
            local desc = Core.parse_ssdp_description(body)
            if desc then
                naming.observations[
                    #naming.observations + 1] = {
                    ip = item.ip, hostname = desc.hostname,
                    source = "ssdp",
                    services = { desc.model
                        and ("model: " .. desc.model)
                        or "UPnP" } }
            end
        end
        self:_naming_fetch_ssdp_names()
    end)
end

function Frame:_finish_naming()
    local naming = self.naming
    self.naming = nil
    if naming and naming.udp then
        pcall(function() naming.udp:close() end)
    end
    local named = 0
    if self.snapshot and naming then
        named = Core.apply_names(
            self.snapshot, naming.observations)
        Core.apply_labels(self.snapshot, self.labels)
        self:_save_history()
    end
    local unknown = 0
    if self.snapshot then
        for _, d in ipairs(self.snapshot.devices) do
            if not d.hostname and not d.label then
                unknown = unknown + 1
            end
        end
    end
    self.scan_status = string.format(
        "名前調査が終わった。名前が分かった機器 %d 件、"
        .. "名前不明 %d 件（出典は機器詳細に表示）。",
        named, unknown)
    self:_dirty()
end

--------------------------------------------------------------------------
-- Device detail, label editing, history
--------------------------------------------------------------------------

function Frame:_edit_label(device, field)
    if not device.mac then
        UIManager:show(InfoMessage:new{
            text = "MACが不明な機器にはラベルを付けられない。" })
        return
    end
    local dialog
    dialog = InputDialog:new{
        title = field == "label" and "ラベル" or "メモ",
        input = device[field] or "",
        input_hint = field == "label"
            and "例: 書斎のNAS" or "任意のメモ",
        buttons = { {
            { text = "キャンセル",
              callback = function()
                  UIManager:close(dialog) end },
            { text = "保存",
              callback = function()
                  local text = Core.trim(
                      dialog:getInputText())
                  UIManager:close(dialog)
                  local mac = device.mac:lower()
                  local entry = self.labels[mac] or {}
                  entry[field] = text
                  if entry.label or entry.note then
                      self.labels[mac] = entry
                  else
                      self.labels[mac] = nil
                  end
                  write_file(labels_path(),
                      Core.encode_labels(self.labels))
                  device[field] = text
                  self:_dirty()
              end },
        } },
    }
    UIManager:show(dialog)
    dialog:onShowKeyboard()
end

function Frame:_paint_detail(bb, L)
    local y = self:_header(bb, L)
    local d = self.detail
    local name, source = Core.display_name(d)
    draw_fit(bb, name, L.margin, y, L.w - 2 * L.margin,
        math.floor(40 * L.scale), true, BLACK)
    y = y + math.floor(80 * L.scale)
    y = self:_row(bb, L, y, "IPアドレス", d.ip)
    y = self:_row(bb, L, y, "MACアドレス", d.mac)
    y = self:_row(bb, L, y, "ベンダー推定",
        d.vendor or d.mac_note)
    y = self:_row(bb, L, y, "状態", d.state or d.role)
    if d.names then
        for _, src in ipairs(
                { "mdns", "ptr", "netbios", "ssdp" }) do
            if d.names[src] then
                y = self:_row(bb, L, y,
                    Core.NAME_SOURCES[src], d.names[src])
            end
        end
    end
    if not d.hostname then
        y = self:_row(bb, L, y, "ホスト名",
            "不明（逆引き・mDNS・SSDP・NetBIOSで未取得）")
    end
    if d.services and #d.services > 0 then
        y = self:_row(bb, L, y, "サービス",
            table.concat(d.services, "、"))
    end
    if d.ssdp_server then
        y = self:_row(bb, L, y, "SSDP応答", d.ssdp_server)
    end
    y = self:_row(bb, L, y, "観測方法",
        table.concat(d.methods or {}, "、"))
    y = self:_row(bb, L, y, "初回観測", d.first_seen)
    y = self:_row(bb, L, y, "最終観測", d.last_seen)
    y = self:_row(bb, L, y, "ラベル", d.label)
    y = self:_row(bb, L, y, "メモ", d.note)
    y = y + math.floor(16 * L.scale)
    y = self:_half_buttons(bb, L, y, "ラベル編集", function()
        self:_edit_label(d, "label")
    end, "メモ編集", function()
        self:_edit_label(d, "note")
    end)
    self:_action_button(bb, L, y, "機器一覧へ戻る", function()
        self.detail = nil
        self:_dirty()
    end, false)
end

function Frame:_paint_history(bb, L)
    local y = self:_header(bb, L)
    draw_text(bb, string.format("履歴 %d 件（直近50件まで）",
        #self.history), L.margin, y,
        math.floor(27 * L.scale), true, BLACK)
    y = y + math.floor(64 * L.scale)
    if self.snapshot and self.snapshot.diff_summary then
        draw_text(bb, "前回との差分", L.margin, y,
            math.floor(25 * L.scale), true, BLACK)
        y = y + math.floor(52 * L.scale)
        for _, line in ipairs(self.snapshot.diff_summary) do
            draw_fit(bb, "・" .. line, L.margin, y,
                L.w - 2 * L.margin,
                math.floor(23 * L.scale), false, BLACK)
            y = y + math.floor(44 * L.scale)
            if y > L.content_h - math.floor(320 * L.scale) then
                break
            end
        end
        y = y + math.floor(20 * L.scale)
    else
        draw_text(bb, "前回スナップショットはまだない。",
            L.margin, y, math.floor(23 * L.scale),
            false, DARK_GRAY)
        draw_text(bb, "標準走査か名前調査で履歴に残る。",
            L.margin, y + math.floor(42 * L.scale),
            math.floor(23 * L.scale), false, DARK_GRAY)
        y = y + math.floor(110 * L.scale)
    end
    draw_text(bb, "スナップショット（新しい順）",
        L.margin, y, math.floor(25 * L.scale), true, BLACK)
    y = y + math.floor(56 * L.scale)
    local shown = 0
    for i = #self.history, 1, -1 do
        local h = self.history[i]
        local o = h.overview or {}
        draw_fit(bb, string.format("%s　%s　機器%d件",
            tostring(h.generated_at),
            tostring(o.ssid or "SSID不明"),
            #(h.devices or {})), L.margin, y,
            L.w - 2 * L.margin, math.floor(23 * L.scale),
            false, BLACK)
        y = y + math.floor(46 * L.scale)
        shown = shown + 1
        if shown >= 10
            or y > L.content_h - math.floor(60 * L.scale) then
            break
        end
    end
end

function Frame:_paint_overview(bb, L)
    local y = self:_header(bb, L)
    local snap = self.snapshot
    if not snap then
        draw_centered(bb, self.status or "取得しています…",
            L.w / 2, y + math.floor(80 * L.scale),
            math.floor(32 * L.scale), false, DARK_GRAY)
        return
    end
    local o = snap.overview
    draw_fit(bb, "SSID: " .. (o.ssid
        or (o.ipv4 and "不明（取得不可）" or "Wi-Fi未接続")),
        L.margin, y, L.w - 2 * L.margin,
        math.floor(40 * L.scale), true, BLACK)
    y = y + math.floor(88 * L.scale)
    local state = (o.lipc_state == "CONNECTED"
            or o.wpa_state == "COMPLETED" or o.ssid)
            and "接続中"
        or (o.ipv4 and "接続中（SSID不明）"
            or (o.lipc_state or o.wpa_state or "不明"))
    y = self:_row(bb, L, y, "状態", state)
    y = self:_row(bb, L, y, "インターフェース", o.interface)
    y = self:_row(bb, L, y, "BSSID", o.bssid)
    y = self:_row(bb, L, y, "この端末のIP",
        o.ipv4 and (o.ipv4 .. " /" .. tostring(o.prefix)) or nil)
    y = self:_row(bb, L, y, "MACアドレス", o.mac)
    y = self:_row(bb, L, y, "サブネット", o.subnet)
    y = self:_row(bb, L, y, "ゲートウェイ", o.gateway)
    y = self:_row(bb, L, y, "DNSサーバー",
        #o.dns > 0 and table.concat(o.dns, "、") or nil)
    local freq = o.freq_mhz
        and string.format("%d MHz", o.freq_mhz) or "不明"
    local signal = o.signal_dbm
        and string.format("%d dBm", o.signal_dbm) or "不明"
    if o.signal_lipc then
        signal = signal .. "（" .. o.signal_lipc .. "）"
    end
    y = self:_row(bb, L, y, "周波数", freq)
    y = self:_row(bb, L, y, "信号強度", signal)
    y = self:_row(bb, L, y, "送信ビットレート", o.tx_bitrate)
    y = self:_row(bb, L, y, "暗号方式", o.key_mgmt)
    y = self:_row(bb, L, y, "DHCPサーバー", "不明（取得不可）")
    y = self:_row(bb, L, y, "取得日時", snap.generated_at)
    y = y + math.floor(16 * L.scale)
    self:_action_button(bb, L, y, "再読み込み", function()
        self.status = "取得しています…"
        self.snapshot = nil
        self:_dirty()
        UIManager:scheduleIn(0.3,
            function() self:refresh_data() end)
    end, false, true)
end

function Frame:_paint_devices(bb, L)
    local y = self:_header(bb, L)
    local snap = self.snapshot
    if not snap then
        draw_centered(bb, self.status or "取得しています…",
            L.w / 2, y + math.floor(80 * L.scale),
            math.floor(32 * L.scale), false, DARK_GRAY)
        return
    end
    local per_page = L.light and 5 or 6
    local pages = math.max(1,
        math.ceil(#snap.devices / per_page))
    if self.device_page > pages then
        self.device_page = pages
    end
    if self.device_page < 1 then self.device_page = 1 end
    local title = string.format("観測できた機器 %d 件",
        #snap.devices)
    if pages > 1 then
        title = title .. string.format("（%d/%dページ）",
            self.device_page, pages)
    end
    draw_text(bb, title, L.margin, y,
        math.floor(27 * L.scale), true, BLACK)
    y = y + math.floor(64 * L.scale)
    local row_h = math.floor(94 * L.scale)
    local first = (self.device_page - 1) * per_page + 1
    local last = math.min(#snap.devices, first + per_page - 1)
    for i = first, last do
        local d = snap.devices[i]
        local name, source = Core.display_name(d)
        local line = name .. "　" .. d.ip
        draw_fit(bb, line, L.margin, y,
            L.w - 2 * L.margin, math.floor(30 * L.scale),
            true, BLACK)
        local sub = (d.mac or "MAC不明")
            .. (d.vendor and ("　" .. d.vendor) or "")
            .. (source and ("　出典: "
                .. (Core.NAME_SOURCES[source] or source))
                or "")
            .. (d.state and ("　" .. d.state) or "")
        draw_fit(bb, sub,
            L.margin, y + math.floor(52 * L.scale),
            L.w - 2 * L.margin, math.floor(24 * L.scale),
            false, DARK_GRAY)
        local device = d
        self.buttons[#self.buttons + 1] = {
            rect = { x = L.margin, y = y,
                w = L.w - 2 * L.margin, h = row_h },
            action = function()
                self.detail = device
                self:_dirty()
            end,
        }
        y = y + row_h
        bb:paintRect(L.margin, y - math.floor(14 * L.scale),
            L.w - 2 * L.margin, 1, LIGHT_GRAY)
    end
    y = y + math.floor(12 * L.scale)
    if self.scan_status then
        draw_fit(bb, self.scan_status, L.margin, y,
            L.w - 2 * L.margin, math.floor(22 * L.scale),
            false, DARK_GRAY)
        y = y + math.floor(76 * L.scale)
    else
        draw_text(bb, "ARPで観測できた範囲のみ。行を押すと詳細。",
            L.margin, y, math.floor(22 * L.scale),
            false, DARK_GRAY)
        draw_text(bb, "名前調査は明示操作のときだけ行う。",
            L.margin, y + math.floor(38 * L.scale),
            math.floor(22 * L.scale), false, DARK_GRAY)
        y = y + math.floor(92 * L.scale)
    end
    y = self:_half_buttons(bb, L, y,
        self.scan and "走査を中止" or "標準走査",
        function() self:request_scan() end,
        self.naming and "調査を中止" or "名前を調べる",
        function() self:request_naming() end)
    if pages > 1 then
        y = self:_half_buttons(bb, L, y, "前へ", function()
            if self.device_page > 1 then
                self.device_page = self.device_page - 1
                self:_dirty()
            end
        end, "次へ", function()
            if self.device_page < pages then
                self.device_page = self.device_page + 1
                self:_dirty()
            end
        end)
    end
    self:_action_button(bb, L, y, "再読み込み", function()
        self.status = "取得しています…"
        self.snapshot = nil
        self:_dirty()
        UIManager:scheduleIn(0.3,
            function() self:refresh_data() end)
    end, false, true)
end

function Frame:_paint_export(bb, L)
    local y = self:_header(bb, L)
    draw_fit(bb, "CSV・JSON・Markdownの3形式で保存する。",
        L.margin, y, L.w - 2 * L.margin,
        math.floor(30 * L.scale), false, BLACK)
    y = y + math.floor(64 * L.scale)
    draw_fit(bb, "保存先: koreader/settings/netprobe/",
        L.margin, y, L.w - 2 * L.margin,
        math.floor(28 * L.scale), false, DARK_GRAY)
    y = y + math.floor(96 * L.scale)
    local function do_export()
        return function()
            if not self.snapshot then
                self.status = "先に概要を取得してほしい。"
                self:_dirty()
                return
            end
            local written, dir_or_path =
                export_snapshot(self.snapshot)
            if written then
                self.status = "保存した:\n"
                    .. table.concat(written, "\n")
                    .. "\n保存先: " .. dir_or_path
            else
                self.status = "保存できなかった: "
                    .. tostring(dir_or_path)
            end
            self:_dirty()
        end
    end
    y = self:_action_button(bb, L, y, "エクスポート",
        do_export(), true)
    draw_text(bb, "IP・MAC・SSIDを含み得るため、",
        L.margin, y, math.floor(22 * L.scale), false, DARK_GRAY)
    draw_text(bb, "そのまま外部へ共有しないこと。",
        L.margin, y + math.floor(38 * L.scale),
        math.floor(22 * L.scale), false, DARK_GRAY)
    y = y + math.floor(108 * L.scale)
    if self.status then
        for line in (self.status .. "\n"):gmatch("([^\n]*)\n") do
            draw_fit(bb, line, L.margin, y,
                L.w - 2 * L.margin, math.floor(24 * L.scale),
                false, BLACK)
            y = y + math.floor(42 * L.scale)
        end
    end
end

function Frame:_paint_settings(bb, L)
    local y = self:_header(bb, L)
    y = self:_row(bb, L, y, "バージョン", "v" .. VERSION)
    local setting_label = {
        auto = "自動", on = "ON", off = "OFF",
    }
    y = self:_row(bb, L, y, "軽量モード",
        (setting_label[self.light_setting] or "自動")
        .. (L.light and "（有効）" or "（無効）"))
    y = self:_action_button(bb, L, y, "軽量モード切替",
        function()
            local order = { auto = "on", on = "off",
                off = "auto" }
            self.light_setting =
                order[self.light_setting] or "auto"
            write_file(light_mode_path(),
                self.light_setting .. "\n")
            dimen_cache, dimen_cache_n = {}, 0
            self:_dirty(true)
        end, false, true)
    y = y + math.floor(16 * L.scale)
    y = self:_action_button(bb, L, y, "アップデート確認",
        function()
            if self.plugin then self.plugin:check_update() end
        end, false)
    local notes = {
        "接続中ネットワークの概要と、観測できた",
        "機器の名前・ラベル・履歴・差分を表示し、",
        "CSV・JSON・Markdownで保存する。",
        "DHCPサーバーとリース期限は",
        "この端末では取得できないため「不明」と",
        "表示する。軽量モードは無印Kindle等の",
        "低解像度端末向けで、自動では画面から",
        "判定する。Wi-Fiの",
        "資格情報も読まない。",
    }
    for _, line in ipairs(notes) do
        draw_text(bb, line, L.margin, y,
            math.floor(22 * L.scale), false, DARK_GRAY)
        y = y + math.floor(42 * L.scale)
    end
end

function Frame:_paint_tab_bar(bb, L)
    local y = L.content_h
    bb:paintRect(0, y, L.w, 3, BLACK)
    local tab_w = L.w / #TABS
    for i, tab in ipairs(TABS) do
        local x = math.floor((i - 1) * tab_w)
        if tab.id == self.tab then
            bb:paintRect(x, y + 3, math.floor(tab_w),
                L.bar_h - 3, BLACK)
        end
        local size = math.floor(32 * L.scale)
        local dimen = text_dimen(tab.label, size, true)
        draw_text(bb, tab.label,
            math.floor(x + (tab_w - dimen.w) / 2),
            y + math.floor((L.bar_h - dimen.h) / 2),
            size, true,
            tab.id == self.tab and WHITE or BLACK)
    end
end

function Frame:paintTo(bb, x, y)
    local ok, err = pcall(function()
        local L = self:_layout()
        self.dimen.w, self.dimen.h = L.w, L.h
        self.buttons = {}
        bb:paintRect(0, 0, L.w, L.h, WHITE)
        if self.tab == "devices" and self.detail then
            self:_paint_detail(bb, L)
        elseif self.tab == "devices" then
            self:_paint_devices(bb, L)
        elseif self.tab == "history" then
            self:_paint_history(bb, L)
        elseif self.tab == "export" then
            self:_paint_export(bb, L)
        elseif self.tab == "settings" then
            self:_paint_settings(bb, L)
        else
            self:_paint_overview(bb, L)
        end
        self:_paint_tab_bar(bb, L)
    end)
    if not ok then
        logger.warn("netprobe: paint failed:", err)
        pcall(function()
            local L = self:_layout()
            bb:paintRect(0, 0, L.w, L.h, WHITE)
            draw_centered(bb, "NetProbe: 描画エラー", L.w / 2,
                math.floor(L.h / 2 - 80 * L.scale),
                math.floor(40 * L.scale), true, BLACK)
            draw_fit(bb, tostring(err), L.margin,
                math.floor(L.h / 2), L.w - 2 * L.margin,
                math.floor(26 * L.scale), false, BLACK, L.w / 2)
        end)
    end
end

--------------------------------------------------------------------------
local NetProbe = WidgetContainer:extend{
    name = "netprobe",
    is_doc_only = false,
}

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
-- Plugin
--------------------------------------------------------------------------

function NetProbe:init()
    self.ui.menu:registerToMainMenu(self)
end

function NetProbe:show_frame()
    -- Declare first: a closure inside the initializer would see
    -- the global `frame` (nil), not this local, and closing
    -- would silently do nothing.
    local frame
    frame = Frame:new{
        plugin = self,
        on_close = function()
            UIManager:close(frame)
        end,
    }
    UIManager:show(frame)
end

function NetProbe:addToMainMenu(menu_items)
    menu_items.netprobe = {
        text = _("NetProbe"),
        sorting_hint = "more_tools",
        callback = function() self:show_frame() end,
    }
end

return NetProbe
