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
-- Drawing helpers
--------------------------------------------------------------------------

local function draw_text(bb, text, x, y, size, bold, color)
    local face = Font:getFace(bold and "tfont" or "cfont", size)
    local w = TextWidget:new{
        text = text, face = face, fgcolor = color or BLACK,
    }
    local dimen = w:getSize()
    w:paintTo(bb, x, y)
    if w.free then w:free() end
    return dimen
end

local function text_dimen(text, size, bold)
    local face = Font:getFace(bold and "tfont" or "cfont", size)
    local w = TextWidget:new{ text = text, face = face }
    local dimen = w:getSize()
    if w.free then w:free() end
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

-- Layout scaled from the PW3 portrait panel (1072x1448).
function Frame:_layout()
    local w, h = Screen:getWidth(), Screen:getHeight()
    local scale = math.min(w / 1072, h / 1448)
    local bar_h = math.floor(96 * scale)
    return {
        w = w, h = h, scale = scale,
        bar_h = bar_h, content_h = h - bar_h,
        margin = math.floor(48 * scale),
    }
end

function Frame:refresh_data()
    self:_cancel_scan(true)
    self.scan_status = nil
    self.device_page = 1
    local ok, snapshot = pcall(collect_snapshot)
    if ok and snapshot then
        self.snapshot = snapshot
        self.status = nil
    else
        logger.warn("netprobe: collect failed:", snapshot)
        self.status = "取得に失敗した。再読み込みを試してほしい。"
    end
    UIManager:setDirty(self, "full")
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
            if self.on_close then self.on_close() end
        else
            self.tab = tab.id
            UIManager:setDirty(self, "full")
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
        UIManager:setDirty(self, "full")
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
        UIManager:setDirty(self, "full")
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
    UIManager:setDirty(self, "full")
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
        UIManager:setDirty(self, "full")
    end
end

function Frame:_scan_step()
    local scan = self.scan
    if not scan then return end
    local ok, err = pcall(function()
        local socket = scan.socket
        local now = socket.gettime and socket.gettime()
            or os.time()
        while #scan.pending < SCAN_IN_FLIGHT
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
            local _, writable = socket.select(nil, socks, 0.2)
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
        UIManager:setDirty(self, "full")
        return
    end
    if scan.index > #scan.targets and #scan.pending == 0 then
        self:_finish_scan()
        return
    end
    local socket = scan.socket
    local now = socket.gettime and socket.gettime() or os.time()
    if now - scan.last_paint >= 1 then
        scan.last_paint = now
        self.scan_status = string.format(
            "標準走査中 %d/%d（%s/%d%s）",
            math.min(scan.index - 1, #scan.targets),
            #scan.targets, scan.info.network,
            scan.info.prefix,
            scan.info.limited and "、広いため/24に限定" or "")
        UIManager:setDirty(self, "full")
    end
    UIManager:scheduleIn(0.05, function() self:_scan_step() end)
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
    self.device_page = 1
    self.scan_status = string.format(
        "標準走査が終わった。観測 %d 件（新規 %d 件）。",
        self.snapshot and #self.snapshot.devices or 0, added)
    UIManager:setDirty(self, "full")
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
    draw_fit(bb, "SSID: " .. (o.ssid or "Wi-Fi未接続"),
        L.margin, y, L.w - 2 * L.margin,
        math.floor(40 * L.scale), true, BLACK)
    y = y + math.floor(88 * L.scale)
    local state = o.lipc_state == "CONNECTED" and "接続中"
        or (o.wpa_state == "COMPLETED" and "接続中"
            or (o.lipc_state or o.wpa_state or "不明"))
    y = self:_row(bb, L, y, "状態", state)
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
        UIManager:setDirty(self, "full")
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
    local per_page = 8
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
        local line = d.ip
            .. (d.role and ("　" .. d.role) or "")
        draw_fit(bb, line, L.margin, y,
            L.w - 2 * L.margin, math.floor(30 * L.scale),
            true, BLACK)
        draw_fit(bb, d.mac or "MAC不明",
            L.margin, y + math.floor(52 * L.scale),
            L.w - 2 * L.margin, math.floor(24 * L.scale),
            false, DARK_GRAY)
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
        draw_text(bb, "ARPで観測できた範囲のみ。標準走査で",
            L.margin, y, math.floor(22 * L.scale),
            false, DARK_GRAY)
        draw_text(bb, "サブネット内へ接続を試みて集め直せる。",
            L.margin, y + math.floor(38 * L.scale),
            math.floor(22 * L.scale), false, DARK_GRAY)
        y = y + math.floor(92 * L.scale)
    end
    y = self:_action_button(bb, L, y,
        self.scan and "標準走査を中止" or "標準走査",
        function() self:request_scan() end, not self.scan)
    if pages > 1 then
        y = self:_half_buttons(bb, L, y, "前へ", function()
            if self.device_page > 1 then
                self.device_page = self.device_page - 1
                UIManager:setDirty(self, "full")
            end
        end, "次へ", function()
            if self.device_page < pages then
                self.device_page = self.device_page + 1
                UIManager:setDirty(self, "full")
            end
        end)
    end
    self:_action_button(bb, L, y, "再読み込み", function()
        self.status = "取得しています…"
        self.snapshot = nil
        UIManager:setDirty(self, "full")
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
                UIManager:setDirty(self, "full")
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
            UIManager:setDirty(self, "full")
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
    y = y + math.floor(16 * L.scale)
    y = self:_action_button(bb, L, y, "アップデート確認",
        function()
            if self.plugin then self.plugin:check_update() end
        end, false)
    local notes = {
        "接続中ネットワークの概要と、観測できた",
        "機器の一覧を表示し、CSV・JSON・Markdownで",
        "保存する。DHCPサーバーとリース期限は",
        "この端末では取得できないため「不明」と",
        "表示する。設定変更は行わず、Wi-Fiの",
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
        if self.tab == "devices" then
            self:_paint_devices(bb, L)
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
