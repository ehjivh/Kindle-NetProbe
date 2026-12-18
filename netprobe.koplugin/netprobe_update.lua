--[[--
Kindle NetProbe self-update logic (pure, host-testable).

Updates come from GitHub Releases of the public repository
ehjivh/Kindle-NetProbe. The release asset must be named
netprobe.koplugin.zip and contain the netprobe.koplugin folder.
No credentials are involved: the repository is public, and the
download is verified by checking the extracted _meta.lua version
is newer before anything is swapped (see main.lua).
--]]--

local Update = {}

Update.REPO = "ehjivh/Kindle-NetProbe"
Update.ASSET = "netprobe.koplugin.zip"

function Update.compare_versions(a, b)
    local function parts(v)
        local out = {}
        for n in tostring(v):gsub("^v", ""):gmatch("%d+") do
            out[#out + 1] = tonumber(n)
        end
        return out
    end
    local pa, pb = parts(a), parts(b)
    for i = 1, math.max(#pa, #pb) do
        local x, y = pa[i] or 0, pb[i] or 0
        if x ~= y then
            return x > y and 1 or -1
        end
    end
    return 0
end

-- Extract tag and download URL from a GitHub releases/latest JSON
-- body without a JSON parser. Prefers the netprobe.koplugin.zip
-- asset; falls back to the source zipball, whose top folder is
-- then searched for netprobe.koplugin by the caller.
function Update.parse_release(json)
    if type(json) ~= "string" then
        return nil
    end
    local tag = json:match('"tag_name"%s*:%s*"([^"]+)"')
    if not tag then
        return nil
    end
    local url
    for name, u in json:gmatch(
        '"name"%s*:%s*"([^"]+)"[^}]-"browser_download_url"%s*:%s*"([^"]+)"') do
        if name == Update.ASSET then
            url = u
            break
        end
    end
    if not url then
        url = json:match('"zipball_url"%s*:%s*"([^"]+)"')
    end
    if not url then
        return nil
    end
    return { tag = tag, url = url }
end

-- Version string from an extracted _meta.lua, or nil.
function Update.meta_version(meta_text)
    if type(meta_text) ~= "string" then
        return nil
    end
    return meta_text:match('version%s*=%s*"([^"]+)"')
end

return Update
