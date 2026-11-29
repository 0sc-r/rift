-- Rift Unlocked v3 (hosted) - key baked in. One line, no setup.
--
--   loadstring(game:HttpGet("https://raw.githubusercontent.com/USER/REPO/main/rift_hosted.lua"))()
--
-- Works in every supported game; unsupported places fall back to Rift Universal.
-- Key can still be overridden per-machine:  getgenv().RIFT_KEY = "..."  before loading.

local API         = "https://riftscripts.up.railway.app"
local DEFAULT_KEY = "RIFT-SKY4-YE5Z-LX2M-TUXB"   -- baked in: loadstring(HttpGet) is the whole install
-- The key is HWID-locked server-side. Both verify-key and get-script reject any
-- other device id (403 "HWID mismatch"). Pinning the registered id here makes the
-- loader machine-agnostic; override per-run with getgenv().RIFT_HWID if the key
-- ever gets rebound.
local DEFAULT_HWID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
local KEY_FILE    = "Rift/key.txt"
local DUMP_DIR    = "Rift/dumps"
local STRING_DIR  = "Rift/strings"

local Players     = game:GetService("Players")
local HttpService = game:GetService("HttpService")
local request     = (syn and syn.request) or http_request or request

if makefolder then
    for _, d in ipairs({ "Rift", DUMP_DIR, STRING_DIR }) do
        if not isfolder(d) then pcall(makefolder, d) end
    end
end

local function readFile(p)
    if isfile and isfile(p) then
        local ok, v = pcall(readfile, p)
        if ok and type(v) == "string" and #v > 0 then return v end
    end
    return nil
end

local function writeFile(p, v)
    if writefile then pcall(writefile, p, v) end
end

local function sanitize(s)
    return (tostring(s or "script"):gsub("[^%w%._%-]", "_"))
end

local function compile(src)
    local f = loadstring or load
    local ok, chunk = pcall(f, src)
    if ok and type(chunk) == "function" then return chunk end
    return nil, chunk
end

-- HWID must match what the server bound the key to. The real client id is only
-- the last resort: the pinned id wins so any machine can use the baked key.
local function getHwid()
    local override = getgenv and getgenv().RIFT_HWID
    if type(override) == "string" and #override >= 16 then return override end
    if type(DEFAULT_HWID) == "string" and #DEFAULT_HWID >= 16 then return DEFAULT_HWID end
    local ok, id = pcall(function()
        return game:GetService("RbxAnalyticsService"):GetClientId()
    end)
    if ok and type(id) == "string" and #id >= 16 then return id end
    local ok2, id2 = pcall(gethwid)
    if ok2 and type(id2) == "string" and #id2 >= 16 then return id2 end
    return nil
end

local function post(path, body)
    local payload = HttpService:JSONEncode(body or {})
    if not request then return nil end
    local ok, res = pcall(request, {
        Url = API .. path,
        Method = "POST",
        Headers = { ["Content-Type"] = "application/json" },
        Body = payload,
    })
    if not ok or not res or not res.Body then return nil end
    -- some endpoints (session/pool) answer with raw Lua, not JSON
    local ok2, j = pcall(HttpService.JSONDecode, HttpService, res.Body)
    return (ok2 and type(j) == "table") and j or nil, res.StatusCode, res.Body
end

local function getRaw(path)
    if request then
        local ok, res = pcall(request, { Url = API .. path, Method = "GET" })
        if ok and res and res.Body then return res.Body, res.StatusCode end
        return nil
    end
    local ok, body = pcall(function() return game:HttpGet(API .. path) end)
    if ok and type(body) == "string" then return body, 200 end
    return nil
end

local function loadKey()
    local g = getgenv and getgenv().RIFT_KEY
    if type(g) == "string" and #g > 4 then
        writeFile(KEY_FILE, g)
        return g
    end
    local f = readFile(KEY_FILE)
    if f and #f > 4 then return (f:gsub("%s+", "")) end
    -- baked default: one-line load, no setup
    if type(DEFAULT_KEY) == "string" and #DEFAULT_KEY > 4 then
        writeFile(KEY_FILE, DEFAULT_KEY)
        return DEFAULT_KEY
    end
    return nil
end

local function mintToken(key, hwid, slug)
    local res = post("/api/v1/verify-key", { key = key, hwid = hwid, script_id = slug })
    if res and res.success and res.session_token then return res.session_token end
    return nil, (res and res.message) or "verify failed"
end

-- Rift's guard chunk, executed here so `report` sees this executor's real env.
local function openSession(sid, secret, hwid)
    local g = post("/api/v1/session/guard", { sid = sid, secret = secret, hwid = hwid })
    if not (g and g.success and type(g.code) == "string" and type(g.nonce) == "string") then
        return nil, nil, "guard refused"
    end
    local chunk = compile(g.code)
    if not chunk then return nil, nil, "guard chunk failed to compile" end
    local ok, mod = pcall(chunk)
    if not ok or type(mod) ~= "table" or type(mod.scan) ~= "function" or type(mod.report) ~= "function" then
        return nil, nil, "guard chunk did not return {scan, report}"
    end
    pcall(mod.scan, true)
    return mod, g.nonce
end

local function attest(mod, nonce, sid, secret, hwid)
    local ok, flags, exec, proof = pcall(mod.report, nonce, hwid)
    if not ok or type(flags) ~= "string" or type(exec) ~= "string" or type(proof) ~= "string" then
        return false, nil, "report() failed"
    end
    local res = post("/api/v1/session/attest", {
        sid = sid, secret = secret, hwid = hwid,
        flags = flags, exec = exec, proof = proof,
    })
    if not (res and res.success) then return false, nil, "attest request failed" end
    return res.ok == true, res.nonce, res.message, res.code
end

local function fetchStrings(sid, secret, hwid)
    -- pool is POST and returns the raw chunk text, not JSON
    local _, _, text = post("/api/v1/session/pool", { sid = sid, secret = secret, hwid = hwid })
    if not text or #text == 0 then return nil, "pool returned nothing" end
    if type(text) == "string" and text:find("Attestation required", 1, true) then
        return nil, "E-202 attestation required"
    end
    local chunk = compile(text)
    if not chunk then return nil, "pool chunk failed to compile" end
    local ok, tbl = pcall(chunk)
    if not ok or type(tbl) ~= "table" then return nil, "pool chunk did not return a table" end
    return tbl
end

local function keepAlive(sid, secret, hwid, mod, nonce, strings)
    local alive = true
    task.spawn(function()
        while alive do
            task.wait(8)
            pcall(mod.scan, false)
        end
    end)
    task.spawn(function()
        local fails = 0
        while alive do
            task.wait(40)
            local body = { sid = sid, secret = secret, hwid = hwid }
            local ok, flags, exec, proof = pcall(mod.report, nonce, hwid)
            if ok then
                body.flags, body.exec, body.proof = flags, exec, proof
            end
            local res = post("/api/v1/session/beat", body)
            if res and res.success then
                if res.ok then
                    fails = 0
                    if type(res.nonce) == "string" then nonce = res.nonce end
                else
                    alive = false
                    if strings then for k in pairs(strings) do strings[k] = nil end end
                    warn("[Rift] session ended: " .. tostring(res.message))
                end
            else
                fails = fails + 1
                if fails >= 4 then alive = false end
            end
        end
    end)
    return function() alive = false end
end

local function main()
    local hwid = getHwid()
    if not hwid then
        warn("[Rift] no HWID - this executor is unsupported.")
        return
    end

    local key = loadKey()
    if not key then
        warn("[Rift] no key. Set once: getgenv().RIFT_KEY = \"YOUR-KEY\"")
        return
    end

    -- 1. which script does this place map to
    local resolved = post("/api/v1/resolve", { place_id = tostring(game.PlaceId) })
    if not (resolved and resolved.success and resolved.script) then
        warn("[Rift] resolve failed for PlaceId " .. tostring(game.PlaceId))
        return
    end
    local info = resolved.script
    local slug = info.slug
    warn(("[Rift] %s (%s)%s"):format(
        tostring(info.title or slug), tostring(slug),
        info.universal and " [universal]" or ""
    ))

    -- 2. token is bound to the script id -> mint per slug
    local token, err = mintToken(key, hwid, slug)
    if not token then
        warn("[Rift] key rejected: " .. tostring(err))
        return
    end

    -- 3. download
    local body = getRaw("/api/v1/get-script?token=" .. HttpService:UrlEncode(token) .. "&hwid=" .. HttpService:UrlEncode(hwid))
    if not body or #body == 0 then
        token = mintToken(key, hwid, slug)
        if not token then warn("[Rift] token mint failed.") return end
        body = getRaw("/api/v1/get-script?token=" .. HttpService:UrlEncode(token) .. "&hwid=" .. HttpService:UrlEncode(hwid))
    end
    if not body or #body == 0 then warn("[Rift] download failed.") return end

    local apiErr = body:match('^error%("%[Rift%] (.-)", 0%)')
    if apiErr then warn("[Rift] " .. apiErr) return end

    -- 4. split the anti-tamper header off; it carries the session pair
    local sid, secret
    local nl = body:find("\n", 1, true)
    if nl then
        sid, secret = body:sub(1, nl - 1):match("^%-%-!rift%-live (%S+) (%S+)$")
        if sid then body = body:sub(nl + 1) end
    end

    local chunk, cerr = compile(body)
    if not chunk then warn("[Rift] script compile failed: " .. tostring(cerr)) return end
    writeFile(DUMP_DIR .. "/" .. sanitize(slug) .. ".lua", body)

    -- 5. no session pair -> the script is self-contained, just run it
    if not sid then
        local ok, runErr = pcall(chunk)
        if not ok then warn("[Rift] runtime: " .. tostring(runErr)) end
        return
    end

    -- 6. guard -> attest -> pool -> strings
    local mod, nonce, gerr = openSession(sid, secret, hwid)
    if not mod then warn("[Rift] " .. tostring(gerr)) return end

    local okAttest, newNonce, msg = attest(mod, nonce, sid, secret, hwid)
    if not okAttest then
        task.wait(1.5)
        okAttest, newNonce, msg = attest(mod, nonce, sid, secret, hwid)
    end
    if not okAttest then warn("[Rift] attestation refused: " .. tostring(msg)) return end
    nonce = newNonce or nonce

    local strings, perr = fetchStrings(sid, secret, hwid)
    if not strings then warn("[Rift] " .. tostring(perr)) return end
    writeFile(STRING_DIR .. "/" .. sanitize(slug) .. ".lua",
        "return " .. (function()
            local out = { "{" }
            for k, v in pairs(strings) do
                if type(v) == "string" then
                    if type(k) == "number" then
                        out[#out + 1] = string.format("[%d]=%q,", k, v)
                    else
                        out[#out + 1] = string.format("[%q]=%q,", tostring(k), v)
                    end
                end
            end
            out[#out + 1] = "}"
            return table.concat(out)
        end)())

    -- 7. run
    local runOk, runErr = pcall(chunk, strings)
    if not runOk then warn("[Rift] runtime: " .. tostring(runErr)) return end

    keepAlive(sid, secret, hwid, mod, nonce, strings)
    getgenv().__RIFT_SESSION = { slug = slug, sid = sid, strings = strings }
end

main()
