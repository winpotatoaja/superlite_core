local fs = require "nixio.fs"
local sys = require "luci.sys"
local json = require "luci.jsonc"

if fs.stat("/etc/config/passwall-ssh-slowdns", "type") == "reg" and
   fs.stat("/usr/share/passwall-ssh/migrate-config.sh", "type") == "reg" then
    sys.call("sh /usr/share/passwall-ssh/migrate-config.sh >/dev/null 2>&1")
end

m = Map("passwall-ssh")

if not m.uci:get("passwall-ssh", "main") then
    m.uci:section("passwall-ssh", "sshtls", "main", {
        enabled = "0",
        hostkey_pin = "0",
        allow_insecure = "0",
		udp_allow_insecure = "0",
        dns_proto = "UDP",
        dns_ip = "1.1.1.1",
        debug_log = "0"
    })
    m.uci:save("passwall-ssh")
    m.uci:commit("passwall-ssh")
end

local active_profile_id = m.uci:get("passwall-ssh", "main", "selected_profile") or ""
local active_profile = "No Profile"
local active_mode = "ssh"
local profile_types = {}
local profile_names = {}

m.uci:foreach("passwall-ssh", "profile", function(p)
    local id = p['.name']
    if id then
        local ptype = p.type
        if ptype ~= "slowdns" and ptype ~= "udpcustom" then
            ptype = "ssh"
        end
        local alias = (p.alias and p.alias ~= "") and p.alias or id
        profile_types[id] = ptype
        profile_names[id] = alias
    end
end)

if active_profile_id ~= "" and profile_names[active_profile_id] then
    active_profile = profile_names[active_profile_id]
    active_mode = profile_types[active_profile_id] or "ssh"
end

local initial_service_state = fs.readfile("/tmp/etc/passwall-ssh.state") or ""
initial_service_state = string.upper(initial_service_state:gsub("%s+", ""))
if initial_service_state == "" then initial_service_state = "STOPPED" end
local initial_service_active = (
    initial_service_state == "STARTING" or
    initial_service_state == "RUNNING" or
    initial_service_state == "CONNECTED" or
    initial_service_state == "STOPPING"
)

m.on_after_save = function(self)
    if luci.http.formvalue("custom_save_apply") ~= "1" then
        return
    end

    local selected_id = self.uci:get("passwall-ssh", "main", "selected_profile") or ""
    local selected_mode = "ssh"
    if selected_id ~= "" then
        local t = self.uci:get("passwall-ssh", selected_id, "type")
        if t == "slowdns" or t == "udpcustom" then
            selected_mode = t
        end
    end

    if self.uci:get("passwall-ssh", "main", "transport_mode") ~= selected_mode then
        self.uci:set("passwall-ssh", "main", "transport_mode", selected_mode)
    end

    local ok_main, err_main = self.uci:commit("passwall-ssh")
    if not ok_main then
        sys.call("logger -t passwall-ssh 'Failed to commit passwall-ssh'")
        m.errmessage = "Failed to save Passwall-SSH configuration: " .. tostring(err_main or "unknown error")
        return
    end

    local mode_enabled = self.uci:get("passwall-ssh", "main", "enabled") or "0"
    sys.call("mkdir -p /tmp/etc")
    if mode_enabled == "1" then
        sys.call("echo STARTING > /tmp/etc/passwall-ssh.state")
    else
        sys.call("echo STOPPING > /tmp/etc/passwall-ssh.state")
    end
    sys.call("/etc/init.d/passwall-ssh enable >/dev/null 2>&1")
    sys.call("/etc/init.d/passwall-ssh restart >/dev/null 2>&1 &")

    local active_tab = luci.http.formvalue("active_tab_selection") or "main"
    local allowed_tabs = { main = true, config = true, update = true, log = true }
    if selected_mode == "ssh" then
        allowed_tabs.dns = true
    end
    if not allowed_tabs[active_tab] then
        active_tab = "main"
    end

    local page_url = luci.dispatcher.build_url("admin", "services", "passwall-ssh")
    luci.http.redirect(page_url .. "#tab=" .. active_tab)
end

local function html_escape(value)
    value = tostring(value or "")
    value = value:gsub("&", "&amp;")
    value = value:gsub("<", "&lt;")
    value = value:gsub(">", "&gt;")
    value = value:gsub('"', "&quot;")
    value = value:gsub("'", "&#39;")
    return value
end

local function mode_display_name(mode)
    if mode == "slowdns" then return "SlowDNS" end
    if mode == "udpcustom" then return "UDP Custom" end
    return "SSH HTTP / TLS"
end

local function get_initial_local_ip()
    local route_out = sys.exec([[ip route 2>/dev/null | awk '/^default/ {
        src=""; dev="";
        for(i=1;i<=NF;i++) {
            if($i=="src") src=$(i+1);
            if($i=="dev") dev=$(i+1);
        }
        if(dev!="tun0" && (src!="" || dev!="")) { print src "|" dev; found=1; exit }
        if(!fallback && (src!="" || dev!="")) fallback=src "|" dev;
    }
    END { if(!found && fallback!="") print fallback }']]) or ""
    route_out = route_out:gsub("[\r\n]+", "")
    local src_ip, dev = route_out:match("^([^|]*)|([^|]*)$")
    src_ip = (src_ip or ""):gsub("%s+", "")
    dev = (dev or ""):gsub("%s+", "")

    if src_ip == "" and dev ~= "" and dev:match("^[%w%.%-_]+$") then
        src_ip = (sys.exec("ip -4 addr show dev '" .. dev .. "' 2>/dev/null | awk '/inet / {split($2,a,\"/\"); print a[1]; exit}'") or ""):gsub("%s+", "")
    end

    if src_ip ~= "" and dev ~= "" then
        return src_ip .. " (" .. dev .. ")"
    elseif src_ip ~= "" then
        return src_ip
    elseif dev ~= "" then
        return dev
    else
        return "Offline"
    end
end

local initial_local_ip = get_initial_local_ip()
local profile_types_json = (next(profile_types) ~= nil) and json.stringify(profile_types) or "{}"

-- ==========================================
--       TOP STATUS PANEL & CUSTOM TABS
-- ==========================================
local top_sec = m:section(SimpleSection)
local header_ui = top_sec:option(DummyValue, "_header")
header_ui.rawhtml = true
header_ui.cfgvalue = function()
    return [=[
    <style>
    .cbi-section-table { width: 100%; border-collapse: collapse; margin-top: 10px; background: transparent; border-radius: 4px; overflow: hidden; }
    .cbi-section-table th, .cbi-section-table td { padding: 12px; text-align: left; border-bottom: 1px solid rgba(128, 128, 128, 0.2); color: inherit; }
    .cbi-section-table th { background: rgba(128, 128, 128, 0.1); color: inherit; font-size: 13px; font-weight: bold; }
    .cbi-section-table tr:hover { background: rgba(128, 128, 128, 0.05); }

    .full-width-container { display: block; width: 100%; max-width: 100%; box-sizing: border-box; clear: both; margin-bottom: 0px; color: inherit; }

    .pw-panel { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 15px; background: transparent; padding: 15px; border-radius: 4px; border: 1px solid rgba(128, 128, 128, 0.2); width: 100%; box-sizing: border-box; }
    @media screen and (max-width: 768px) { .pw-panel { grid-template-columns: repeat(2, 1fr); gap: 10px; padding: 10px; } }
    @media screen and (max-width: 480px) { .pw-panel { grid-template-columns: 1fr; } }

    .pw-box { display: flex; align-items: center; background: rgba(128, 128, 128, 0.05); padding: 15px; border-radius: 4px; border: 1px solid rgba(128, 128, 128, 0.2); transition: 0.2s; min-width: 0; }
    .pw-icon { width: 35px; height: 35px; min-width: 35px; margin-right: 15px; display: flex; align-items: center; justify-content: center; transition: 0.2s; }
    .pw-icon img { width: 100%; height: 100%; object-fit: contain; }
    .pw-info { display: flex; flex-direction: column; min-width: 0; }
    .pw-title { font-size: 12px; color: inherit; opacity: 0.7; margin-bottom: 4px; font-weight: bold; }
    .pw-val { font-size: 14px; font-weight: bold; transition: 0.2s; word-break: break-word; }

    .pw-box.clickable { cursor: pointer; }
    .pw-box.clickable .pw-icon { opacity: 0.7; }
    .pw-box.clickable:hover .pw-icon { opacity: 1; transform: scale(1.1); }
    .toolbar-wrapper { display: flex; justify-content: flex-start; align-items: center; margin-bottom: 0px; flex-wrap: wrap; padding-bottom: 0px; gap: 15px; width: 100%; box-sizing: border-box; }

    .cbi-tabmenu { display: flex; flex-wrap: wrap; color: inherit !important; gap: 3px; width: 100%; box-sizing: border-box; }
    .cbi-tabmenu > li { color: inherit !important; margin: 0; padding: 0; position: relative; }
    .cbi-tabmenu > li > a {
        display: block; padding: 8px 14px; line-height: 18px; color: inherit !important; text-decoration: none;
        background: rgba(128,128,128,.06); border: 1px solid rgba(128,128,128,.25); border-bottom-color: rgba(128,128,128,.25);
        border-radius: 4px 4px 0 0; box-shadow: inset 0 1px rgba(255,255,255,.08); transition: all .2s ease;
    }
    .cbi-tabmenu > li:hover > a { background: rgba(128,128,128,.12); }
    .cbi-tabmenu > li.active > a {
        color: #00AEFF !important; background: transparent; border-color: rgba(128,128,128,.25); border-top:2px solid #00AEFF;
        padding-top:7px; margin-bottom: -1px; box-shadow: 0 -1px 3px rgba(0,0,0,.05); font-weight: 600;
    }

    .tab-notif::after {
        content: '';
        position: absolute;
        top: 4px;
        right: 6px;
        width: 8px;
        height: 8px;
        background-color: #ff4c4c;
        border-radius: 50%;
        box-shadow: 0 0 5px rgba(255, 76, 76, 0.8);
    }

    .profile-text { font-size: 16px; color: inherit; opacity: 0.8; display: flex; align-items: center; margin-left: auto; flex-wrap: wrap; justify-content: center; }
    .profile-text .p-name { font-weight: bold; color: inherit; margin-right: 5px; opacity: 1; }
    .profile-text .p-status { font-weight: bold; margin-left: 3px; }

    #ip-widget-placeholder { display: flex; align-items: center; justify-content: center; margin-bottom: 15px; width: 100%; }

    .status-bar {
        background: rgba(128, 128, 128, 0.05); border: 1px solid rgba(128, 128, 128, 0.2); border-radius: 4px;
        padding: 10px 15px; color: inherit; display: flex; justify-content: center; align-items: center;
        flex-wrap: wrap; gap: 8px; width: 100%; box-sizing: border-box;
    }

    #stats-widget-container { justify-content: space-between !important; margin-bottom: 15px; display: flex; width: 100%; }
    .stats-col-left { display: flex; flex-direction: column; text-align: left; gap: 3px; flex: 1; min-width: 180px; }
    .stats-col-center { margin-left: 0; justify-content: center; flex: 1; display: flex; align-items: center; min-width: 160px; }
    .stats-col-right { display: flex; flex-direction: column; text-align: right; gap: 3px; flex: 1; min-width: 180px; }
    .stats-col-right-row { display: flex; justify-content: flex-end; gap: 15px; }

    @media screen and (max-width: 768px) {
        #stats-widget-container { flex-direction: column; align-items: stretch !important; text-align: center; gap: 10px; }
        .stats-col-left, .stats-col-center, .stats-col-right { text-align: center !important; align-items: center; min-width: 0; }
        .stats-col-right-row { justify-content: center !important; }
    }

    .inner { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; justify-content: center; }
    .flag { height: 20px; width: 28px; display: flex; align-items: center; justify-content: center; overflow: hidden; }
    .flag img { height: 100%; width: 100%; object-fit: contain; border-radius: 2px; }

    .ip-info-container { display: flex; align-items: center; gap: 8px; font-size: 14px; font-weight: bold; text-shadow: none; flex-wrap: wrap; justify-content: center; }
    .separator { color: inherit; opacity: 0.5; font-weight: normal; text-shadow: none; }

    .text-offline { color: #ff4c4c !important; }
    .text-online { color: #06BA06 !important; }
    .text-country { color: inherit !important; }
    .text-isp-name { color: #C7AF0C !important; }

    @keyframes spin-globe { 100% { transform: rotate(360deg); } }
    @keyframes wave-flag { 0%, 100% { transform: skewY(-3deg) scale(1); } 50% { transform: skewY(3deg) scale(1.05); } }

    .spin-anim { animation: spin-globe 1.5s linear infinite; height: 20px !important; width: 20px !important; }
    .wave-anim { animation: wave-flag 2.5s ease-in-out infinite; transform-origin: bottom left; }

    #log_box {
        background: transparent !important; padding: 10px; font-family: monospace; font-size: 12px;
        white-space: pre-wrap; overflow-y: auto; height: 450px; border-radius: 4px; border: 1px solid rgba(128,128,128,.4);
        box-sizing: border-box; width: 100%;
    }

    .update-card {
        background: rgba(128, 128, 128, 0.05);
        border: 1px solid rgba(128, 128, 128, 0.2);
        border-radius: 6px;
        padding: 20px;
        margin-top: 15px;
        display: flex;
        flex-direction: column;
        gap: 15px;
        max-width: 650px;
        box-sizing: border-box;
    }
    .update-row { display: flex; align-items: center; font-size: 14px; flex-wrap: wrap; gap: 6px; }
    .update-label { width: 180px; font-weight: bold; opacity: 0.85; }
    .update-value { font-weight: bold; }
    .btn-update {
        padding: 7px 18px;
        border: none;
        border-radius: 4px;
        cursor: pointer;
        font-weight: bold;
        font-size: 13px;
        transition: 0.2s;
    }
    .btn-apply { background: #28a745; color: #fff; }
    .btn-apply:hover { background: #218838; }
    .btn-disabled { background: rgba(128,128,128,0.3) !important; color: #999 !important; cursor: not-allowed !important; }

    .update-footer {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 10px;
        margin-top: 5px;
        width: 100%;
    }
    .github-release-link {
        margin-left: auto;
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 6px 12px;
        border-radius: 5px;
        border: 1px solid #1689d7;
        background: #1689d7;
        color: #ffffff !important;
        text-decoration: none !important;
        font-size: 12px;
        font-weight: 600;
        transition: background-color .18s ease, border-color .18s ease, color .18s ease;
    }
    .github-release-link:hover {
        background: #0875bd;
        border-color: #0875bd;
        color: #ffffff !important;
    }

    .hide-main-fields #cbi-passwall-ssh-main-enabled,
	.hide-main-fields #cbi-passwall-ssh-main-selected_profile,
	.hide-main-fields #cbi-passwall-ssh-main-hostkey_pin,
	.hide-main-fields #cbi-passwall-ssh-main-allow_insecure,
	.hide-main-fields #cbi-passwall-ssh-main-udp_allow_insecure,
	.hide-main-fields #cbi-passwall-ssh-main-debug_log { display: none !important; }

	.hide-dns-fields #cbi-passwall-ssh-main-dns_proto,
	.hide-dns-fields #cbi-passwall-ssh-main-dns_ip,
	.hide-dns-fields #cbi-passwall-ssh-main-dns_url { display: none !important; }

	html.pw-mode-not-ssh #cbi-passwall-ssh-main-hostkey_pin,
	html.pw-mode-not-ssh #cbi-passwall-ssh-main-allow_insecure,
	html.pw-mode-not-ssh #tab_dns { display: none !important; }
	html.pw-mode-not-udpcustom #cbi-passwall-ssh-main-udp_allow_insecure,
	html.pw-mode-not-udpcustom #cbi-passwall-ssh-main-debug_log { display: none !important; }

    .cbi-button-reset { display: none !important; }
    .pw-save-apply {
        min-width: 0; min-height: 0; padding: 6px 14px !important;
        font-size: 13px; line-height: 1.35; font-weight: 600;
        border-width: 1px; border-radius: 3px;
    }
    .save-apply-wrapper { display:flex; justify-content:flex-end; width:100%; margin:20px 0 10px 0; box-sizing: border-box; }

    @media screen and (max-width: 600px) {
        #cbi-passwall-ssh-main .cbi-value-title { float: none; width: auto; text-align: left; display: block; margin-bottom: 5px; }
        #cbi-passwall-ssh-main .cbi-value-field { margin-left: 0 !important; width: 100%; }
        #cbi-passwall-ssh-main select,
        #cbi-passwall-ssh-main input[type="text"] { max-width: 100%; box-sizing: border-box; }
        .save-apply-wrapper { justify-content: center; }
    }

    .pw-info-strip {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 10px;
        margin: 0 0 14px 0;
        padding: 10px 15px;
        border: 1px solid rgba(128,128,128,.22);
        border-radius: 5px;
        background: rgba(128,128,128,.04);
        width: 100%;
        box-sizing: border-box;
    }
    .local-ip-box {
        flex: 1 1 0;
        display: flex;
        align-items: center;
        justify-content: flex-start;
        gap: 5px;
        font-size: 13px;
        font-weight: bold;
        min-width: 140px;
    }
    .local-ip-label { color: inherit; }
    .local-ip-val { color: #FAAF00; }
    .active-mode-box {
        flex: 0 0 auto;
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        font-size: 13px;
        font-weight: bold;
    }
    .active-mode-badge {
        display: inline-flex;
        align-items: center;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 700;
        background: rgba(22, 137, 215, 0.14);
        color: #1689d7;
        border: 1px solid rgba(22, 137, 215, 0.35);
    }
    .pw-info-spacer {
        flex: 1 1 0;
        min-width: 140px;
    }

    @media screen and (max-width: 768px) {
        .pw-info-strip { flex-direction: column; justify-content: center; text-align: center; }
        .local-ip-box { flex: 0 0 auto; justify-content: center; min-width: 0; }
        .active-mode-box { flex: 0 0 auto; justify-content: center; }
        .pw-info-spacer { display: none; }
    }

    .cbi-map { padding-top: 0 !important; }
    .cbi-section, .cbi-map-section { margin-top: -8px !important; padding-top: 0 !important; }
    fieldset.cbi-section legend { margin-bottom: 0 !important; padding-bottom: 0 !important; }
    .cbi-tabmenu { border-bottom: none !important; }
    </style>

    <div class="full-width-container">
        <!-- Status Panel -->
        <div class="pw-panel">
            <div class="pw-box">
                <div class="pw-icon">
                    <img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iIzM4YmRmOCI+PHBhdGggZD0iTTIuMDEgMjFMMjMgMTIgMi4wMSAzIDIgMTBsMTUgMi0xNSAyeiIvPjwvc3ZnPg==">
                </div>
                <div class="pw-info"><span class="pw-title">CORE</span><span class="pw-val" id="status-core" style="color:#ff4c4c;">Check...</span></div>
            </div>

            <div class="pw-box clickable" onclick="touchCheck('https://www.google.com', 'status-google')">
                <div class="pw-icon">
                    <img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHBhdGggZmlsbD0iIzQyODVGNCIgZD0iTTIyLjU2IDEyLjI1YzAtLjc4LS4wNy0xLjUzLS4yLTIuMjVIMTJ2NC4yNmg1LjkyYy0uMjYgMS4zNy0xLjA0IDIuNTMtMi4yMSAzLjMxdjIuNzdoMy41N2MyLjA4LTEuOTIgMy4yOC00Ljc0IDMuMjgtOC4wOXoiLz48cGF0aCBmaWxsPSIjMzRBODUzIiBkPSJNMTIgMjNjMi45NyAwIDUuNDYtLjk4IDcuMjgtMi42NmwtMy41Ny0yLjc3Yy0uOTguNjYtMi4yMyAxLjA2LTMuNzEgMS4wNi0yLjg2IDAtNS4yOS0xLjkzLTYuMTYtNC41M0gyLjE4djIuODRDMy45OSAyMC41MyA3LjcwIDIzIDEyIDIzeiIvPjxwYXRoIGZpbGw9IiNGQkJDMDUiIGQ9Ik01Ljg0IDE0LjA5Yy0uMjItLjY2LS4zNS0xLjM2LS4zNS0yLjA5cy4xMy0xLjQzLjM1LTIuMDlWNy4wN0gyLjE4QzEuNDMgOC41NSAxIDEwLjIyIDEgMTJzLjQzIDMuNDUgMS4xOCA0LjkzbDIuODUtMi4yMi44MS0uNjJ6Ii8+PHBhdGggZmlsbD0iI0VBNDMzNSIgZD0iTTEyIDUuMzhjMS42MiAwIDMuMDYuNTYgNC4yMSAxLjY0bDMuMTUtMy4xNUMxNy40NSAyLjA5IDE0Ljk3IDEgMTIgMSA3LjcwIDEgMy45OSAzLjQ3IDIuMTggNy4wN2wzLjY2IDIuODRjLjg3LTIuNjAgMy4zLTQuNTMgNi4xNi00LjUzeiIvPjwvc3ZnPg==">
                </div>
                <div class="pw-info"><span class="pw-title">Google</span><span class="pw-val" id="status-google" style="color:#5bc0de;">Touch to Check</span></div>
            </div>
            <div class="pw-box clickable" onclick="touchCheck('https://www.github.com', 'status-github')">
                <div class="pw-icon">
                    <img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iY3VycmVudENvbG9yIj48cGF0aCBkPSJNMTIgMkM2LjQ3NyAyIDIgNi40NzcgMiAxMmMwIDQuNDIgMi44NjUgOC4xNjYgNi44MzkgOS40ODkuNS4wOTIuNjgyLS4yMTcuNjgyLS40ODIgMC0uMjM3LS4wMDgtLjg2Ni0uMDEzLTEuNy0yLjc4Mi42MDMtMy4zNjktMS4zNC0zLjM2OS0xLjM0LS40NTQtMS4xNTYtMS4xMS0xLjQ2Mi0xLjExLTEuNDYyLS45MDgtLjYyLjA2OS0uNjA4LjA2OS0uNjA4IDEuMDAzLjA3IDEuNTMxIDEuMDMgMS41MzEgMS4wMy44OTIgMS41MjkgMi4zNDEgMS4wODcgMi45MS44MzEuMDkyLS42NDYuMzUtMS4wODYuNjM2LTEuMzM2LTIuMjItLjI1My00LjU1NS0xLjExLTQuNTU1LTQuOTQzIDAtMS4wOTEuMzktMS45ODQgMS4wMjktMi42ODMtLjEwMy0uMjUzLS40NDYtMS4yNy4wOTgtMi42NDcgMCAwIC44NC0uMjY5IDIuNzUgMS4wMjVBOS41NzggOS41NzggMCAwMTEyIDYuODM2Yy44NS4wMDQgMS43MDUuMTE0IDIuNTA0LjMzNiAxLjkwOS0xLjI5NCAyLjc0Ny0xLjAyNSAyLjc0Ny0xLjAyNS41NDYgMS4zNzcuMjAzIDIuMzk0LjEuMjY0Ny42NC42OTkgMS4wMjggMS41OTIgMS4wMjggMi42ODMgMCAzLjg0Mi0yLjMzOSA0LjY4Ny00LjU2NiA0LjkzNS4zNTkuMzA5LjY3OC45MTkuNjc4IDEuODUyIDAgMS4zMzYtLjAxMiAyMC40MTUtLjAxMiAyMC43NDMgMCAuMjY3LjE4LjU3OC42ODguNDhDMTkuMTM4IDIwLjE2MSAyMiAxNi40MTYgMjIgMTJjMC01LjUyMy00LjQ3Ny0xMC0xMC0xMHoiLz48L3N2Zz4=">
                </div>
                <div class="pw-info"><span class="pw-title">Github</span><span class="pw-val" id="status-github" style="color:#5bc0de;">Touch to Check</span></div>
            </div>
            <div class="pw-box clickable" onclick="touchCheck('https://www.youtube.com', 'status-youtube')">
                <div class="pw-icon">
                    <img src="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iI2ZmMDAwMCI+PHBhdGggZD0iTTIxLjU4IDYuNTVjLS4yMy0uODYtLjkxLTEuNTQtMS43Ny0xLjc3QzE4LjI1IDQuMzMgMTIgNC4zMyAxMiA0LjMzcy02LjI1IDAtNy44MS40NWMtLjg2LjIzLTEuNTQuOTEtMS43NyAxLjc3QzIgOC4xMSAyIDEyIDIgMTJzMCAzLjg5LjQyIDUuNDVjLjIzLjg2LjkxIDEuNTQgMS43NyAxLjc3IDEuNTYuNDUgNy44MS40NSA3LjgxLjQ1czYuMjUgMCA3LjgxLS40NWMuODYtLjIzIDEuNTQtLjkxIDEuNzctMS43Ny40Mi0xLjU2LjQyLTUuNDUuNDItNS40NXMwLTMuODktLjQyLTUuNDV6TTkuOTkgMTUuNXYtN2w2LjUgMy41LTYuNSAzLjV6Ii8+PC9zdmc+">
                </div>
                <div class="pw-info"><span class="pw-title">Youtube</span><span class="pw-val" id="status-youtube" style="color:#5bc0de;">Touch to Check</span></div>
            </div>
        </div>

        <!-- Widget IP -->
        <div id="ip-widget-placeholder">
            <div id="actual-ip-widget" class="status-bar">
                <div class="inner">
                    <div class="flag">
                        <img src="" id="flag-img-element" class="spin-anim">
                    </div>
                    <div class="ip-info-container">
                        <div id="widget-ip-text" class="text-offline">Loading...</div>
                        <div id="widget-separator" class="separator" style="display: none;">|</div>
                        <div id="widget-info-text" class="text-offline" style="display: none;"></div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Widget Stats -->
        <div id="stats-widget-container" class="status-bar">
            <div class="stats-col-left">
                <div style="font-size: 13px; font-weight: bold;">
                    <span style="opacity: 1;">Connection Time:</span>
                    <span id="conn-time-val" style="color: #4caf50;">00:00:00</span>
                </div>
                <div style="font-size: 12px; opacity: 0.8;">
                    <span>Last Connection Time :</span>
                    <span id="last-conn-time-val">00:00:00</span>
                </div>
            </div>

            <div class="profile-text stats-col-center">
                <span class="p-name">]=] .. html_escape(active_profile) .. [=[</span> :
                <span class="p-status" id="profile-status" style="color:#888;">Checking...</span>
            </div>

            <div class="stats-col-right">
                <div class="stats-col-right-row" style="font-size: 13px; font-weight: bold;">
                    <div><span style="color: #4da6ff;">↓ RX:</span> <span id="rx-val">0 B</span></div>
                    <div><span style="color: #FAAF00;">↑ TX:</span> <span id="tx-val">0 B</span></div>
                </div>
                <div class="stats-col-right-row" style="font-size: 12px; opacity: 0.8;">
                    <div>Last RX: <span id="last-rx-val">0 B</span></div>
                    <div>Last TX: <span id="last-tx-val">0 B</span></div>
                </div>
            </div>
        </div>

        <!-- Local IP & Active Tunnel Strip (Tunnel Mode Centered) -->
        <div class="pw-info-strip">
            <div class="local-ip-box">
                <span class="local-ip-label">Local IP :</span>
                <span class="local-ip-val" id="local-ip-val">]=] .. html_escape(initial_local_ip) .. [=[</span>
            </div>
            <div class="active-mode-box">
                <span>Tunnel Mode :</span>
                <span class="active-mode-badge" id="active-mode-badge">]=] .. html_escape(mode_display_name(active_mode)) .. [=[</span>
            </div>
            <div class="pw-info-spacer"></div>
            <input type="hidden" id="active-tab-selection" name="active_tab_selection" value="main" />
        </div>

        <!-- TOOLBAR TABS -->
        <div class="toolbar-wrapper">
            <ul class="cbi-tabmenu">
                <li id="tab_main" class="active"><a href="javascript:void(0)" onclick="switchTab('main')">Main</a></li>
                <li id="tab_dns"><a href="javascript:void(0)" onclick="switchTab('dns')">DNS</a></li>
                <li id="tab_config"><a href="javascript:void(0)" onclick="switchTab('config')">Profile</a></li>
                <li id="tab_update"><a href="javascript:void(0)" onclick="switchTab('update')">App Update</a></li>
                <li id="tab_log"><a href="javascript:void(0)" onclick="switchTab('log')">Log</a></li>
            </ul>
        </div>

        <!-- App Update Container -->
        <div id="update-container" style="display: none;">
            <div class="update-card">
                <div class="update-row">
                    <div class="update-label">Firmware Version :</div>
                    <div class="update-value" id="upd-fw-ver">Detecting...</div>
                </div>
                <div class="update-row">
                    <div class="update-label">Passwall-SSH Version :</div>
                    <div class="update-value" id="upd-cur-ver">Detecting...</div>
                </div>

                <div id="update-check-result" style="display: none; font-size: 14px; font-weight: bold; margin-top: 5px;"></div>

                <div class="update-footer">
                    <button type="button" id="btn-app-update" class="btn-update btn-apply" style="display: none;" onclick="handleAppUpdate()">Click to update</button>
                    <a href="https://github.com/avidemx/Passwall-SSH/releases" target="_blank" rel="noopener noreferrer" class="github-release-link" title="Open GitHub Releases page for manual download">
                        <svg viewBox="0 0 24 24" width="15" height="15" fill="currentColor" aria-hidden="true">
                            <path d="M12 2C6.477 2 2 6.477 2 12c0 4.42 2.865 8.166 6.839 9.489.5.092.682-.217.682-.482 0-.237-.008-.866-.013-1.7-2.782.603-3.369-1.34-3.369-1.34-.454-1.156-1.11-1.462-1.11-1.462-.908-.62.069-.608.069-.608 1.003.07 1.531 1.03 1.531 1.03.892 1.529 2.341 1.087 2.91.831.092-.646.35-1.086.636-1.336-2.22-.253-4.555-1.11-4.555-4.943 0-1.091.39-1.984 1.029-2.683-.103-.253-.446-1.27.098-2.647 0 0 .84-.269 2.75 1.025A9.578 9.578 0 0112 6.836c.85.004 1.705.114 2.504.336 1.909-1.294 2.747-1.025 2.747-1.025.546 1.377.203 2.394.1 2.647.64.699 1.028 1.592 1.028 2.683 0 3.842-2.339 4.687-4.566 4.935.359.309.678.919.678 1.852 0 1.336-.012 20.415-.012 20.743 0 .267.18.578.688.48C19.138 20.161 22 16.416 22 12c0-5.523-4.477-10-10-10z"/>
                        </svg>
                        <span>Check GitHub</span>
                    </a>
                </div>
            </div>
        </div>

        <!-- Log Container -->
        <div id="log-container" style="display: none;">
            <div style="display: flex; align-items: center; gap: 15px; margin-bottom: 13px; margin-top: 10px;">
                <button type="button" class="cbi-button cbi-button-remove" onclick="clearLog()" style="padding: 2px 10px; font-size: 12px; cursor: pointer; border-radius: 3px;">Clear Logs</button>
                <button type="button" id="btn-copy-log" class="cbi-button cbi-button-apply" onclick="copyLog()" style="padding: 2px 10px; font-size: 12px; cursor: pointer; border-radius: 3px;">Copy Logs</button>
            </div>
            <div id="log_box"></div>
        </div>
    </div>

    <script type="text/javascript">
        const loadingGlobeURI = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIiB3aWR0aD0iMjQiIGhlaWdodD0iMjQiPjxjaXJjbGUgY3g9IjUwIiBjeT0iNTAiIHI9IjQwIiBzdHJva2U9IiM4ODgiIHN0cm9rZS13aWR0aD0iOCIgZmlsbD0ibm9uZSIgb3BhY2l0eT0iMC4zIi8+PGNpcmNsZSBjeD0iNTAiIGN5PSI1MCIgcj0iNDAiIHN0cm9rZT0iIzAwQUVGRiIgc3Ryb2tlLXdpZHRoPSI4IiBmaWxsPSJub25lIiBzdHJva2UtZGFzaGFycmF5PSI3MCAyMDAiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPjwvc3ZnPg==";
        const CHECK_IP_URL = ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "check_ip") .. [=[';
        const GET_APP_INFO_URL = ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "get_app_info") .. [=[';
        const GET_UPDATE_STATUS_URL = ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "get_update_status") .. [=[';
        const DO_APP_UPDATE_URL = ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "do_app_update") .. [=[';
        const PROFILE_TYPES = ]=] .. profile_types_json .. [=[;
		const INITIAL_MODE = ']=] .. active_mode .. [=[';

     (function applyInitialModeClass() {
         var root = document.documentElement;
         root.classList.toggle('pw-mode-not-ssh', INITIAL_MODE !== 'ssh');
         root.classList.toggle('pw-mode-not-udpcustom', INITIAL_MODE !== 'udpcustom');
     })();

     window.isFetchingIP = false;
     var startTimeEpoch = 0;
     var timerInterval = null;
     var latestDownloadUrl = "";
     var updateReady = false;
     var currentTab = 'main';
     var isTunnelActive = ]=] .. (initial_service_active and "true" or "false") .. [=[;
     var runningTunnelMode = INITIAL_MODE;

     function modeLabel(mode) {
         if (mode === 'slowdns') return 'SlowDNS';
         if (mode === 'udpcustom') return 'UDP Custom';
         return 'SSH HTTP / TLS';
     }

     function updateTunnelModeBadge() {
         var badge = document.getElementById('active-mode-badge');
         if (!badge) return;
         var displayMode = isTunnelActive ? runningTunnelMode : getSelectedProfileType();
         badge.textContent = modeLabel(displayMode);
     }

        function formatBytes(bytes) {
            bytes = parseInt(bytes);
            if (isNaN(bytes) || bytes <= 0) return "0 B";
            var k = 1024;
            var sizes = ["B", "KB", "MB", "GB", "TB"];
            var i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
        }

        function formatSeconds(sec) {
            sec = parseInt(sec);
            if (isNaN(sec) || sec <= 0) return "00:00:00";
            var hrs = Math.floor(sec / 3600);
            var mins = Math.floor((sec % 3600) / 60);
            var secs = sec % 60;
            var hStr = hrs < 10 ? "0" + hrs : hrs;
            var mStr = mins < 10 ? "0" + mins : mins;
            var sStr = secs < 10 ? "0" + secs : secs;
            return hStr + ":" + mStr + ":" + sStr;
        }

        function startConnTimer() {
            if (timerInterval) clearInterval(timerInterval);
            timerInterval = setInterval(function() {
                var connTimeEl = document.getElementById("conn-time-val");
                if (!connTimeEl) return;
                if (startTimeEpoch > 0) {
                    var now = Math.floor(Date.now() / 1000);
                    var diff = now - startTimeEpoch;
                    if (diff < 0) diff = 0;
                    connTimeEl.innerText = formatSeconds(diff);
                } else {
                    connTimeEl.innerText = "00:00:00";
                }
            }, 1000);
        }

        function write_status(data) {
            const flagImg = document.getElementById("flag-img-element");
            const ipText = document.getElementById("widget-ip-text");
            const infoText = document.getElementById("widget-info-text");
            const sepText = document.getElementById("widget-separator");
            const pStatus = document.getElementById("profile-status");

            if (!flagImg || !ipText || !infoText) return;

            if (data.ip === "Offline" || data.ip === "Loading..." || !data.ip) {
                flagImg.src = loadingGlobeURI;
                flagImg.className = "spin-anim";
                ipText.innerHTML = data.ip || "Offline";
                ipText.className = "text-offline";
                if (sepText) sepText.style.display = "none";
                infoText.style.display = "none";
                if (pStatus) {
                    pStatus.innerHTML = (data.ip === "Loading...") ? "Checking..." : "Disconnected";
                    pStatus.style.color = (data.ip === "Loading...") ? "#888" : "#ff4c4c";
                }
            } else {
                let countryCode = data.flag ? data.flag.toLowerCase() : "un";
                flagImg.src = 'https://flagcdn.com/w40/' + countryCode + '.png';
                setTimeout(function() { flagImg.className = "wave-anim"; }, 50);

                ipText.innerHTML = data.ip;
                ipText.className = "text-online";
                if (sepText) sepText.style.display = "block";
                infoText.style.display = "block";
                infoText.innerHTML = '<span class="text-country">' + (data.country || "Unknown") + '</span> <span class="separator">|</span> <span class="text-isp-name">' + (data.isp || "Unknown") + '</span>';
                infoText.className = "";
                if (pStatus) {
                    pStatus.innerHTML = "Connected";
                    pStatus.style.color = "#06BA06";
                }
            }
        }

        window.forceCheckIP = function() {
            if (window.isFetchingIP) return;
            window.isFetchingIP = true;
            write_status({ ip: "Loading..." });
            fetch(CHECK_IP_URL)
                .then(function(res) { return res.json(); })
                .then(function(data) {
                    write_status(data);
                    window.isFetchingIP = false;
                })
                .catch(function(e) {
                    write_status({ ip: "Offline" });
                    window.isFetchingIP = false;
                });
        };

        window.setOfflineUI = function() { write_status({ ip: "Offline" }); };

        function findSection(markerId) {
            var el = document.getElementById(markerId);
            while (el && !el.classList.contains('cbi-section') && el.tagName.toLowerCase() !== 'fieldset') {
                el = el.parentElement;
            }
            if (!el) {
                if (markerId === 'marker-main') el = document.getElementById('cbi-passwall-ssh-main');
                if (markerId === 'marker-config') el = document.getElementById('cbi-passwall-ssh-profile');
            }
            return el;
        }

        function getSelectedProfileType() {
            var sel = document.querySelector('#cbi-passwall-ssh-main-selected_profile select');
            if (!sel) return INITIAL_MODE;
            if (!sel.value) return 'ssh';
            var t = PROFILE_TYPES[sel.value];
            if (t === 'slowdns' || t === 'udpcustom') return t;
            return 'ssh';
        }

        function syncProfileModeUI() {
         var mode = getSelectedProfileType();
         var root = document.documentElement;
         root.classList.toggle('pw-mode-not-ssh', mode !== 'ssh');
         root.classList.toggle('pw-mode-not-udpcustom', mode !== 'udpcustom');

         updateTunnelModeBadge();

         var tabDns = document.getElementById('tab_dns');
         if (tabDns) {
             tabDns.style.display = (mode === 'ssh') ? '' : 'none';
         }

         if (currentTab === 'dns' && mode !== 'ssh') {
             switchTab('main');
         }
		}

        function loadAppInfo() {
            fetch(GET_APP_INFO_URL)
                .then(function(res) { return res.json(); })
                .then(function(data) {
                    var fwVerEl = document.getElementById('upd-fw-ver');
                    var verEl = document.getElementById('upd-cur-ver');

                    if (fwVerEl) fwVerEl.innerText = (data.fw_ver || "Unknown") + " - " + (data.arch || "Unknown");
                    if (verEl) verEl.innerText = data.version || "Unknown";
                });
        }

        function checkUpdateStatus() {
            var url = GET_UPDATE_STATUS_URL;
            url += (url.indexOf('?') === -1 ? '?' : '&') + 't=' + new Date().getTime();

            fetch(url, { cache: 'no-store' })
                .then(function(r) { return r.json(); })
                .then(function(res) {
                    if (res.has_update) {
                        document.getElementById('tab_update').classList.add('tab-notif');
                        var btn = document.getElementById('btn-app-update');
                        var resBox = document.getElementById('update-check-result');

                        if (btn) btn.style.display = "inline-block";
                        if (resBox) {
                            resBox.style.display = "block";
                            resBox.innerHTML = '<span style="color:#ff4c4c;">Latest Version ' + res.latest_version + ' is available!</span>';
                        }

                        latestDownloadUrl = res.download_url;
                        updateReady = true;
                    }
                })
                .catch(function(e) { console.log("Failed to load update status"); });
        }

        function switchTab(tabName) {
            var mode = getSelectedProfileType();
            var visibleTabs = (mode === 'ssh')
                ? ['main', 'dns', 'config', 'update', 'log']
                : ['main', 'config', 'update', 'log'];

            if (visibleTabs.indexOf(tabName) === -1) {
                tabName = 'main';
            }

            currentTab = tabName;
            try { sessionStorage.setItem('passwall_active_tab', tabName); } catch (e) {}

            var activeTabInput = document.getElementById('active-tab-selection');
            if (activeTabInput) activeTabInput.value = tabName;

            var tabHash = '#tab=' + encodeURIComponent(tabName);
            if (window.history && window.history.replaceState) {
                window.history.replaceState(null, document.title,
                    window.location.pathname + window.location.search + tabHash);
            } else {
                window.location.hash = tabHash;
            }

            ['main', 'dns', 'config', 'update', 'log'].forEach(function(t) {
                var tab = document.getElementById('tab_' + t);
                if (!tab) return;
                tab.classList.remove('active');
                tab.style.display = visibleTabs.indexOf(t) !== -1 ? '' : 'none';
            });

            var activeTab = document.getElementById('tab_' + tabName);
            if (activeTab) activeTab.classList.add('active');

            var secMain = findSection('marker-main');
            var secConfig = findSection('marker-config');
            var secLog = document.getElementById('log-container');
            var secUpdate = document.getElementById('update-container');
            var saveWrap = document.querySelector('.save-apply-wrapper');

            if (secMain) {
                var showMainSection = (tabName === 'main' || tabName === 'dns');
                secMain.style.display = showMainSection ? 'block' : 'none';
                secMain.classList.remove('hide-main-fields', 'hide-dns-fields');

                if (tabName === 'main') {
                    secMain.classList.add('hide-dns-fields');
                } else if (tabName === 'dns') {
                    secMain.classList.add('hide-main-fields');
                }
            }

            if (secConfig) secConfig.style.display = (tabName === 'config') ? 'block' : 'none';
            if (saveWrap) saveWrap.style.display = 'flex';

            if (secLog) {
                secLog.style.display = (tabName === 'log') ? 'block' : 'none';
                if (tabName === 'log') updateLog();
            }

            if (secUpdate) {
                secUpdate.style.display = (tabName === 'update') ? 'block' : 'none';
                if (tabName === 'update') loadAppInfo();
            }
        }

        window.handleAppUpdate = function() {
            if (!updateReady) return;
            var btn = document.getElementById('btn-app-update');

            btn.classList.add('btn-disabled');
            btn.disabled = true;

            btn.innerText = "[Downloading]";
            setTimeout(function() {
                if (btn.innerText === "[Downloading]") btn.innerText = "[Unpacking]";
            }, 3000);
            setTimeout(function() {
                if (btn.innerText === "[Unpacking]") btn.innerText = "[Moving]";
            }, 6000);

            var formData = new FormData();
            formData.append("url", latestDownloadUrl);

            fetch(DO_APP_UPDATE_URL, {
                method: "POST",
                body: formData
            })
            .then(function(r) { return r.json(); })
            .then(function(res) {
                if (res.status === "success") {
                    btn.innerText = "[Update Successfull]";
                    btn.style.background = "#28a745";
                    setTimeout(function() {
                        location.reload();
                    }, 2000);
                } else {
                    btn.innerText = "Update Failed!";
                    btn.style.background = "#dc3545";
                    setTimeout(function() {
                        btn.style.background = "";
                        btn.classList.remove('btn-disabled');
                        btn.disabled = false;
                        btn.innerText = "Click to update";
                    }, 3000);
                }
            })
            .catch(function(e) {
                btn.innerText = "Error!";
                btn.style.background = "#dc3545";
                setTimeout(function() {
                    btn.style.background = "";
                    btn.classList.remove('btn-disabled');
                    btn.disabled = false;
                    btn.innerText = "Click to update";
                }, 3000);
            });
        };

        function touchCheck(host, elId) {
            var el = document.getElementById(elId);
            if (!el) return;
            el.innerHTML = "Checking...";
            el.style.color = "#5bc0de";
            var xhr = new XMLHttpRequest();
            xhr.open('GET', ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "check_conn") .. [=[?host=' + host, true);
            xhr.onreadystatechange = function() {
                if (xhr.readyState === 4 && xhr.status === 200) {
                    var ms = parseInt(xhr.responseText);
                    if (isNaN(ms)) { el.innerHTML = "FAILED"; el.style.color = "#ff4c4c"; }
                    else { el.innerHTML = ms + " ms"; el.style.color = (ms < 500) ? "#4caf50" : "#ff9800"; }
                }
            };
            xhr.send();
        }

        function updateServiceBadge(id, state) {
            var el = document.getElementById(id);
            if (!el) return;
            if (state === "1") { el.innerHTML = "RUNNING"; el.style.color = "#4caf50"; }
            else { el.innerHTML = "NOT RUNNING"; el.style.color = "#ff4c4c"; }
        }

        function checkServicesLoop() {
            var xhr = new XMLHttpRequest();
            xhr.open('GET', ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "check_services") .. [=[', true);
            xhr.onreadystatechange = function() {
                if (xhr.readyState === 4 && xhr.status === 200) {
                    var raw = xhr.responseText.trim();
                    var parts = raw.split(',');

                    if (parts.length >= 1) {
                        updateServiceBadge('status-core', parts[0]);
						
					var svcState = String(parts[10] || '').toUpperCase();
                     isTunnelActive = (
                         svcState === 'STARTING' ||
                         svcState === 'RUNNING' ||
                         svcState === 'CONNECTED' ||
                         svcState === 'STOPPING'
                     ) || (parts[0] === '1');
                     if (parts.length > 12 && parts[12]) {
                         runningTunnelMode = parts[12];
                     }
                     updateTunnelModeBadge();
						
                        if (parts.length > 11 && parts[11] !== undefined) {
                            var localIpEl = document.getElementById("local-ip-val");
                            if (localIpEl) localIpEl.textContent = parts[11] || "Offline";
                        }

                        if (parts[3]) {
                            var pName = document.querySelector('.p-name');
                            if (pName) pName.textContent = parts[3];
                        }

                        var rxVal = (parts.length > 4) ? parseInt(parts[4]) : 0;
                        var txVal = (parts.length > 5) ? parseInt(parts[5]) : 0;
                        var startVal = (parts.length > 6) ? parseInt(parts[6]) : 0;
                        var lastConnVal = (parts.length > 7) ? parseInt(parts[7]) : 0;
                        var lastRxVal = (parts.length > 8) ? parseInt(parts[8]) : 0;
                        var lastTxVal = (parts.length > 9) ? parseInt(parts[9]) : 0;

                        var rxEl = document.getElementById("rx-val");
                        var txEl = document.getElementById("tx-val");
                        var lastConnEl = document.getElementById("last-conn-time-val");
                        var lastRxEl = document.getElementById("last-rx-val");
                        var lastTxEl = document.getElementById("last-tx-val");

                        if (parts[0] === "1") {
                            if (rxEl) rxEl.innerText = formatBytes(rxVal);
                            if (txEl) txEl.innerText = formatBytes(txVal);
                            startTimeEpoch = startVal;
                        } else {
                            if (rxEl) rxEl.innerText = "0 B";
                            if (txEl) txEl.innerText = "0 B";
                            startTimeEpoch = 0;
                            var connTimeEl = document.getElementById("conn-time-val");
                            if (connTimeEl) connTimeEl.innerText = "00:00:00";
                        }

                        if (lastConnEl) lastConnEl.innerText = formatSeconds(lastConnVal);
                        if (lastRxEl) lastRxEl.innerText = formatBytes(lastRxVal);
                        if (lastTxEl) lastTxEl.innerText = formatBytes(lastTxVal);

                        var isRunning = (parts[0] === "1");
                        if (isRunning) {
                            var ipText = document.getElementById("widget-ip-text");
                            if (ipText && (ipText.innerText === "Offline" || ipText.innerText === "Loading...")) {
                                if (typeof window.forceCheckIP === "function") window.forceCheckIP();
                            }
                        } else {
                            if (typeof window.setOfflineUI === "function") window.setOfflineUI();
                        }
                    }
                }
            };
            xhr.send();
        }

        function updateLog() {
            if (document.getElementById('log-container').style.display === 'none') return;
            var xhr = new XMLHttpRequest();
            xhr.open('GET', ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "get_log") .. [=[', true);
            xhr.onreadystatechange = function () {
                if (xhr.readyState == 4 && xhr.status == 200) {
                    var box = document.getElementById('log_box');
                    if (!box) return;
                    var isScrolledToBottom = (box.scrollHeight - box.clientHeight <= box.scrollTop + 5);

                    var lines = xhr.responseText.split('\n');
                    var formattedLines = [];
                    for (var i = 0; i < lines.length; i++) {
                        if (lines[i].trim() === "") continue;
                        var processedLine = lines[i].replace(
                            /(\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\])/g,
                            '<span style="color: #3C86AB">$1</span>'
                        );
                        formattedLines.push('<span>' + processedLine + '</span>');
                    }
                    box.innerHTML = formattedLines.join('\n');
                    if (isScrolledToBottom) box.scrollTop = box.scrollHeight;
                }
            };
            xhr.send();
        }

        window.clearLog = function() {
            var box = document.getElementById('log_box');
            if (box) box.innerHTML = "";
            var xhr = new XMLHttpRequest();
            xhr.open('GET', ']=] .. luci.dispatcher.build_url("admin", "services", "passwall-ssh", "clear_log") .. [=[', true);
            xhr.onreadystatechange = function() {
                if (xhr.readyState === 4 && xhr.status === 200) {
                    if (box) box.innerHTML = "";
                }
            };
            xhr.send();
        };

        window.copyLog = function() {
            var box = document.getElementById('log_box');
            var btn = document.getElementById('btn-copy-log');
            if (!box || !btn) return;

            var textToCopy = box.innerText;

            var showSuccess = function() {
                var originalText = btn.innerText;
                btn.innerText = "Copied!";
                btn.style.backgroundColor = "#28a745";
                btn.style.color = "#fff";
                setTimeout(function() {
                    btn.innerText = originalText;
                    btn.style.backgroundColor = "";
                    btn.style.color = "";
                }, 2000);
            };

            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(textToCopy).then(showSuccess).catch(function(err) {
                    console.error("Failed to copy logs:", err);
                });
            } else {
                var textArea = document.createElement("textarea");
                textArea.value = textToCopy;
                textArea.style.position = "fixed";
                textArea.style.top = "-9999px";
                textArea.style.left = "-9999px";
                document.body.appendChild(textArea);

                textArea.focus();
                textArea.select();

                try {
                    var successful = document.execCommand('copy');
                    if (successful) showSuccess();
                } catch (err) {
                    console.error('Browser does not support automatic copy', err);
                    alert("Failed to copy logs.");
                }

                document.body.removeChild(textArea);
            }
        };

        function initPasswallUI() {
            var requestedTab = 'main';
            var tabHashMatch = (window.location.hash || '').match(/^#tab=(main|dns|config|update|log)$/);
            if (tabHashMatch) {
                requestedTab = tabHashMatch[1];
            } else {
                try { requestedTab = sessionStorage.getItem('passwall_active_tab') || 'main'; } catch (e) {}
            }

            var profileSel = document.querySelector('#cbi-passwall-ssh-main-selected_profile select');
            if (profileSel && profileSel.dataset.pwBound !== '1') {
                profileSel.dataset.pwBound = '1';
                profileSel.addEventListener('change', syncProfileModeUI);
                profileSel.addEventListener('input', syncProfileModeUI);
            }

            syncProfileModeUI();
            switchTab(requestedTab);
        }

        document.addEventListener('DOMContentLoaded', function() {
            initPasswallUI();
            checkServicesLoop();
            window.forceCheckIP();
            startConnTimer();
            checkUpdateStatus();
        });

        window.addEventListener('load', syncProfileModeUI);
        window.addEventListener('pageshow', initPasswallUI);

        setInterval(checkServicesLoop, 3000);
        setInterval(updateLog, 2000);
    </script>
    ]=]
end

-- ==========================================
-- SECTION MAIN & DNS
-- ==========================================
s = m:section(NamedSection, "main", "sshtls", "<span id='marker-main'></span>")
s.addremove = false

enabled = s:option(Flag, "enabled", translate("Main switch"))
enabled.default = "0"
enabled.rmempty = false

sel = s:option(ListValue, "selected_profile", translate("Profile"))
sel.default = ""
sel:value("", "-- Select Profile --")
m.uci:foreach("passwall-ssh", "profile", function(p)
    if p['.name'] then
        local ptype = p.type
        local badge = "[SSH]"
        if ptype == "slowdns" then
            badge = "[SlowDNS]"
        elseif ptype == "udpcustom" then
            badge = "[UDP]"
        end
        local display_name = (p.alias and p.alias ~= "") and p.alias or p['.name']
        sel:value(p['.name'], badge .. " " .. display_name)
    end
end)

hostkey_pin = s:option(Flag, "hostkey_pin", translate("SSH Host Pinned"),
    translate("Verify the SSH server host key fingerprint to protect against Man-in-the-Middle (MITM) attacks."))
hostkey_pin.default = "0"
hostkey_pin.rmempty = false

allow_insecure = s:option(Flag, "allow_insecure", translate("Allow Insecure"),
    translate("Skip TLS certificate verification when connecting over TLS (enable only for self-signed or mismatched certificates)."))
allow_insecure.default = "0"
allow_insecure.rmempty = false

udp_allow_insecure = s:option(Flag, "udp_allow_insecure", translate("Allow Insecure"),
    translate("Skip TLS/QUIC certificate verification for UDP Custom (enable only for self-signed or mismatched certificates)."))
udp_allow_insecure.default = "0"
udp_allow_insecure.rmempty = false

debug_log = s:option(Flag, "debug_log", translate("Debug Logging"),
    translate("Show detailed UDP Custom diagnostic output in the LuCI Log tab. Keep disabled during normal use."))
debug_log.default = "0"
debug_log.rmempty = false

dns_proto = s:option(ListValue, "dns_proto", translate("DNS Protocol"))
dns_proto:value("UDP", "UDP")
dns_proto:value("TCP", "TCP")
dns_proto:value("DoT", "DoT (TLS)")
dns_proto:value("DoH", "DoH (HTTPS)")
dns_proto:value("DoQ", "QUIC (DoQ)")
dns_proto:value("DoH3", "HTTP/3 (DoH3)")
dns_proto.default = "UDP"

dns_ip = s:option(Value, "dns_ip", "DNS Server :", "Select from the list or enter manually")
dns_ip:depends("dns_proto", "UDP")
dns_ip:depends("dns_proto", "TCP")
dns_ip:depends("dns_proto", "DoT")
dns_ip:depends("dns_proto", "DoQ")
dns_ip:value("1.1.1.1", "1.1.1.1 (Cloudflare)")
dns_ip:value("8.8.8.8", "8.8.8.8 (Google)")
dns_ip:value("9.9.9.9", "9.9.9.9 (Quad9)")
dns_ip.default = "1.1.1.1"

dns_url = s:option(Value, "dns_url", "DNS Server :", "Select from the list or enter manually")
dns_url:depends("dns_proto", "DoH")
dns_url:depends("dns_proto", "DoH3")
dns_url:value("cloudflare-dns.com/dns-query", "Cloudflare")
dns_url:value("dns.google/dns-query", "Google")
dns_url:value("dns.quad9.net/dns-query", "Quad9")
dns_url.default = "cloudflare-dns.com/dns-query"

-- ==========================================
-- SECTION CONFIG (Unified Profile List)
-- ==========================================
conf = m:section(TypedSection, "profile", "<span id='marker-config'></span>")
conf.template = "cbi/tblsection"
conf.addremove = true
conf.anonymous = true

function conf.remove(self, section)
    local active_prof = m.uci:get("passwall-ssh", "main", "selected_profile")
    local was_enabled = m.uci:get("passwall-ssh", "main", "enabled")
    local deleted_active = (active_prof == section)

    if deleted_active then
        m.uci:set("passwall-ssh", "main", "selected_profile", "")
        m.uci:set("passwall-ssh", "main", "enabled", "0")
    end

    TypedSection.remove(self, section)
    m.uci:save("passwall-ssh")
    m.uci:commit("passwall-ssh")

    if deleted_active and was_enabled == "1" then
        sys.call("/etc/init.d/passwall-ssh stop >/dev/null 2>&1 &")
    end

    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "passwall-ssh") .. "#tab=config")
end

conf.extedit = luci.dispatcher.build_url("admin", "services", "passwall-ssh", "edit", "%s")

function conf.create(self, section)
    local uuid = sys.exec("cat /proc/sys/kernel/random/uuid 2>/dev/null"):gsub("%s+", "")
    if uuid == "" then
        math.randomseed(os.time())
        uuid = string.format("%04x%04x", os.time() % 65536, math.random(0, 65535))
    end
    local random_id = "p_" .. string.sub(uuid, 1, 8)

    m.uci:section("passwall-ssh", "profile", random_id, {
        type = "ssh"
    })

    m.uci:save("passwall-ssh")
    m.uci:commit("passwall-ssh")

    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "passwall-ssh", "edit", random_id))
end

type_list = conf:option(DummyValue, "type", "Type")
function type_list.cfgvalue(self, section)
    local t = m.uci:get("passwall-ssh", section, "type") or "ssh"
    if t == "slowdns" then return "SlowDNS" end
    if t == "udpcustom" then return "UDP Custom" end
    return "SSH HTTP"
end

name_list = conf:option(DummyValue, "alias", "Name")
function name_list.cfgvalue(self, section)
    return m.uci:get("passwall-ssh", section, "alias") or section
end

host_list = conf:option(DummyValue, "host", "Address")
function host_list.cfgvalue(self, section)
    local t = m.uci:get("passwall-ssh", section, "type") or "ssh"
    if t == "slowdns" then
        return m.uci:get("passwall-ssh", section, "dnstt_domain") or "-"
    elseif t == "udpcustom" then
        return m.uci:get("passwall-ssh", section, "server") or "-"
    end
    return m.uci:get("passwall-ssh", section, "host") or "-"
end

host_port_list = conf:option(DummyValue, "host_port", "Port / Info")
function host_port_list.cfgvalue(self, section)
    local t = m.uci:get("passwall-ssh", section, "type") or "ssh"
    if t == "slowdns" then
        return m.uci:get("passwall-ssh", section, "dns_transport") or "UDP"
    elseif t == "udpcustom" then
        return m.uci:get("passwall-ssh", section, "ports") or "1-65535"
    end
    return m.uci:get("passwall-ssh", section, "host_port") or "-"
end

username_list = conf:option(DummyValue, "username", "Username")
function username_list.cfgvalue(self, section)
    return m.uci:get("passwall-ssh", section, "username") or "-"
end

-- Dedicated page-level Save & Apply button
local action_sec = m:section(SimpleSection)
local save_apply = action_sec:option(DummyValue, "_save_apply")
save_apply.rawhtml = true
save_apply.cfgvalue = function()
    return [[
        <div class="save-apply-wrapper">
            <button type="button" class="cbi-button cbi-button-apply pw-save-apply"
                onclick="cbi_submit(this, 'custom_save_apply')">Save &amp; Apply</button>
        </div>
        <script type="text/javascript">
            if (typeof syncProfileModeUI === 'function') syncProfileModeUI();
        </script>
    ]]
end

return m
