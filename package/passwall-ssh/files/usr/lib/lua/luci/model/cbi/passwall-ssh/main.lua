local fs = require "nixio.fs"
local sys = require "luci.sys"

m = Map("passwall-ssh")

if not m.uci:get("passwall-ssh", "main") then
    m.uci:section("passwall-ssh", "sshtls", "main", {
        enabled = "0",
        hostkey_pin = "0",
        allow_insecure = "0",
        dns_proto = "UDP",
        dns_ip = "1.1.1.1"
    })
    m.uci:save("passwall-ssh")
    m.uci:commit("passwall-ssh")
end

-- SlowDNS has its own UCI package.
local slowdns_conf_path = m.uci:get_confdir() .. "/passwall-ssh-slowdns"
if fs.stat(slowdns_conf_path, "type") ~= "reg" then
    fs.writefile(slowdns_conf_path, "config slowdns 'SlowDNS'\n")
end

local slowdns_uci = require("luci.model.uci").cursor()
slowdns_uci:load("passwall-ssh-slowdns")
m.uci:load("passwall-ssh-slowdns")
m:chain("passwall-ssh-slowdns")

-- UDP Custom has its own UCI package (section name MUST NOT contain '-' for rpcd/libuci).
local udpcustom_conf_path = m.uci:get_confdir() .. "/passwall-ssh-udpcustom"
local raw_udp_conf = fs.readfile(udpcustom_conf_path)
if not raw_udp_conf then
    fs.writefile(udpcustom_conf_path, table.concat({
        "config udpcustom 'udp_custom'",
        "\toption enabled '0'",
        "\toption server ''",
        "\toption ports '1-65535'",
        "\toption sni ''",
        "\toption allow_insecure '0'",
        "\toption username ''",
        "\toption password ''",
        "\toption send_bps '2500000'",
        "\toption recv_bps '1875000'",
        "\toption receive_window_mib '16'",
        "\toption connection_receive_window_mib '40'",
        "\toption udp_idle_timeout_sec '30'",
        "\toption disable_pmtud '0'",
        "\toption debug_log '0'",
        ""
    }, "\n"))
elseif raw_udp_conf:find("UDP%-Custom") then
    raw_udp_conf = raw_udp_conf:gsub("(['\"])UDP%-Custom%1", "'udp_custom'")
    raw_udp_conf = raw_udp_conf:gsub("UDP%-Custom", "udp_custom")
    fs.writefile(udpcustom_conf_path, raw_udp_conf)
end

local udpcustom_uci = require("luci.model.uci").cursor()
udpcustom_uci:load("passwall-ssh-udpcustom")
m.uci:load("passwall-ssh-udpcustom")
m:chain("passwall-ssh-udpcustom")

local function format_mbps_from_bytes_per_sec(bytes_per_sec_str, default_bytes_per_sec)
    local bytes_per_sec = tonumber(bytes_per_sec_str)
    if not bytes_per_sec or bytes_per_sec < 0 then
        bytes_per_sec = tonumber(default_bytes_per_sec)
    end
    local mbps = (bytes_per_sec * 8) / 1000000
    if mbps == math.floor(mbps) then
        return string.format("%.0f", mbps)
    end
    return (string.format("%.4f", mbps):gsub("0+$", ""):gsub("%.$", ""))
end

local function parse_mbps_to_bytes_per_sec(val, default_bytes_per_sec)
    val = tostring(val or ""):gsub(",", "."):match("^%s*(.-)%s*$")
    local mbps = tonumber(val)
    if not mbps or mbps < 0 then
        return default_bytes_per_sec
    end
    local bytes_per_sec = math.floor((mbps * 1000000 / 8) + 0.5)
    if bytes_per_sec > 999999999999 then bytes_per_sec = 999999999999 end
    return string.format("%.0f", bytes_per_sec)
end

m.on_before_save = function(self)
    local requested_mode = luci.http.formvalue("transport_mode_selection")
    if requested_mode ~= "slowdns" and requested_mode ~= "udpcustom" then
        requested_mode = "ssh"
    end

    local stored_mode = self.uci:get("passwall-ssh", "main", "transport_mode") or "ssh"
    if stored_mode ~= requested_mode then
        self.uci:set("passwall-ssh", "main", "transport_mode", requested_mode)
    end

    if requested_mode == "slowdns" then
        local function form_value(name, option)
            local value = luci.http.formvalue(name)
            if value == nil then
                value = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", option)
            end
            return tostring(value or "")
        end

        local sd_enabled = luci.http.formvalue("slowdns_enabled") == "1" and "1" or "0"
        local password = luci.http.formvalue("slowdns_SSH_PASSWORD")
        if password == nil or password == "" then
            password = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", "SSH_PASSWORD") or ""
        end

        local dns_resolver = form_value("slowdns_DNS_RESOLVER", "DNS_RESOLVER")
        if dns_resolver == "" or dns_resolver:match("^https?://") then
            dns_resolver = form_value("slowdns_DNS_UDP_IP", "DNS_UDP_IP")
        end
        if dns_resolver == "" or dns_resolver:match("^https?://") then dns_resolver = "1.1.1.1" end

        local slowdns_values = {
            enabled = sd_enabled,
            DNS_RESOLVER = dns_resolver,
            DNS_UDP_IP = dns_resolver,
            Type_DNS = form_value("slowdns_Type_DNS", "Type_DNS"),
            DNSTT_DOMAIN = form_value("slowdns_DNSTT_DOMAIN", "DNSTT_DOMAIN"),
            DNSTT_SERVER_PUBLIC_KEY = form_value("slowdns_DNSTT_SERVER_PUBLIC_KEY", "DNSTT_SERVER_PUBLIC_KEY"),
            SSH_USERNAME = form_value("slowdns_SSH_USERNAME", "SSH_USERNAME"),
            SSH_PASSWORD = tostring(password)
        }

        if not self.uci:get("passwall-ssh-slowdns", "SlowDNS") then
            self.uci:section("passwall-ssh-slowdns", "slowdns", "SlowDNS", {})
        end

        self.uci:delete("passwall-ssh-slowdns", "SlowDNS", "SSH_HOST")
        self.uci:delete("passwall-ssh-slowdns", "SlowDNS", "SSH_PORT")

        for option, value in pairs(slowdns_values) do
            local current = self.uci:get("passwall-ssh-slowdns", "SlowDNS", option)
            if current == nil or tostring(current) ~= tostring(value) then
                self.uci:set("passwall-ssh-slowdns", "SlowDNS", option, value)
            end
        end
    elseif requested_mode == "udpcustom" then
        local function trim(val)
            return tostring(val or ""):match("^%s*(.-)%s*$")
        end

        local function udp_form_value(name, option, default)
            local value = luci.http.formvalue(name)
            if value == nil then
                value = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", option)
            end
            if value == nil then
                value = default or ""
            end
            return trim(value)
        end

        local function udp_bps_from_mbps_form(form_name, option, default_bps)
            local raw_mbps = luci.http.formvalue(form_name)
            if raw_mbps == nil then
                local existing = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", option)
                if existing and tostring(existing):match("^%d+$") then
                    return tostring(existing)
                end
                return default_bps
            end
            return parse_mbps_to_bytes_per_sec(raw_mbps, default_bps)
        end

        local function sanitize_int(val, default, min_val, max_val)
            val = trim(val)
            if val == "" or not val:match("^%d+$") then
                return default
            end
            local n = tonumber(val)
            if not n or n < min_val or n > max_val then
                return default
            end
            return string.format("%.0f", n)
        end

        local form_submitted = (luci.http.formvalue("udpcustom_form_submit") == "1")
        local enabled_val = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "enabled") or "0"
        local insecure_val = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "allow_insecure") or "0"
        local pmtud_val = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "disable_pmtud") or "0"
        local debug_log_val = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "debug_log") or "0"
        if form_submitted then
            enabled_val = luci.http.formvalue("udpcustom_enabled") == "1" and "1" or "0"
            insecure_val = luci.http.formvalue("udpcustom_allow_insecure") == "1" and "1" or "0"
            pmtud_val = luci.http.formvalue("udpcustom_disable_pmtud") == "1" and "1" or "0"
            debug_log_val = luci.http.formvalue("udpcustom_debug_log") == "1" and "1" or "0"
        end

        local password = luci.http.formvalue("udpcustom_password")
        if password == nil or password == "" then
            password = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "password") or ""
        end

        local ports_val = udp_form_value("udpcustom_ports", "ports", "1-65535")
        if ports_val == "" then ports_val = "1-65535" end

        local stream_window_val = sanitize_int(
            udp_form_value("udpcustom_receive_window_mib", "receive_window_mib", "16"),
            "16", 1, 16)
        local connection_window_val = sanitize_int(
            udp_form_value("udpcustom_connection_receive_window_mib",
                "connection_receive_window_mib", "40"), "40", 1, 64)
        if tonumber(connection_window_val) < tonumber(stream_window_val) then
            connection_window_val = stream_window_val
        end

        local udp_values = {
            enabled = enabled_val,
            server = udp_form_value("udpcustom_server", "server", ""),
            ports = ports_val,
            sni = udp_form_value("udpcustom_sni", "sni", ""),
            allow_insecure = insecure_val,
            username = udp_form_value("udpcustom_username", "username", ""),
            password = tostring(password),
            send_bps = udp_bps_from_mbps_form("udpcustom_send_mbps", "send_bps", "2500000"),
            recv_bps = udp_bps_from_mbps_form("udpcustom_recv_mbps", "recv_bps", "1875000"),
            receive_window_mib = stream_window_val,
            connection_receive_window_mib = connection_window_val,
            udp_idle_timeout_sec = sanitize_int(
                udp_form_value("udpcustom_udp_idle_timeout_sec", "udp_idle_timeout_sec", "30"), "30", 30, 300),
            disable_pmtud = pmtud_val,
            debug_log = debug_log_val
        }

        if not self.uci:get("passwall-ssh-udpcustom", "udp_custom") then
            self.uci:section("passwall-ssh-udpcustom", "udpcustom", "udp_custom", {})
        end

        for option, value in pairs(udp_values) do
            local current = self.uci:get("passwall-ssh-udpcustom", "udp_custom", option)
            if current == nil or tostring(current) ~= tostring(value) then
                local ok, set_err = self.uci:set("passwall-ssh-udpcustom", "udp_custom", option, value)
                if not ok then
                    m.errmessage = "Failed to write option " .. option .. ": " .. tostring(set_err or "unknown error")
                end
            end
        end
    end
end

m.on_after_save = function(self)
    if luci.http.formvalue("custom_save_apply") ~= "1" then
        return
    end

    local selected_mode = luci.http.formvalue("transport_mode_selection") or
        self.uci:get("passwall-ssh", "main", "transport_mode") or "ssh"

    if selected_mode == "slowdns" then
        local ok, err = self.uci:commit("passwall-ssh-slowdns")
        if not ok then
            sys.call("logger -t passwall-ssh 'Failed to commit passwall-ssh-slowdns'")
            m.errmessage = "Failed to save SlowDNS configuration: " .. tostring(err or "unknown error")
            return
        end
    elseif selected_mode == "udpcustom" then
        local ok, err = self.uci:commit("passwall-ssh-udpcustom")
        if not ok then
            sys.call("logger -t passwall-ssh 'Failed to commit passwall-ssh-udpcustom'")
            m.errmessage = "Failed to save UDP Custom configuration: " .. tostring(err or "unknown error")
            return
        end
    end

    local ok_main, err_main = self.uci:commit("passwall-ssh")
    if not ok_main then
        sys.call("logger -t passwall-ssh 'Failed to commit passwall-ssh'")
        m.errmessage = "Failed to save Passwall-SSH configuration: " .. tostring(err_main or "unknown error")
        return
    end

    local mode_enabled = "0"
    if selected_mode == "slowdns" then
        mode_enabled = self.uci:get("passwall-ssh-slowdns", "SlowDNS", "enabled") or "0"
    elseif selected_mode == "udpcustom" then
        mode_enabled = self.uci:get("passwall-ssh-udpcustom", "udp_custom", "enabled") or "0"
    else
        mode_enabled = self.uci:get("passwall-ssh", "main", "enabled") or "0"
    end

    sys.call("mkdir -p /tmp/etc")
    if mode_enabled == "1" then
        sys.call("echo STARTING > /tmp/etc/passwall-ssh.state")
    else
        sys.call("echo STOPPING > /tmp/etc/passwall-ssh.state")
    end
    sys.call("/etc/init.d/passwall-ssh enable >/dev/null 2>&1")
    sys.call("/etc/init.d/passwall-ssh restart >/dev/null 2>&1 &")

    local active_tab = luci.http.formvalue("active_tab_selection") or ""
    local allowed_tabs
    if selected_mode == "slowdns" then
        allowed_tabs = { slowdns = true, update = true, log = true }
    elseif selected_mode == "udpcustom" then
        allowed_tabs = { udpcustom = true, update = true, log = true }
    else
        allowed_tabs = { main = true, dns = true, config = true, update = true, log = true }
    end

    if not allowed_tabs[active_tab] then
        if selected_mode == "slowdns" then
            active_tab = "slowdns"
        elseif selected_mode == "udpcustom" then
            active_tab = "udpcustom"
        else
            active_tab = "main"
        end
    end

    local page_url = luci.dispatcher.build_url("admin", "services", "passwall-ssh")
    luci.http.redirect(page_url .. "#tab=" .. active_tab)
end

local active_profile_id = m.uci:get("passwall-ssh", "main", "selected_profile")
local ssh_profile_name = "No Profile"

if active_profile_id and active_profile_id ~= "" then
    ssh_profile_name = m.uci:get("passwall-ssh", active_profile_id, "alias") or active_profile_id
end

local active_transport_mode = m.uci:get("passwall-ssh", "main", "transport_mode") or "ssh"
local active_profile = active_transport_mode == "slowdns" and "SlowDNS" or
    (active_transport_mode == "udpcustom" and "UDP Custom" or ssh_profile_name)

local initial_service_state = fs.readfile("/tmp/etc/passwall-ssh.state") or ""
initial_service_state = string.upper(initial_service_state:gsub("%s+", ""))
if initial_service_state == "" then initial_service_state = "STOPPED" end
local initial_service_locked = (
    initial_service_state == "STARTING" or
    initial_service_state == "RUNNING" or
    initial_service_state == "CONNECTED" or
    initial_service_state == "STOPPING"
)

local function slowdns_html_escape(value)
    value = tostring(value or "")
    value = value:gsub("&", "&amp;")
    value = value:gsub("<", "&lt;")
    value = value:gsub(">", "&gt;")
    value = value:gsub('"', "&quot;")
    value = value:gsub("'", "&#39;")
    return value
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

-- ==========================================
-- TOP STATUS PANEL & CUSTOM TABS
-- ==========================================
local top_sec = m:section(SimpleSection)
local header_ui = top_sec:option(DummyValue, "_header")
header_ui.rawhtml = true
header_ui.cfgvalue = function()
    local initial_mode = active_transport_mode == "slowdns" and "slowdns" or
        (active_transport_mode == "udpcustom" and "udpcustom" or "ssh")
    local function uc(option, default)
        local value = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", option)
        if value == nil or value == "" then value = default or "" end
        return slowdns_html_escape(value)
    end
    local udp_enabled = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "enabled") or "0"
    local udp_insecure = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "allow_insecure") or "0"
    local udp_disable_pmtud = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "disable_pmtud") or "0"
    local udp_debug_log = udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "debug_log") or "0"
    local udp_send_mbps = slowdns_html_escape(format_mbps_from_bytes_per_sec(
        udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "send_bps"), "2500000"))
    local udp_recv_mbps = slowdns_html_escape(format_mbps_from_bytes_per_sec(
        udpcustom_uci:get("passwall-ssh-udpcustom", "udp_custom", "recv_bps"), "1875000"))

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

    #stats-widget-container { justify-content: space-between !important; margin-bottom: 20px; display: flex; width: 100%; }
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
        border: 1px solid rgba(128, 128, 128, 0.3);
        background: rgba(128, 128, 128, 0.08);
        color: inherit !important;
        text-decoration: none !important;
        font-size: 12px;
        font-weight: 600;
        transition: background-color .18s ease, border-color .18s ease, color .18s ease;
    }
    .github-release-link:hover {
        background: #1689d7;
        border-color: #1689d7;
        color: #ffffff !important;
    }

    .hide-main-fields #cbi-passwall-ssh-main-enabled,
    .hide-main-fields #cbi-passwall-ssh-main-selected_profile,
    .hide-main-fields #cbi-passwall-ssh-main-hostkey_pin,
    .hide-main-fields #cbi-passwall-ssh-main-allow_insecure { display: none !important; }

    .hide-dns-fields #cbi-passwall-ssh-main-dns_proto,
    .hide-dns-fields #cbi-passwall-ssh-main-dns_ip,
    .hide-dns-fields #cbi-passwall-ssh-main-dns_url { display: none !important; }

    .hide-slowdns-fields #cbi-passwall-ssh-main-_slowdns_settings { display: none !important; }

    #slowdns-settings-panel .cbi-value { display: flex; align-items: flex-start; }
    #slowdns-settings-panel .cbi-value-title { width: 25%; min-width: 145px; }
    #slowdns-settings-panel .cbi-value-field { flex: 1; min-width: 0; }
    #slowdns-settings-panel input[type="text"],
    #slowdns-settings-panel input[type="password"],
    #slowdns-settings-panel select { width: 100%; max-width: 360px; box-sizing: border-box; }

    /* ===== UDP CUSTOM FULL-WIDTH FORM ===== */
    .pw-udpcustom-card {
        width: 100%;
        box-sizing: border-box;
        margin-top: 12px;
        padding: 18px 20px 10px 20px;
        border: 1px solid rgba(128, 128, 128, 0.22);
        border-radius: 6px;
        background: rgba(128, 128, 128, 0.03);
    }
    .pw-udpcustom-banner {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 10px;
        padding: 12px 16px;
        margin-bottom: 16px;
        border-radius: 6px;
        border: 1px solid rgba(128, 128, 128, 0.22);
        border-left: 4px solid #1689d7;
        background: rgba(128, 128, 128, 0.05);
    }
    .pw-udpcustom-title { font-size: 15px; font-weight: 700; margin: 0 0 2px 0; }
    .pw-udpcustom-sub { font-size: 12.5px; opacity: 0.78; margin: 0; }
    .pw-udpcustom-badge {
        display: inline-flex;
        align-items: center;
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 11.5px;
        font-weight: 700;
        background: rgba(22, 137, 215, 0.14);
        color: #1689d7;
        border: 1px solid rgba(22, 137, 215, 0.35);
        white-space: nowrap;
    }
    .pw-udpcustom-divider {
        border-top: 1px solid rgba(128, 128, 128, 0.18);
        margin: 12px 0;
        width: 100%;
    }
    .pw-adv-toggle-row {
        display: flex;
        align-items: center;
        border-top: 1px solid rgba(128, 128, 128, 0.22);
        margin: 14px 0 10px 0;
        padding-top: 12px;
        width: 100%;
    }
    .pw-adv-toggle-btn {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 12px;
        border-radius: 4px;
        border: 1px solid rgba(128, 128, 128, 0.28);
        background: rgba(128, 128, 128, 0.08);
        color: inherit;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        transition: background-color .18s ease, border-color .18s ease;
    }
    .pw-adv-toggle-btn:hover {
        background: rgba(22, 137, 215, 0.12);
        border-color: rgba(22, 137, 215, 0.45);
    }
    .pw-adv-arrow {
        font-size: 11px;
        display: inline-block;
        width: 12px;
        text-align: center;
    }
    #udpcustom-advanced-panel {
        padding-top: 6px;
    }
    #udpcustom-settings-panel .cbi-value {
        display: flex;
        align-items: flex-start;
        margin-bottom: 12px;
    }
    #udpcustom-settings-panel .cbi-value-title {
        width: 25%;
        min-width: 145px;
        font-weight: 600;
        padding-top: 6px;
        text-align: left;
    }
    #udpcustom-settings-panel .cbi-value-field {
        flex: 1;
        min-width: 0;
    }
    #udpcustom-settings-panel input[type="text"],
    #udpcustom-settings-panel input[type="password"] {
        width: 100%;
        max-width: 360px;
        box-sizing: border-box;
        border-radius: 4px;
    }
    #udpcustom-settings-panel input[type="checkbox"] {
        margin-top: 7px;
        cursor: pointer;
    }
    #udpcustom-settings-panel .cbi-value-description {
        opacity: 0.72;
        font-size: 12px;
        margin-top: 4px;
    }
    #udpcustom-settings-panel .pw-pass-wrap {
        display: flex;
        align-items: center;
        gap: 6px;
        width: 100%;
        max-width: 360px;
        box-sizing: border-box;
    }
    #udpcustom-settings-panel .pw-pass-wrap input {
        flex: 1 1 auto;
        min-width: 0;
        max-width: none !important;
    }
    #udpcustom-settings-panel .pw-pass-toggle {
        flex: 0 0 auto;
        padding: 5px 10px;
        font-size: 12px;
        font-weight: 600;
        border-radius: 4px;
        border: 1px solid rgba(128, 128, 128, 0.32);
        background: rgba(128, 128, 128, 0.12);
        color: inherit;
        cursor: pointer;
        line-height: 1.3;
    }
    #udpcustom-settings-panel .pw-pass-toggle:hover {
        background: rgba(128, 128, 128, 0.22);
    }

    .cbi-button-reset { display: none !important; }
    .slowdns-save-apply {
        min-width: 0; min-height: 0; padding: 6px 14px !important;
        font-size: 13px; line-height: 1.35; font-weight: 600;
        border-width: 1px; border-radius: 3px;
    }
    .save-apply-wrapper { display:flex; justify-content:flex-end; width:100%; margin:20px 0 10px 0; box-sizing: border-box; }

    @media screen and (max-width: 600px) {
        .pw-udpcustom-card { padding: 12px 14px 8px 14px; }
        #slowdns-settings-panel .cbi-value,
        #udpcustom-settings-panel .cbi-value { display: block; }
        #slowdns-settings-panel .cbi-value-title,
        #udpcustom-settings-panel .cbi-value-title { width: auto; display: block; margin-bottom: 5px; padding-top: 0; text-align: left; }
        #udpcustom-settings-panel .cbi-value-field { margin-left: 0 !important; width: 100%; }
        #udpcustom-settings-panel input[type="text"],
        #udpcustom-settings-panel input[type="password"],
        #udpcustom-settings-panel .pw-pass-wrap { max-width: 100%; }
        #cbi-passwall-ssh-main .cbi-value-title { float: none; width: auto; text-align: left; display: block; margin-bottom: 5px; }
        #cbi-passwall-ssh-main .cbi-value-field { margin-left: 0 !important; width: 100%; }
        #cbi-passwall-ssh-main select,
        #cbi-passwall-ssh-main input[type="text"] { max-width: 100%; box-sizing: border-box; }
        .save-apply-wrapper { justify-content: center; }
    }

    .slowdns-fields-view #cbi-passwall-ssh-main-enabled,
    .slowdns-fields-view #cbi-passwall-ssh-main-selected_profile { display: none !important; }

    .connection-mode-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 12px;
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
    .connection-mode-center {
        flex: 0 0 auto;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-wrap: wrap;
        gap: 12px;
        max-width: 100%;
    }
    .connection-mode-spacer {
        flex: 1 1 0;
        min-width: 0;
    }
    .connection-mode-title {
        font-weight: bold;
        font-size: 13px;
        white-space: nowrap;
    }
    #connection-mode-selector.mode-segmented {
        display: inline-flex;
        align-items: center;
        flex-wrap: nowrap;
        width: auto;
        max-width: 100%;
        gap: 4px;
        padding: 4px;
        border-radius: 8px;
        background: rgba(128, 128, 128, 0.12);
        border: 1px solid rgba(128, 128, 128, 0.28);
        box-sizing: border-box;
    }
    #connection-mode-selector .mode-seg-btn {
        appearance: none;
        -webkit-appearance: none;
        flex: 0 0 auto;
        width: auto;
        height: auto;
        min-width: 0;
        min-height: 0;
        margin: 0;
        border: none;
        background: transparent;
        color: inherit;
        opacity: 0.78;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.3px;
        padding: 7px 14px;
        border-radius: 6px;
        cursor: pointer;
        transition: background-color .18s ease, color .18s ease, opacity .18s ease, box-shadow .18s ease;
        white-space: nowrap;
        line-height: 1.2;
        box-sizing: border-box;
    }
    #connection-mode-selector .mode-seg-btn:hover:not(:disabled):not(.active) {
        opacity: 1;
        background: rgba(128, 128, 128, 0.14);
    }
    #connection-mode-selector .mode-seg-btn.active {
        background: #1689d7;
        color: #ffffff;
        opacity: 1;
        box-shadow: 0 1px 4px rgba(0, 0, 0, 0.22);
    }
    .connection-mode-row.mode-locked { opacity: .62; }
    #connection-mode-selector .mode-seg-btn:disabled {
        cursor: not-allowed;
        opacity: .65;
    }
    @media screen and (max-width: 960px) {
        .connection-mode-row { flex-direction: column; justify-content: center; text-align: center; }
        .local-ip-box { flex: 0 0 auto; justify-content: center; min-width: 0; }
        .connection-mode-center { flex: 0 0 auto; min-width: 0; }
        .connection-mode-spacer { display: none; }
    }
    @media screen and (max-width: 480px) {
        #connection-mode-selector .mode-seg-btn {
            padding: 6px 10px;
            font-size: 11px;
        }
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
                <span class="p-name" data-ssh-profile="]=] .. slowdns_html_escape(ssh_profile_name) .. [=[">]=] .. slowdns_html_escape(active_profile) .. [=[</span> :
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

        <!-- Connection Mode -->
        <div class="connection-mode-row">
            <div class="local-ip-box">
                <span class="local-ip-label">Local IP :</span>
                <span class="local-ip-val" id="local-ip-val">]=] .. slowdns_html_escape(initial_local_ip) .. [=[</span>
            </div>
            <div class="connection-mode-center">
                <span class="connection-mode-title">Connection Mode :</span>
                <div class="mode-segmented" id="connection-mode-selector" role="group" aria-label="Connection Mode">
                    <button type="button" class="mode-seg-btn" data-mode="ssh" ]=] ..
                        (initial_service_locked and 'disabled="disabled"' or '') .. [=[>SSH HTTP</button>
                    <button type="button" class="mode-seg-btn" data-mode="slowdns" ]=] ..
                        (initial_service_locked and 'disabled="disabled"' or '') .. [=[>SLOWDNS</button>
                    <button type="button" class="mode-seg-btn" data-mode="udpcustom" ]=] ..
                        (initial_service_locked and 'disabled="disabled"' or '') .. [=[>UDP CUSTOM</button>
                </div>
            </div>
            <div class="connection-mode-spacer"></div>
            <input type="hidden" id="transport-mode-selection"
                name="transport_mode_selection" value="]=] .. initial_mode .. [=[" />
            <input type="hidden" id="active-tab-selection"
                name="active_tab_selection" value="]=] .. (initial_mode == "slowdns" and "slowdns" or (initial_mode == "udpcustom" and "udpcustom" or "main")) .. [=[" />
        </div>

        <!-- TOOLBAR TABS -->
        <div class="toolbar-wrapper">
            <ul class="cbi-tabmenu">
                <li id="tab_main" class="active"><a href="javascript:void(0)" onclick="switchTab('main')">Main</a></li>
                <li id="tab_dns"><a href="javascript:void(0)" onclick="switchTab('dns')">DNS</a></li>
                <li id="tab_config"><a href="javascript:void(0)" onclick="switchTab('config')">Profile</a></li>
                <li id="tab_slowdns"><a href="javascript:void(0)" onclick="switchTab('slowdns')">SlowDNS</a></li>
                <li id="tab_udpcustom"><a href="javascript:void(0)" onclick="switchTab('udpcustom')">UDP Custom</a></li>
                <li id="tab_update"><a href="javascript:void(0)" onclick="switchTab('update')">App Update</a></li>
                <li id="tab_log"><a href="javascript:void(0)" onclick="switchTab('log')">Log</a></li>
            </ul>
        </div>

        <!-- UDP Custom Settings (Full-Width) -->
        <div id="udpcustom-container" class="pw-udpcustom-card" style="display: none;">
            <div class="pw-udpcustom-banner">
                <div>
                    <div class="pw-udpcustom-title">UDP Custom Configuration</div>
                    <p class="pw-udpcustom-sub">Configure UDP Custom server, port range, SNI, account credentials, and advanced transport tuning.</p>
                </div>
                <span class="pw-udpcustom-badge">UDP Custom</span>
            </div>

            <div id="udpcustom-settings-panel">
                <input type="hidden" name="udpcustom_form_submit" value="1" />

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_enabled">Main Switch</label>
                    <div class="cbi-value-field">
                        <input type="checkbox" class="cbi-input-checkbox"
                            id="udpcustom_enabled" name="udpcustom_enabled" value="1"]=] ..
                            (udp_enabled == "1" and ' checked="checked"' or "") .. [=[ />
                    </div>
                </div>

                <div class="pw-udpcustom-divider"></div>

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_server">Server :</label>
                    <div class="cbi-value-field">
                        <input type="text" class="cbi-input-text" id="udpcustom_server"
                            name="udpcustom_server" value="]=] .. uc("server") .. [=["
                            placeholder="sg.example.com or 104.2.3.4" autocomplete="off" />
                    </div>
                </div>

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_ports">Port :</label>
                    <div class="cbi-value-field">
                        <input type="text" class="cbi-input-text" id="udpcustom_ports"
                            name="udpcustom_ports" value="]=] .. uc("ports", "1-65535") .. [=["
                            placeholder="1-65535" autocomplete="off" />
                        <div class="cbi-value-description">Single port (e.g. 36712), comma-separated list, or port range such as 1-65535.</div>
                    </div>
                </div>

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_sni">SNI :</label>
                    <div class="cbi-value-field">
                        <input type="text" class="cbi-input-text" id="udpcustom_sni"
                            name="udpcustom_sni" value="]=] .. uc("sni") .. [=["
                            placeholder="Optional - leave blank to use Server" autocomplete="off" />
                    </div>
                </div>

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_allow_insecure">Allow Insecure</label>
                    <div class="cbi-value-field">
                        <input type="checkbox" class="cbi-input-checkbox"
                            id="udpcustom_allow_insecure" name="udpcustom_allow_insecure" value="1"]=] ..
                            (udp_insecure == "1" and ' checked="checked"' or "") .. [=[ />
                        <div class="cbi-value-description">Skip TLS/QUIC certificate verification (enable only for self-signed certificates).</div>
                    </div>
                </div>

                <div class="pw-udpcustom-divider"></div>

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_username">Username :</label>
                    <div class="cbi-value-field">
                        <input type="text" class="cbi-input-text" id="udpcustom_username"
                            name="udpcustom_username" value="]=] .. uc("username") .. [=["
                            placeholder="UDP Custom username" autocomplete="off" />
                    </div>
                </div>

                <div class="cbi-value">
                    <label class="cbi-value-title" for="udpcustom_password">Password :</label>
                    <div class="cbi-value-field">
                        <div class="pw-pass-wrap">
                            <input type="password" class="cbi-input-text" id="udpcustom_password"
                                name="udpcustom_password" value="]=] .. uc("password") .. [=[" autocomplete="new-password"
                                placeholder="Enter password" />
                            <button type="button" class="pw-pass-toggle" onclick="toggleUdpPassword(this)">Show</button>
                        </div>
                    </div>
                </div>

                <!-- Collapsible Advanced Settings -->
                <div class="pw-adv-toggle-row">
                    <button type="button" class="pw-adv-toggle-btn" id="udpcustom-adv-toggle"
                        onclick="toggleUdpAdvanced()" aria-expanded="false">
                        <span class="pw-adv-arrow" id="udpcustom-adv-arrow">&#9654;</span>
                        <span>Advanced Settings</span>
                    </button>
                </div>

                <div id="udpcustom-advanced-panel" style="display: none;">
                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_send_mbps">Upload Limit (Mbps) :</label>
                        <div class="cbi-value-field">
                            <input type="text" inputmode="decimal" class="cbi-input-text"
                                id="udpcustom_send_mbps" name="udpcustom_send_mbps"
                                value="]=] .. udp_send_mbps .. [=[" placeholder="20" />
                            <div class="cbi-value-description">Upload bandwidth limit in Mbps. Default: 20 Mbps.</div>
                        </div>
                    </div>

                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_recv_mbps">Download Limit (Mbps) :</label>
                        <div class="cbi-value-field">
                            <input type="text" inputmode="decimal" class="cbi-input-text"
                                id="udpcustom_recv_mbps" name="udpcustom_recv_mbps"
                                value="]=] .. udp_recv_mbps .. [=[" placeholder="15" />
                            <div class="cbi-value-description">Download bandwidth limit in Mbps. Default: 15 Mbps.</div>
                        </div>
                    </div>

                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_receive_window_mib">Stream Receive Window (MiB) :</label>
                        <div class="cbi-value-field">
                            <input type="text" inputmode="numeric" pattern="[0-9]*" class="cbi-input-text"
                                id="udpcustom_receive_window_mib" name="udpcustom_receive_window_mib"
                                value="]=] .. uc("receive_window_mib", "16") .. [=[" placeholder="16" />
                            <div class="cbi-value-description">QUIC flow-control limit for each stream carrying a proxied TCP connection. Allowed: 1-16 MiB. Default: 16 MiB.</div>
                        </div>
                    </div>

                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_connection_receive_window_mib">Connection Receive Window (MiB) :</label>
                        <div class="cbi-value-field">
                            <input type="text" inputmode="numeric" pattern="[0-9]*" class="cbi-input-text"
                                id="udpcustom_connection_receive_window_mib" name="udpcustom_connection_receive_window_mib"
                                value="]=] .. uc("connection_receive_window_mib", "40") .. [=[" placeholder="40" />
                            <div class="cbi-value-description">Aggregate QUIC flow-control limit shared by all streams in this connection. Allowed: 1-64 MiB; must be at least the per-stream window. Default: 40 MiB.</div>
                        </div>
                    </div>

                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_udp_idle_timeout_sec">UDP Idle Timeout (sec) :</label>
                        <div class="cbi-value-field">
                            <input type="text" inputmode="numeric" pattern="[0-9]*" class="cbi-input-text"
                                id="udpcustom_udp_idle_timeout_sec" name="udpcustom_udp_idle_timeout_sec"
                                value="]=] .. uc("udp_idle_timeout_sec", "30") .. [=[" placeholder="30" />
                            <div class="cbi-value-description">Allowed: 30-300 seconds before closing inactive UDP associations (default: 30).</div>
                        </div>
                    </div>

                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_disable_pmtud">Disable PMTUD</label>
                        <div class="cbi-value-field">
                            <input type="checkbox" class="cbi-input-checkbox"
                                id="udpcustom_disable_pmtud" name="udpcustom_disable_pmtud" value="1"]=] ..
                                (udp_disable_pmtud == "1" and ' checked="checked"' or "") .. [=[ />
                            <div class="cbi-value-description">Disable Path MTU Discovery on the QUIC UDP socket (enable only if packets stall due to MTU issues).</div>
                        </div>
                    </div>

                    <div class="cbi-value">
                        <label class="cbi-value-title" for="udpcustom_debug_log">Debug Logging</label>
                        <div class="cbi-value-field">
                            <input type="checkbox" class="cbi-input-checkbox"
                                id="udpcustom_debug_log" name="udpcustom_debug_log" value="1"]=] ..
                                (udp_debug_log == "1" and ' checked="checked"' or "") .. [=[ />
                            <div class="cbi-value-description">Show detailed UDP Custom diagnostic output in the LuCI Log tab. Keep disabled during normal use.</div>
                        </div>
                    </div>
                </div>
            </div>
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

        window.isFetchingIP = false;
        var startTimeEpoch = 0;
        var timerInterval = null;
        var latestDownloadUrl = "";
        var updateReady = false;
        var serviceLocked = ]=] .. (initial_service_locked and "true" or "false") .. [=[;

        window.toggleUdpPassword = function(btn) {
            var input = document.getElementById('udpcustom_password');
            if (!input) return;
            var isHidden = (input.type === 'password');
            input.type = isHidden ? 'text' : 'password';
            if (btn) btn.textContent = isHidden ? 'Hide' : 'Show';
        };

        window.toggleUdpAdvanced = function() {
            var panel = document.getElementById('udpcustom-advanced-panel');
            var btn = document.getElementById('udpcustom-adv-toggle');
            var arrow = document.getElementById('udpcustom-adv-arrow');
            if (!panel) return;
            var isOpen = (panel.style.display !== 'none');
            panel.style.display = isOpen ? 'none' : 'block';
            if (btn) btn.setAttribute('aria-expanded', isOpen ? 'false' : 'true');
            if (arrow) arrow.innerHTML = isOpen ? '&#9654;' : '&#9660;';
        };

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

        function selectedTransportMode() {
            var modeInput = document.getElementById('transport-mode-selection');
            if (!modeInput) return 'ssh';
            if (modeInput.value === 'slowdns' || modeInput.value === 'udpcustom') {
                return modeInput.value;
            }
            return 'ssh';
        }

        function updateModeLock(state, core) {
            var normalized = String(state || '').toUpperCase();
            var locked = (
                normalized === 'STARTING' ||
                normalized === 'RUNNING' ||
                normalized === 'CONNECTED' ||
                normalized === 'STOPPING'
            ) || core === '1';
            serviceLocked = !!locked;

            var modeRow = document.querySelector('.connection-mode-row');
            var buttons = document.querySelectorAll('#connection-mode-selector .mode-seg-btn');
            Array.prototype.forEach.call(buttons, function(btn) {
                btn.disabled = serviceLocked;
                btn.title = serviceLocked
                    ? 'Stop Passwall-SSH and wait until STOPPED before changing mode.'
                    : 'Select ' + btn.textContent + ' mode.';
                btn.setAttribute('aria-disabled', serviceLocked ? 'true' : 'false');
            });
            if (modeRow) {
                modeRow.classList.toggle('mode-locked', serviceLocked);
            }
        }

        function switchTab(tabName) {
            var mode = selectedTransportMode();
            var slowDnsMode = (mode === 'slowdns');
            var sshMode = (mode === 'ssh');
            var udpCustomMode = (mode === 'udpcustom');
            var visibleTabs = slowDnsMode
                ? ['slowdns', 'update', 'log']
                : (udpCustomMode
                    ? ['udpcustom', 'update', 'log']
                    : ['main', 'dns', 'config', 'update', 'log']);

            if (visibleTabs.indexOf(tabName) === -1) {
                tabName = slowDnsMode ? 'slowdns' : (udpCustomMode ? 'udpcustom' : 'main');
            }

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

            var slowDnsPanel = document.getElementById('slowdns-settings-panel');
            if (slowDnsPanel) {
                var slowDnsInputs = slowDnsPanel.querySelectorAll('input, select');
                Array.prototype.forEach.call(slowDnsInputs, function(input) {
                    input.disabled = !slowDnsMode;
                });
            }

            var udpCustomPanel = document.getElementById('udpcustom-settings-panel');
            if (udpCustomPanel) {
                var udpInputs = udpCustomPanel.querySelectorAll('input, select');
                Array.prototype.forEach.call(udpInputs, function(input) {
                    input.disabled = !udpCustomMode;
                });
            }

            var secMain = findSection('marker-main');
            if (secMain) {
                var mainInputs = secMain.querySelectorAll('input, select');
                Array.prototype.forEach.call(mainInputs, function(input) {
                    if (slowDnsPanel && slowDnsPanel.contains(input)) return;
                    if (input.id === 'transport-mode-selection') return;
                    if (input.name === 'transport_mode_selection') return;
                    input.disabled = !sshMode;
                });
            }

            var profileName = document.querySelector('.p-name');
            if (profileName) {
                profileName.textContent = slowDnsMode
                    ? 'SlowDNS'
                    : (udpCustomMode
                        ? 'UDP Custom'
                        : (profileName.getAttribute('data-ssh-profile') || 'No Profile'));
            }

            ['main', 'dns', 'config', 'slowdns', 'udpcustom', 'update', 'log'].forEach(function(t) {
                var tab = document.getElementById('tab_' + t);
                if (!tab) return;
                tab.classList.remove('active');
                tab.style.display = visibleTabs.indexOf(t) !== -1 ? '' : 'none';
            });

            var activeTab = document.getElementById('tab_' + tabName);
            if (activeTab) activeTab.classList.add('active');

            var secConfig = findSection('marker-config');
            var secUdpCustom = document.getElementById('udpcustom-container');
            var secLog = document.getElementById('log-container');
            var secUpdate = document.getElementById('update-container');
            var saveWrap = document.querySelector('.save-apply-wrapper');

            if (secMain) {
                var showMainSection = (tabName === 'main' || tabName === 'dns' || tabName === 'slowdns');
                secMain.style.display = showMainSection ? 'block' : 'none';
                secMain.classList.remove('hide-main-fields', 'hide-dns-fields',
                                         'hide-slowdns-fields', 'slowdns-fields-view');

                if (tabName === 'main') {
                    secMain.classList.add('hide-dns-fields', 'hide-slowdns-fields');
                } else if (tabName === 'dns') {
                    secMain.classList.add('hide-main-fields', 'hide-slowdns-fields');
                } else if (tabName === 'slowdns') {
                    secMain.classList.add('hide-main-fields', 'hide-dns-fields');
                }
            }

            if (secConfig) secConfig.style.display = (tabName === 'config' && sshMode) ? 'block' : 'none';
            if (secUdpCustom) secUdpCustom.style.display = (tabName === 'udpcustom' && udpCustomMode) ? 'block' : 'none';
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

        window.switchMode = function(mode) {
            if (mode !== 'ssh' && mode !== 'slowdns' && mode !== 'udpcustom') return;

            var modeInput = document.getElementById('transport-mode-selection');
            var buttons = document.querySelectorAll('#connection-mode-selector .mode-seg-btn');

            if (serviceLocked) {
                var savedMode = selectedTransportMode();
                Array.prototype.forEach.call(buttons, function(btn) {
                    btn.classList.toggle('active', btn.getAttribute('data-mode') === savedMode);
                    btn.setAttribute('aria-pressed', btn.getAttribute('data-mode') === savedMode ? 'true' : 'false');
                });
                switchTab(savedMode === 'slowdns' ? 'slowdns' : (savedMode === 'udpcustom' ? 'udpcustom' : 'main'));
                return;
            }

            if (modeInput) modeInput.value = mode;
            Array.prototype.forEach.call(buttons, function(btn) {
                var isActive = (btn.getAttribute('data-mode') === mode);
                btn.classList.toggle('active', isActive);
                btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
            });

            switchTab(mode === 'slowdns' ? 'slowdns' : (mode === 'udpcustom' ? 'udpcustom' : 'main'));
        };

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
                        updateModeLock(parts[10] || '', parts[0]);

                        if (parts.length > 11 && parts[11] !== undefined) {
                            var localIpEl = document.getElementById("local-ip-val");
                            if (localIpEl) localIpEl.textContent = parts[11] || "Offline";
                        }

                        if (parts[3]) {
                            var pName = document.querySelector('.p-name');
                            var curMode = selectedTransportMode();
                            if (pName) {
                                pName.setAttribute('data-ssh-profile', parts[3]);
                                pName.textContent = (curMode === 'slowdns')
                                    ? 'SlowDNS'
                                    : (curMode === 'udpcustom' ? 'UDP Custom' : parts[3]);
                            }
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

        function updateSlowDnsDnsFields() {
            var resolverInput = document.getElementById('slowdns_DNS_RESOLVER');
            var resolverHelp = document.getElementById('slowdns-dns-help');
            var qtypeRow = document.getElementById('slowdns-qtype-row');

            if (qtypeRow) qtypeRow.style.display = '';
            if (resolverInput) resolverInput.placeholder = '1.1.1.1 or resolver.example:53';
            if (resolverHelp) resolverHelp.textContent = 'Enter an IPv4 DNS resolver address or hostname. Port 53 is used when omitted.';
        }

        document.addEventListener('DOMContentLoaded', function() {
            var initialMode = selectedTransportMode();
            var requestedTab = '';
            var tabHashMatch = (window.location.hash || '').match(/^#tab=(main|dns|config|slowdns|udpcustom|update|log)$/);
            if (tabHashMatch) {
                requestedTab = tabHashMatch[1];
            } else {
                try { requestedTab = sessionStorage.getItem('passwall_active_tab') || ''; } catch (e) {}
            }

            var modeButtons = document.querySelectorAll('#connection-mode-selector .mode-seg-btn');
            Array.prototype.forEach.call(modeButtons, function(btn) {
                btn.addEventListener('click', function() {
                    if (serviceLocked) {
                        window.switchMode(selectedTransportMode());
                        return;
                    }
                    window.switchMode(this.getAttribute('data-mode'));
                });
            });

            var udpPanel = document.getElementById('udpcustom-settings-panel');
            if (udpPanel) {
                udpPanel.addEventListener('keydown', function(e) {
                    if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT' &&
                        e.target.type !== 'button' && e.target.type !== 'submit') {
                        e.preventDefault();
                        var btn = document.querySelector('.save-apply-wrapper button');
                        if (btn) cbi_submit(btn, 'custom_save_apply');
                    }
                });
            }

            window.switchMode(initialMode);
            if (requestedTab) switchTab(requestedTab);
            updateSlowDnsDnsFields();
            checkServicesLoop();
            window.forceCheckIP();
            startConnTimer();
            checkUpdateStatus();
        });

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
        local display_name = p.alias or p['.name']
        sel:value(p['.name'], display_name)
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

local function write_ssh_option_only(option)
    local original_write = option.write
    local original_remove = option.remove

    option.write = function(self, section, value)
        local submitted_mode = luci.http.formvalue("transport_mode_selection")
        if submitted_mode ~= "ssh" then
            return
        end

        local current_value = m.uci:get("passwall-ssh", section, self.option)
        if current_value ~= nil and tostring(current_value) == tostring(value) then
            return
        end

        if original_write then
            return original_write(self, section, value)
        end
    end

    option.remove = function(self, section)
        local submitted_mode = luci.http.formvalue("transport_mode_selection")
        if submitted_mode ~= "ssh" then
            return
        end
        if original_remove then
            return original_remove(self, section)
        end
    end
end

write_ssh_option_only(enabled)
write_ssh_option_only(sel)
write_ssh_option_only(hostkey_pin)
write_ssh_option_only(allow_insecure)
write_ssh_option_only(dns_proto)
write_ssh_option_only(dns_ip)
write_ssh_option_only(dns_url)

-- ==========================================
-- SLOWDNS SETTINGS
-- ==========================================
slowdns_settings = s:option(DummyValue, "_slowdns_settings")
slowdns_settings.rawhtml = true
slowdns_settings.cfgvalue = function()
    local function sd(option, default)
        local value = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", option)
        if value == nil then value = default or "" end
        return slowdns_html_escape(value)
    end

    local enabled_value = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", "enabled") or "0"
    local enabled_checked = enabled_value == "1" and ' checked="checked"' or ""
    local selected_qtype = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", "Type_DNS") or "AUTO"
    local selected_dns_resolver = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", "DNS_RESOLVER")
    if not selected_dns_resolver or selected_dns_resolver == "" or selected_dns_resolver:match("^https?://") then
        selected_dns_resolver = slowdns_uci:get("passwall-ssh-slowdns", "SlowDNS", "DNS_UDP_IP") or "1.1.1.1"
    end

    local function qtype_option(value, label)
        local selected = selected_qtype == value and ' selected="selected"' or ""
        return '<option value="' .. value .. '"' .. selected .. '>' .. label .. '</option>'
    end

    return [=[
        <div id="slowdns-settings-panel">
            <input type="hidden" name="slowdns_form_submit" value="1" />

            <div class="cbi-value">
                <label class="cbi-value-title" for="slowdns_enabled">Main Switch</label>
                <div class="cbi-value-field">
                    <input type="checkbox" class="cbi-input-checkbox"
                        id="slowdns_enabled" name="slowdns_enabled" value="1"]=] ..
                        enabled_checked .. [=[ />
                </div>
            </div>

            <div class="cbi-value">
                <label class="cbi-value-title" for="slowdns_DNS_RESOLVER">UDP DNS Resolver :</label>
                <div class="cbi-value-field">
                    <input type="text" class="cbi-input-text"
                        id="slowdns_DNS_RESOLVER" name="slowdns_DNS_RESOLVER"
                        value="]=] .. slowdns_html_escape(selected_dns_resolver) .. [=["
                        placeholder="1.1.1.1" />
                    <div class="cbi-value-description" id="slowdns-dns-help">Enter an IPv4 DNS resolver address or hostname. Port 53 is used when omitted.</div>
                </div>
            </div>

            <div class="cbi-value" id="slowdns-qtype-row">
                <label class="cbi-value-title" for="slowdns_Type_DNS">QTYPE :</label>
                <div class="cbi-value-field">
                    <select class="cbi-input-select" id="slowdns_Type_DNS" name="slowdns_Type_DNS">
                        ]=] ..
                        qtype_option("AUTO", "AUTO") ..
                        qtype_option("NS", "NS") ..
                        qtype_option("TXT", "TXT") ..
                        qtype_option("MX", "MX") ..
                        qtype_option("CNAME", "CNAME") ..
                        qtype_option("NULL", "NULL") ..
                        qtype_option("SRV", "SRV") ..
                        [=[
                    </select>
                </div>
            </div>

            <div class="cbi-value">
                <label class="cbi-value-title" for="slowdns_DNSTT_DOMAIN">Name Server :</label>
                <div class="cbi-value-field">
                    <input type="text" class="cbi-input-text"
                        id="slowdns_DNSTT_DOMAIN" name="slowdns_DNSTT_DOMAIN"
                        value="]=] .. sd("DNSTT_DOMAIN") .. [=["
                        placeholder="ns-slowdns.example.com" />
                </div>
            </div>

            <div class="cbi-value">
                <label class="cbi-value-title" for="slowdns_DNSTT_SERVER_PUBLIC_KEY">Public Key :</label>
                <div class="cbi-value-field">
                    <input type="text" class="cbi-input-text"
                        id="slowdns_DNSTT_SERVER_PUBLIC_KEY" name="slowdns_DNSTT_SERVER_PUBLIC_KEY"
                        value="]=] .. sd("DNSTT_SERVER_PUBLIC_KEY") .. [=["
                        placeholder="/root/server.pub or 64-char hex public key" />
                </div>
            </div>

            <div class="cbi-value">
                <label class="cbi-value-title" for="slowdns_SSH_USERNAME">Username :</label>
                <div class="cbi-value-field">
                    <input type="text" class="cbi-input-text"
                        id="slowdns_SSH_USERNAME" name="slowdns_SSH_USERNAME"
                        value="]=] .. sd("SSH_USERNAME") .. [=["
                        placeholder="SSH Username" />
                </div>
            </div>

            <div class="cbi-value">
                <label class="cbi-value-title" for="slowdns_SSH_PASSWORD">Password :</label>
                <div class="cbi-value-field">
                    <input type="text" class="cbi-input-text"
                        id="slowdns_SSH_PASSWORD" name="slowdns_SSH_PASSWORD"
                        value="]=] .. sd("SSH_PASSWORD") .. [=["
                        placeholder="SSH Password"
                        autocomplete="off" />
                </div>
            </div>

        </div>
    ]=]
end

-- ==========================================
-- SECTION CONFIG (Profile List)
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
        local mode = m.uci:get("passwall-ssh", "main", "transport_mode") or "ssh"
        if mode ~= "slowdns" then
            sys.call("/etc/init.d/passwall-ssh stop >/dev/null 2>&1 &")
        end
    end

    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "passwall-ssh") .. "#tab=config")
end

conf.extedit = luci.dispatcher.build_url("admin", "services", "passwall-ssh", "edit", "%s")

function conf.create(self, section)
    local uuid = sys.exec("cat /proc/sys/kernel/random/uuid 2>/dev/null") or "1a2b3c4d"
    local random_id = "p_" .. string.sub(uuid, 1, 8)

    m.uci:section("passwall-ssh", "profile", random_id)

    m.uci:save("passwall-ssh")
    m.uci:commit("passwall-ssh")

    luci.http.redirect(luci.dispatcher.build_url("admin", "services", "passwall-ssh", "edit", random_id))
end

name_list = conf:option(DummyValue, "alias", "Name")
function name_list.cfgvalue(self, section)
    return m.uci:get("passwall-ssh", section, "alias") or section
end

host_list = conf:option(DummyValue, "host", "Address")
host_port_list = conf:option(DummyValue, "host_port", "Port")
username_list = conf:option(DummyValue, "username", "Username")

-- Dedicated page-level Save & Apply button (shown on all tabs including Log).
local action_sec = m:section(SimpleSection)
local save_apply = action_sec:option(DummyValue, "_save_apply")
save_apply.rawhtml = true
save_apply.cfgvalue = function()
    return [[
        <div class="save-apply-wrapper">
            <button type="button" class="cbi-button cbi-button-apply slowdns-save-apply"
                onclick="cbi_submit(this, 'custom_save_apply')">Save &amp; Apply</button>
        </div>
    ]]
end

return m
