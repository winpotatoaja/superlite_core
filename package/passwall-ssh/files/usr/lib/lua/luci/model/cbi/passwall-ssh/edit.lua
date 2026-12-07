local dsp = require "luci.dispatcher"
local http = require "luci.http"

local config_name = arg[1] or ""

local uci = require("luci.model.uci").cursor()
local raw_alias = uci:get("passwall-ssh", config_name, "alias")
local current_alias = (raw_alias and raw_alias ~= "") and raw_alias or "New Profile"
local current_type = uci:get("passwall-ssh", config_name, "type")
if current_type ~= "slowdns" and current_type ~= "udpcustom" then
    current_type = "ssh"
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

local function type_label(t)
    if t == "slowdns" then return "SlowDNS" end
    if t == "udpcustom" then return "UDP Custom" end
    return "SSH HTTP"
end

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

m = Map("passwall-ssh")
m.redirect = dsp.build_url("admin", "services", "passwall-ssh") .. "#tab=config"

-- ==========================================
-- TOP BANNER (FULL WIDTH)
-- ==========================================
local top_sec = m:section(SimpleSection)
local header = top_sec:option(DummyValue, "_edit_header")
header.rawhtml = true
header.cfgvalue = function()
    return [=[
    <style>
    #cbi-passwall-ssh > h2,
    #cbi-passwall-ssh > .cbi-map-descr { display: none; }

    .pw-edit-banner {
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 12px;
        padding: 16px 20px;
        margin-bottom: 14px;
        border-radius: 8px;
        border: 1px solid rgba(128, 128, 128, 0.25);
        border-left: 4px solid #1689d7;
        background: rgba(128, 128, 128, 0.05);
        width: 100%;
        box-sizing: border-box;
    }
    .pw-edit-banner-title {
        font-size: 18px;
        font-weight: 700;
        margin: 0 0 4px 0;
        color: inherit;
    }
    .pw-edit-banner-sub {
        font-size: 13px;
        opacity: 0.78;
        margin: 0;
    }
    .pw-edit-badge {
        display: inline-flex;
        align-items: center;
        padding: 5px 12px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 700;
        background: rgba(22, 137, 215, 0.14);
        color: #1689d7;
        border: 1px solid rgba(22, 137, 215, 0.35);
        max-width: 300px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
    }

    #cbi-passwall-ssh .pw-edit-card {
        border: 1px solid rgba(128, 128, 128, 0.22);
        border-radius: 8px;
        padding: 18px 20px 10px 20px;
        background: rgba(128, 128, 128, 0.03);
        box-sizing: border-box;
    }

    .pw-section-line {
        border-top: 1px solid rgba(128, 128, 128, 0.22);
        margin: 14px 0 14px 0;
        width: 100%;
    }

    .pw-adv-toggle-row {
        display: flex;
        align-items: center;
        border-top: 1px solid rgba(128, 128, 128, 0.22);
        margin: 14px 0 12px 0;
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

    #cbi-passwall-ssh .pw-edit-card .cbi-value-title {
        font-weight: 600;
    }
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field input[type="text"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field input.cbi-input-text,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field input[type="password"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field select,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field select.cbi-input-select,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field textarea,
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair {
        width: 100% !important;
        max-width: 340px !important;
        min-width: 0 !important;
        border-radius: 5px;
        transition: border-color .18s ease, box-shadow .18s ease;
        box-sizing: border-box;
    }
    #cbi-passwall-ssh .pw-edit-card input::placeholder,
    #cbi-passwall-ssh .pw-edit-card textarea::placeholder {
        color: #8b949e !important;
        opacity: 0.78 !important;
    }
    #cbi-passwall-ssh .pw-edit-card input[type="text"]:focus,
    #cbi-passwall-ssh .pw-edit-card select:focus,
    #cbi-passwall-ssh .pw-edit-card textarea:focus {
        border-color: #1689d7 !important;
        box-shadow: 0 0 0 2px rgba(22, 137, 215, 0.16);
        outline: none;
    }
    #cbi-passwall-ssh .pw-edit-card textarea {
        font-family: monospace;
        font-size: 12.5px;
        line-height: 1.45;
        padding: 8px 10px;
        min-height: 110px;
        resize: vertical;
    }

    #cbi-passwall-ssh .pw-inline-pair {
        display: flex;
        align-items: center;
        flex-wrap: nowrap;
        gap: 8px;
    }
    #cbi-passwall-ssh .pw-inline-main {
        flex: 1 1 140px;
        min-width: 0;
    }
    #cbi-passwall-ssh .pw-inline-pair .pw-inline-main input[type="text"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair .pw-inline-main input.cbi-input-text {
        width: 100% !important;
        max-width: 100% !important;
    }
    #cbi-passwall-ssh .pw-inline-port {
        display: flex;
        align-items: center;
        gap: 6px;
        flex: 0 0 auto;
    }
    #cbi-passwall-ssh .pw-inline-port-label {
        font-weight: 600;
        font-size: 13px;
        white-space: nowrap;
    }
    #cbi-passwall-ssh .pw-inline-port-input {
        width: 68px;
    }
    #cbi-passwall-ssh .pw-inline-pair .pw-inline-port-input input[type="text"],
    #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair .pw-inline-port-input input.cbi-input-text {
        width: 100% !important;
        max-width: 100% !important;
    }

    @media screen and (max-width: 600px) {
        #cbi-passwall-ssh .pw-edit-card {
            padding: 12px 14px 8px 14px;
        }
        #cbi-passwall-ssh .pw-edit-card .cbi-value-title {
            float: none;
            width: auto;
            text-align: left;
            display: block;
            margin-bottom: 5px;
        }
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field {
            margin-left: 0 !important;
            width: 100%;
        }
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field input[type="text"],
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field input.cbi-input-text,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field select,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field select.cbi-input-select,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field textarea,
        #cbi-passwall-ssh .pw-edit-card .cbi-value-field .pw-inline-pair {
            width: 100% !important;
            max-width: 100% !important;
        }
    }
    </style>

    <div class="pw-edit-banner">
        <div>
            <div class="pw-edit-banner-title">Profile Configuration</div>
            <p class="pw-edit-banner-sub">Select a tunnel type (SSH HTTP / TLS, SlowDNS, or UDP Custom) and configure server details.</p>
        </div>
        <span class="pw-edit-badge" id="pw-edit-badge">]=] .. html_escape("[" .. type_label(current_type) .. "] " .. current_alias) .. [=[</span>
    </div>

    <script>
    (function() {
        var ucAdvOpen = false;
        var ucAdvErrorChecked = false;
        var ucAdvKeys = [
            'send_bps',
            'recv_bps',
            'receive_window_mib',
            'connection_receive_window_mib',
            'udp_idle_timeout_sec',
            'disable_pmtud'
        ];

        function findTextInput(container) {
            if (!container) return null;
            return container.querySelector('input[type="text"], input:not([type="hidden"]), textarea');
        }

        function getOptionSelect(key) {
            var row = document.querySelector('.cbi-value[id$="-' + key + '"]');
            return row ? row.querySelector('select') : null;
        }

        function getCurrentType() {
            var sel = getOptionSelect('type');
            if (!sel) return 'ssh';
            if (sel.value === 'slowdns' || sel.value === 'udpcustom') return sel.value;
            return 'ssh';
        }

        function markFormCard() {
            var aliasRow = document.querySelector('.cbi-value[id$="-alias"]');
            if (!aliasRow) return;
            var card = aliasRow.closest('.cbi-section-node') || aliasRow.closest('.cbi-section');
            if (card) card.classList.add('pw-edit-card');
        }

        function updateBannerBadge() {
            var badge = document.getElementById('pw-edit-badge');
            if (!badge) return;
            var t = getCurrentType();
            var tLabel = (t === 'slowdns') ? 'SlowDNS' : (t === 'udpcustom' ? 'UDP Custom' : 'SSH HTTP');
            var aliasRow = document.querySelector('.cbi-value[id$="-alias"]');
            var aliasInput = findTextInput(aliasRow);
            var aliasText = (aliasInput && aliasInput.value.trim() !== '') ? aliasInput.value.trim() : 'New Profile';
            badge.textContent = '[' + tLabel + '] ' + aliasText;
        }

        function insertDividers() {
            var type = getCurrentType();

            var aliasRow = document.querySelector('.cbi-value[id$="-alias"]');
            if (aliasRow && aliasRow.dataset.afterDividerAdded !== '1') {
                aliasRow.dataset.afterDividerAdded = '1';
                var topLine = document.createElement('div');
                topLine.className = 'pw-section-line';
                aliasRow.parentNode.insertBefore(topLine, aliasRow.nextSibling);
            }

            var proxyRow = document.querySelector('.cbi-value[id$="-proxy_type"]');
            if (proxyRow) {
                if (proxyRow.dataset.dividerAdded !== '1') {
                    proxyRow.dataset.dividerAdded = '1';
                    var sshLine = document.createElement('div');
                    sshLine.className = 'pw-section-line';
                    sshLine.id = 'pw-ssh-proxy-divider';
                    proxyRow.parentNode.insertBefore(sshLine, proxyRow);
                }
                var existingSshLine = document.getElementById('pw-ssh-proxy-divider');
                if (existingSshLine) {
                    existingSshLine.style.display = (type === 'ssh') ? 'block' : 'none';
                }
            }
        }

        function setupUdpAdvancedToggle() {
            var sendRow = document.querySelector('.cbi-value[id$="-send_bps"]');
            if (!sendRow) return;

            if (!document.getElementById('pw-uc-adv-row')) {
                var toggleRow = document.createElement('div');
                toggleRow.id = 'pw-uc-adv-row';
                toggleRow.className = 'pw-adv-toggle-row';
                toggleRow.innerHTML =
                    '<button type="button" class="pw-adv-toggle-btn" id="pw-uc-adv-btn" aria-expanded="false">' +
                    '<span class="pw-adv-arrow" id="pw-uc-adv-arrow">&#9654;</span>' +
                    '<span>Advanced Settings</span></button>';
                sendRow.parentNode.insertBefore(toggleRow, sendRow);

                var btn = document.getElementById('pw-uc-adv-btn');
                if (btn) {
                    btn.addEventListener('click', function() {
                        ucAdvOpen = !ucAdvOpen;
                        syncUdpAdvancedVisibility();
                    });
                }
            }

            if (!ucAdvErrorChecked) {
                ucAdvErrorChecked = true;
                ucAdvKeys.forEach(function(key) {
                    var row = document.querySelector('.cbi-value[id$="-' + key + '"]');
                    if (row && (row.classList.contains('cbi-value-error') || row.querySelector('.cbi-input-invalid'))) {
                        ucAdvOpen = true;
                    }
                });
            }

            syncUdpAdvancedVisibility();
        }

        function syncUdpAdvancedVisibility() {
            var type = getCurrentType();
            var toggleRow = document.getElementById('pw-uc-adv-row');
            var btn = document.getElementById('pw-uc-adv-btn');
            var arrow = document.getElementById('pw-uc-adv-arrow');

            if (toggleRow) {
                toggleRow.style.display = (type === 'udpcustom') ? 'flex' : 'none';
            }
            if (btn) {
                btn.setAttribute('aria-expanded', ucAdvOpen ? 'true' : 'false');
            }
            if (arrow) {
                arrow.innerHTML = ucAdvOpen ? '&#9660;' : '&#9654;';
            }

            if (type === 'udpcustom') {
                ucAdvKeys.forEach(function(key) {
                    var row = document.querySelector('.cbi-value[id$="-' + key + '"]');
                    if (row) {
                        row.style.display = ucAdvOpen ? '' : 'none';
                    }
                });
            }
        }

        function setupPlaceholders() {
            var t = getCurrentType();
            var sdTransSel = getOptionSelect('dns_transport');
            var sdTrans = sdTransSel ? sdTransSel.value : 'UDP';

            var resolverPh = '1.1.1.1';
            var resolverHelp = 'Enter the UDP DNS resolver IPv4 address - IP:Port (defaults to port 53 if omitted).';
            if (sdTrans === 'DoH') {
                resolverPh = 'https://cloudflare-dns.com/dns-query';
                resolverHelp = 'Enter a full DoH HTTPS URL, e.g. https://cloudflare-dns.com/dns-query.';
            } else if (sdTrans === 'DoT') {
                resolverPh = '1.1.1.1:853 or one.one.one.one:853';
                resolverHelp = 'Enter the DoT host:port address. Defaults to port 853 if omitted.';
            }

            var resolverRow = document.querySelector('.cbi-value[id$="-dns_resolver"]');
            if (resolverRow) {
                var descr = resolverRow.querySelector('.cbi-value-description');
                if (descr && descr.textContent !== resolverHelp) {
                    descr.textContent = resolverHelp;
                }
            }

            var userPh = (t === 'slowdns') ? 'SSH Username' : (t === 'udpcustom' ? 'UDP Custom username' : 'passwall');
            var passPh = (t === 'slowdns') ? 'SSH Password' : (t === 'udpcustom' ? 'Enter password' : 'your_password');

            var placeholders = {
                alias: 'My Server',
                host: 'sg.example.com or 104.2.3.4',
                host_port: '443',
                username: userPh,
                password: passPh,
                proxy: 'bug.example.com or 104.16.0.1',
                proxy_port: '80',
                sni: 'bug.example.com',
                udpgw_port: '7300',
                payload: 'GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]',
                dns_resolver: resolverPh,
                dnstt_domain: 'ns-slowdns.example.com',
                dnstt_server_public_key: '/root/server.pub or 64-char hex public key',
                server: 'sg.example.com or 104.2.3.4',
                ports: '1-65535',
                uc_sni: 'Optional - leave blank to use Server',
                send_bps: '20',
                recv_bps: '15',
                receive_window_mib: '16',
                connection_receive_window_mib: '40',
                udp_idle_timeout_sec: '30'
            };

            Object.keys(placeholders).forEach(function(key) {
                var el = null;
                if (key === 'host_port') {
                    var hRow = document.querySelector('.cbi-value[id$="-host"]');
                    el = hRow ? findTextInput(hRow.querySelector('.pw-inline-port-input')) : null;
                } else if (key === 'proxy_port') {
                    var pRow = document.querySelector('.cbi-value[id$="-proxy"]');
                    el = pRow ? findTextInput(pRow.querySelector('.pw-inline-port-input')) : null;
                }
                if (!el) {
                    var row = document.querySelector('.cbi-value[id$="-' + key + '"]');
                    el = findTextInput(row);
                }
                if (el && el.getAttribute('placeholder') !== placeholders[key]) {
                    el.setAttribute('placeholder', placeholders[key]);
                    el.placeholder = placeholders[key];
                }
            });
        }

        function setupAliasInput() {
            var row = document.querySelector('.cbi-value[id$="-alias"]');
            var input = findTextInput(row);
            if (!input || input.dataset.noCommaBound === '1') return;
            input.dataset.noCommaBound = '1';

            input.addEventListener('keydown', function(e) {
                if (e.key === ',' || e.code === 'Comma') {
                    e.preventDefault();
                }
            });

            input.addEventListener('input', function() {
                var pos = this.selectionStart;
                var before = this.value.slice(0, pos);
                if (this.value.indexOf(',') !== -1) {
                    this.value = this.value.replace(/,/g, '');
                    var newPos = before.replace(/,/g, '').length;
                    this.setSelectionRange(newPos, newPos);
                }
                updateBannerBadge();
            });
        }

        function movePortInline(hostKey, portKey) {
            var hRow = document.querySelector('.cbi-value[id$="-' + hostKey + '"]');
            var ptRow = document.querySelector('.cbi-value[id$="-' + portKey + '"]');
            if (!hRow || !ptRow) return;

            if (!ptRow.dataset.moved) {
                var hField = hRow.querySelector('.cbi-value-field');
                var hInput = findTextInput(hField);
                var ptInput = findTextInput(ptRow);

                if (hField && hInput && ptInput) {
                    var container = document.createElement('div');
                    container.className = 'pw-inline-pair';

                    var hWrap = document.createElement('div');
                    hWrap.className = 'pw-inline-main';
                    hWrap.appendChild(hInput);

                    var ptWrap = document.createElement('div');
                    ptWrap.className = 'pw-inline-port';

                    var lbl = document.createElement('span');
                    lbl.className = 'pw-inline-port-label';
                    lbl.textContent = 'Port :';

                    var ptInputWrap = document.createElement('div');
                    ptInputWrap.className = 'pw-inline-port-input';
                    ptInputWrap.appendChild(ptInput);

                    ptWrap.appendChild(lbl);
                    ptWrap.appendChild(ptInputWrap);
                    container.appendChild(hWrap);
                    container.appendChild(ptWrap);

                    hField.insertBefore(container, hField.firstChild);
                    ptRow.dataset.moved = 'true';
                }
            }

            if (ptRow.dataset.moved === 'true' && ptRow.style.display !== 'none') {
                ptRow.style.display = 'none';
            }
        }

        function bindSelectEvents() {
            ['type', 'proxy_type', 'tls_type', 'dns_transport'].forEach(function(key) {
                var sel = getOptionSelect(key);
                if (sel && sel.dataset.pwBound !== '1') {
                    sel.dataset.pwBound = '1';
                    sel.addEventListener('change', function() {
                        setTimeout(syncEditUI, 10);
                    });
                }
            });
        }

        function syncEditUI() {
            markFormCard();
            movePortInline('host', 'host_port');
            movePortInline('proxy', 'proxy_port');
            insertDividers();
            setupUdpAdvancedToggle();
            setupPlaceholders();
            setupAliasInput();
            updateBannerBadge();
            bindSelectEvents();
        }

        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', syncEditUI);
        } else {
            syncEditUI();
        }
        window.addEventListener('load', syncEditUI);
        setInterval(syncEditUI, 300);
    })();
    </script>
    ]=]
end

-- ==========================================
-- PROFILE FORM SECTION
-- ==========================================
s = m:section(NamedSection, config_name, "profile")
s.addremove = false
s.anonymous = false

-- ==========================================
-- TUNNEL TYPE & GENERAL PROFILE NAME
-- ==========================================
ptype = s:option(ListValue, "type", "Tunnel Type :")
ptype:value("ssh", "SSH HTTP / TLS")
ptype:value("slowdns", "SlowDNS")
ptype:value("udpcustom", "UDP Custom")
ptype.default = "ssh"
ptype.rmempty = false
ptype.forcewrite = true

ptype.cfgvalue = function(self, section)
    local val = self.map:get(section, self.option)
    if val == "slowdns" or val == "udpcustom" then
        return val
    end
    return "ssh"
end

local function only_for_type(opt, target_type)
    local orig_write = opt.write
    local orig_validate = opt.validate

    opt.write = function(self, section, value)
        local t = ptype:formvalue(section) or self.map:get(section, "type") or "ssh"
        if t ~= target_type then
            self.map:del(section, self.option)
            return
        end
        return orig_write(self, section, value)
    end

    if orig_validate then
        opt.validate = function(self, value, section)
            local t = ptype:formvalue(section) or self.map:get(section, "type") or "ssh"
            if t ~= target_type then
                return value
            end
            return orig_validate(self, value, section)
        end
    end
end

name = s:option(Value, "alias", "Profile Name :")
name.rmempty = false
name.placeholder = "My Server"
name.validate = function(self, value, section)
    if value and value:find(",", 1, true) then
        return nil, "Profile name cannot contain commas (,). Use - or _ instead."
    end
    return value
end

-- ==========================================
-- 1. SSH SERVER FIELDS
-- ==========================================
host = s:option(Value, "host", "SSH Host / IP :")
host:depends("type", "ssh")
only_for_type(host, "ssh")

host_port = s:option(Value, "host_port", "SSH Port :")
host_port.datatype = "port"
host_port:depends("type", "ssh")
only_for_type(host_port, "ssh")

-- ==========================================
-- 2. SLOWDNS FIELDS
-- ==========================================
sd_dns_transport = s:option(ListValue, "dns_transport", "DNS Transport :")
sd_dns_transport:value("UDP", "UDP")
sd_dns_transport:value("DoH", "DoH (HTTPS)")
sd_dns_transport:value("DoT", "DoT (TLS)")
sd_dns_transport.default = "UDP"
sd_dns_transport:depends("type", "slowdns")
only_for_type(sd_dns_transport, "slowdns")

sd_dns_resolver = s:option(Value, "dns_resolver", "DNS Resolver :",
    "Enter the UDP DNS resolver IPv4 address - IP:Port (defaults to port 53 if omitted).")
sd_dns_resolver.default = "1.1.1.1"
sd_dns_resolver:depends("type", "slowdns")
only_for_type(sd_dns_resolver, "slowdns")

sd_type_dns = s:option(ListValue, "type_dns", "QTYPE :")
sd_type_dns:value("AUTO", "AUTO")
sd_type_dns:value("NS", "NS")
sd_type_dns:value("TXT", "TXT")
sd_type_dns:value("MX", "MX")
sd_type_dns:value("CNAME", "CNAME")
sd_type_dns:value("NULL", "NULL")
sd_type_dns:value("SRV", "SRV")
sd_type_dns.default = "AUTO"
sd_type_dns:depends({ type = "slowdns", dns_transport = "UDP" })
only_for_type(sd_type_dns, "slowdns")

sd_domain = s:option(Value, "dnstt_domain", "Name Server :")
sd_domain:depends("type", "slowdns")
only_for_type(sd_domain, "slowdns")

sd_pubkey = s:option(Value, "dnstt_server_public_key", "Public Key :")
sd_pubkey:depends("type", "slowdns")
only_for_type(sd_pubkey, "slowdns")

-- ==========================================
-- 3. UDP CUSTOM SERVER FIELDS
-- ==========================================
uc_server = s:option(Value, "server", "Server :")
uc_server:depends("type", "udpcustom")
only_for_type(uc_server, "udpcustom")

uc_ports = s:option(Value, "ports", "Port :",
    "Single port (e.g. 36712), comma-separated list, or port range such as 1-65535.")
uc_ports.default = "1-65535"
uc_ports.forcewrite = true
uc_ports:depends("type", "udpcustom")
uc_ports.validate = function(self, value, section)
    value = tostring(value or ""):gsub("%s+", "")
    if value == "" then return "1-65535" end
    for part in (value .. ","):gmatch("([^,]*),") do
        local single = part:match("^(%d+)$")
        local p1, p2 = part:match("^(%d+)%-(%d+)$")
        if single then
            local n = tonumber(single)
            if not n or n < 1 or n > 65535 then
                return nil, "Invalid port number: " .. single .. " (allowed: 1-65535)."
            end
        elseif p1 and p2 then
            local n1, n2 = tonumber(p1), tonumber(p2)
            if not n1 or not n2 or n1 < 1 or n2 > 65535 or n1 > n2 then
                return nil, "Invalid port range: " .. part .. " (allowed: 1-65535)."
            end
        else
            return nil, "Invalid port format. Use e.g. 36712 or 1-65535."
        end
    end
    return value
end
only_for_type(uc_ports, "udpcustom")

uc_sni = s:option(Value, "uc_sni", "SNI :")
uc_sni:depends("type", "udpcustom")
only_for_type(uc_sni, "udpcustom")

-- ==========================================
-- SHARED ACCOUNT CREDENTIALS
-- ==========================================
user = s:option(Value, "username", "Username :")
user.placeholder = "Username"

pass = s:option(Value, "password", "Password :")
pass.password = false
pass.placeholder = "Password"

-- ==========================================
-- SSH PROXY, TLS & PAYLOAD
-- ==========================================
proxy_type = s:option(ListValue, "proxy_type", "Proxy Type :")
proxy_type:value("None", "None (Direct)")
proxy_type:value("HTTP", "HTTP Proxy")
proxy_type.default = "None"
proxy_type:depends("type", "ssh")
only_for_type(proxy_type, "ssh")

proxy = s:option(Value, "proxy", "Remote Proxy :")
proxy:depends({ type = "ssh", proxy_type = "HTTP" })
only_for_type(proxy, "ssh")

proxy_port = s:option(Value, "proxy_port", "Port Proxy :")
proxy_port.datatype = "port"
proxy_port:depends({ type = "ssh", proxy_type = "HTTP" })
only_for_type(proxy_port, "ssh")

tls_type = s:option(ListValue, "tls_type", "TLS Type :")
tls_type:value("None", "None (TCP)")
tls_type:value("TLS", "TLS (SSL/SNI)")
tls_type.default = "None"
tls_type:depends("type", "ssh")
only_for_type(tls_type, "ssh")

sni = s:option(Value, "sni", "SNI :")
sni:depends({ type = "ssh", tls_type = "TLS" })
only_for_type(sni, "ssh")

udpgw_port = s:option(Value, "udpgw_port", "UDPGW Port :")
udpgw_port.datatype = "port"
udpgw_port:depends("type", "ssh")
only_for_type(udpgw_port, "ssh")

payload = s:option(TextValue, "payload", "Payload :")
payload.rows = 5
payload:depends("type", "ssh")
only_for_type(payload, "ssh")

-- ==========================================
-- UDP CUSTOM ADVANCED SETTINGS
-- ==========================================
uc_send = s:option(Value, "send_bps", "Upload Limit (Mbps) :",
    "Upload bandwidth limit in Mbps. Default: 20 Mbps.")
uc_send.default = "20"
uc_send.forcewrite = true
uc_send:depends("type", "udpcustom")
uc_send.cfgvalue = function(self, section)
    local raw = self.map:get(section, self.option)
    if not raw or raw == "" then raw = "2500000" end
    return format_mbps_from_bytes_per_sec(raw, "2500000")
end
uc_send.validate = function(self, value, section)
    local v = tostring(value or ""):gsub(",", "."):match("^%s*(.-)%s*$")
    if v == "" then return "20" end
    local n = tonumber(v)
    if not n or n < 0 then
        return nil, "Upload Limit (Mbps) must be a valid non-negative number."
    end
    return v
end
uc_send.write = function(self, section, value)
    return Value.write(self, section, parse_mbps_to_bytes_per_sec(value, "2500000"))
end
only_for_type(uc_send, "udpcustom")

uc_recv = s:option(Value, "recv_bps", "Download Limit (Mbps) :",
    "Download bandwidth limit in Mbps. Default: 15 Mbps.")
uc_recv.default = "15"
uc_recv.forcewrite = true
uc_recv:depends("type", "udpcustom")
uc_recv.cfgvalue = function(self, section)
    local raw = self.map:get(section, self.option)
    if not raw or raw == "" then raw = "1875000" end
    return format_mbps_from_bytes_per_sec(raw, "1875000")
end
uc_recv.validate = function(self, value, section)
    local v = tostring(value or ""):gsub(",", "."):match("^%s*(.-)%s*$")
    if v == "" then return "15" end
    local n = tonumber(v)
    if not n or n < 0 then
        return nil, "Download Limit (Mbps) must be a valid non-negative number."
    end
    return v
end
uc_recv.write = function(self, section, value)
    return Value.write(self, section, parse_mbps_to_bytes_per_sec(value, "1875000"))
end
only_for_type(uc_recv, "udpcustom")

uc_stream_win = s:option(Value, "receive_window_mib", "Stream Receive Window (MiB) :",
    "QUIC flow-control limit for each stream carrying a proxied TCP connection. Allowed: 1-16 MiB. Default: 16 MiB.")
uc_stream_win.default = "16"
uc_stream_win.forcewrite = true
uc_stream_win:depends("type", "udpcustom")
uc_stream_win.validate = function(self, value, section)
    local v = tostring(value or ""):match("^%s*(.-)%s*$")
    if v == "" then return "16" end
    local n = tonumber(v)
    if not v:match("^%d+$") or not n or n < 1 or n > 16 then
        return nil, "Stream Receive Window must be an integer between 1 and 16 MiB."
    end
    return v
end
only_for_type(uc_stream_win, "udpcustom")

uc_conn_win = s:option(Value, "connection_receive_window_mib", "Connection Receive Window (MiB) :",
    "Aggregate QUIC flow-control limit shared by all streams in this connection. Allowed: 1-64 MiB; must be at least the per-stream window. Default: 40 MiB.")
uc_conn_win.default = "40"
uc_conn_win.forcewrite = true
uc_conn_win:depends("type", "udpcustom")
uc_conn_win.validate = function(self, value, section)
    local v = tostring(value or ""):match("^%s*(.-)%s*$")
    if v == "" then return "40" end
    local n = tonumber(v)
    if not v:match("^%d+$") or not n or n < 1 or n > 64 then
        return nil, "Connection Receive Window must be an integer between 1 and 64 MiB."
    end
    local sw = tonumber(uc_stream_win:formvalue(section) or "16") or 16
    if n < sw then
        return nil, "Connection Receive Window (" .. n .. " MiB) must be at least Stream Receive Window (" .. sw .. " MiB)."
    end
    return v
end
only_for_type(uc_conn_win, "udpcustom")

uc_idle = s:option(Value, "udp_idle_timeout_sec", "UDP Idle Timeout (sec) :",
    "Allowed: 30-300 seconds before closing inactive UDP associations (default: 30).")
uc_idle.default = "30"
uc_idle.forcewrite = true
uc_idle:depends("type", "udpcustom")
uc_idle.validate = function(self, value, section)
    local v = tostring(value or ""):match("^%s*(.-)%s*$")
    if v == "" then return "30" end
    local n = tonumber(v)
    if not v:match("^%d+$") or not n or n < 30 or n > 300 then
        return nil, "UDP Idle Timeout must be an integer between 30 and 300 seconds."
    end
    return v
end
only_for_type(uc_idle, "udpcustom")

uc_pmtud = s:option(Flag, "disable_pmtud", "Disable PMTUD",
    "Disable Path MTU Discovery on the QUIC UDP socket (enable only if packets stall due to MTU issues).")
uc_pmtud.default = "0"
uc_pmtud.rmempty = false
uc_pmtud:depends("type", "udpcustom")
only_for_type(uc_pmtud, "udpcustom")

-- ==========================================
-- CLEANUP UNUSED OPTIONS & REDIRECT
-- ==========================================
local SSH_ONLY_OPTS = {
    "host", "host_port", "proxy_type", "proxy", "proxy_port",
    "tls_type", "sni", "udpgw_port", "payload"
}
local SLOWDNS_ONLY_OPTS = {
    "dns_transport", "dns_resolver", "type_dns",
    "dnstt_domain", "dnstt_server_public_key"
}
local UDPCUSTOM_ONLY_OPTS = {
    "server", "ports", "uc_sni",
    "send_bps", "recv_bps", "receive_window_mib",
    "connection_receive_window_mib", "udp_idle_timeout_sec",
    "disable_pmtud"
}

function m.on_before_save(self)
    local t = self.uci:get("passwall-ssh", config_name, "type")
    if t ~= "slowdns" and t ~= "udpcustom" then
        t = "ssh"
        self.uci:set("passwall-ssh", config_name, "type", "ssh")
    end

    local function clear_opts(opts)
        for _, opt in ipairs(opts) do
            self.uci:delete("passwall-ssh", config_name, opt)
        end
    end

    if t ~= "ssh" then clear_opts(SSH_ONLY_OPTS) end
    if t ~= "slowdns" then clear_opts(SLOWDNS_ONLY_OPTS) end
    if t ~= "udpcustom" then clear_opts(UDPCUSTOM_ONLY_OPTS) end
end

function m.on_after_commit(self)
    local active_prof = self.uci:get("passwall-ssh", "main", "selected_profile")
    if active_prof == config_name then
        local t = self.uci:get("passwall-ssh", config_name, "type") or "ssh"
        self.uci:set("passwall-ssh", "main", "transport_mode", t)
    end
    self.uci:commit("passwall-ssh")
    http.redirect(dsp.build_url("admin", "services", "passwall-ssh") .. "#tab=config")
end

return m
