<div align="center">

# Superlite-SSH

**SSH tunneling untuk OpenWrt OpenWrt 24 & 25 🚀**

<p>
  <img src="https://img.shields.io/badge/OpenWrt-24.10.x%20%7C%2025.12.x-00A6A6?logo=openwrt&logoColor=white" alt="OpenWrt 24.10 dan 25.12">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
</p>

Klien SSH Tunnel ringan untuk OpenWrt dengan antarmuka LuCI yang mendukung **HTTP Payload**, **TLS (Stunnel)**, **WebSocket**, **SlowDNS (DNSTT)**, dan **BadVPN tun2socks**. Dirancang hemat CPU/RAM serta dilengkapi watchdog otomatis agar koneksi tetap stabil.

</div>


![Screenshot](main.JPG)

## ✨ Fitur Utama
- Mendukung **OpenWrt 24 (`.ipk`)** dan **OpenWrt 25 (`.apk`)** di berbagai arsitektur router.
- **Mode SSH HTTP:** HTTP Payload (GET, POST, CONNECT, WebSocket), HTTP Proxy, dan TLS (Stunnel) dengan dukungan token payload (*case-sensitive*).
- **Mode SlowDNS (DNSTT):** Mendukung transport **UDP**, **DoH**, dan **DoT** dengan pilihan **QTYPE (`AUTO`, `NS`, `TXT`, `MX`, `CNAME`, `NULL`, `SRV`)**.
- **Built-in `badvpn-tun2socks`:** Lengkap dengan statistik koneksi, cek IP/latensi, monitor *Local IP upstream*, dan auto-reconnect watchdog.
- **App Update & Log:** Pembaruan paket langsung dari LuCI serta log diagnostik koneksi real-time.

## 🛠️ Instalasi
Unduh file paket sesuai versi OpenWrt dan arsitektur router dari halaman [**Releases**](https://github.com/avidemx/Passwall-SSH/releases), lalu install melalui SSH:

```bash
# OpenWrt 24
opkg update
opkg install --force-depends /tmp/passwall-ssh_24_*.ipk

# OpenWrt 25
apk update
apk add --allow-untrusted /tmp/passwall-ssh_25_*.apk
```

> **Catatan:** Saat ini hanya mendukung **IPv4**. Nonaktifkan IPv6 sebelum digunakan.

---

## ❤️ Thanks To

- ambrop72 (BadVPN)
- ChatGPT
- Gemini
