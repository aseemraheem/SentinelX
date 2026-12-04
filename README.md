# SentinelX — Network Monitoring & Access Control

SentinelX is a local defensive dashboard for networks and devices you own or are authorized to administer. It captures packet **metadata only** on the computer running it and can discover nearby LAN devices from the local ARP table.

## Windows 10/11 setup

1. Install Python 3.11 or newer.
2. Install [Npcap](https://npcap.com/) and enable **WinPcap API-compatible mode** during setup.
3. Open PowerShell using **Run as administrator**.
4. Change directory to this project folder, then run:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
$env:SENTINELX_ADMIN_PASSWORD = "Choose-A-Strong-Password"
python app.py
```

5. Open http://127.0.0.1:5000 and select **Network Monitoring → Start monitoring**.

## Features that are implemented

- Live Scapy packet capture on the selected local network interface.
- Captures timestamp, source/destination IP, source/destination port, protocol label and packet size.
- Rolling packet counters and a live packet table.
- Local LAN device discovery using ARP cache plus a ping sweep of the computer's local `/24` subnet.
- Administrator login and access-control requests with an audit log.
- Router status is reported as confirmed only when a supported router adapter confirms it.

## Important limitations

- **This does not automatically reveal every other device's internet traffic.** On normal Wi-Fi/Ethernet networks, a laptop usually sees its own traffic and broadcast/multicast traffic, not all unicast traffic between other devices and the router. To monitor all LAN clients, the router/gateway must provide a supported traffic mirror, packet export, or gateway integration. Wi-Fi monitor mode is hardware/driver-dependent and is not guaranteed by Npcap.
- HTTPS/TLS content is encrypted. SentinelX does not display message contents, passwords, cookies, or what someone is doing inside an encrypted app/site. It records connection metadata only.
- Device discovery can miss sleeping devices, clients that do not answer ping, devices on other VLANs/subnets, and clients isolated by Wi-Fi settings.
- **Automatic blocking is not universally supported.** The default TP-Link/V-SOL mode is manual and never claims that it has blocked a device. Automatic firewall changes are implemented only for compatible OpenWrt routers configured with ubus access.
- Port scanning, AI anomaly detection, and automated threat detection are not implemented in this build. The dashboard does not invent sample scan results or threat alerts.

## Optional OpenWrt router integration

Only if your router actually runs OpenWrt and has ubus enabled, set these before starting the app:

```powershell
$env:SENTINELX_ROUTER_TYPE = "openwrt"
$env:SENTINELX_ROUTER_URL = "http://192.168.1.1"
$env:SENTINELX_ROUTER_USER = "root"
$env:SENTINELX_ROUTER_PASSWORD = "Your-Router-Password"
```

Do not use these settings for stock TP-Link/V-SOL firmware. Keep the dashboard bound to localhost and use it only on systems you administer.
