# Using byt3-control

English | [العربية](USAGE.ar.md)

## The idea
Windows sees only an internal network, and Debian is all there is on it. Every connection the sample makes ends here:

```mermaid
flowchart LR
  W["Sample<br/>10.10.10.10"] -->|"any domain name"| D["dnsmasq"]
  W -->|"HTTP, SMTP, FTP and others"| I["INetSim"]
  W -->|"fixed IP address"| N["nftables"] --> I
  W -->|"custom port"| L["TCP listener"]
  D & I & L --> S["panel server"] --> G["lab-gui"]
  W -. "all packets" .-> T["tcpdump: pcap file"]
```

## Requirements
- Debian 13 without a desktop, 2 GB of memory. The [right image](https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/) is `debian-13.x.x-amd64-netinst.iso`; the [byt3-vm guide](https://github.com/UnRev0k3d/byt3-vm/blob/main/GUIDE.md#1-debian) explains the installation.
- One card on the Internal Network `malnet`. A second NAT card is recommended for installation and updates, unplugged during analysis.
- The first card is `enp0s3`. If yours differs: `sudo LAB_IF=NAME ./debian/install.sh`

## A full session
1. Check the isolation. The network is set in VirtualBox, where the panel cannot see it. [byt3-vm](https://github.com/UnRev0k3d/byt3-vm) has scripts for this.
2. Start: `sudo lab start sample1`, or the Session screen in `lab-gui`. Both control the same session.
3. Run the sample in Windows and watch the Live screen.
4. If the sample goes quiet or needs a custom port, see [What to do when](#what-to-do-when).
5. Copy the indicators from the Indicators screen into your report.
6. Stop: `sudo lab stop`. The capture is in `~/captures`.

## Screens

| Screen (Arabic label) | What you do there |
|---|---|
| Session (الجلسة) | Start and stop, service state, redirected connections, isolation badge |
| Live (البث الحي) | Events as they happen, filtered by DNS, HTTP and CONN. Select one for details |
| DNS rules (قواعد DNS) | Make a domain non-existent, or give it another address |
| Listeners (المستمعات) | Open a TCP port and see what arrives, as hex and text |
| Captures (الالتقاطات) | List and download pcap files |
| Indicators (المؤشرات) | Domains, addresses and URLs, defanged, and a Markdown table |

`F5` refreshes and `Ctrl+Q` quits. `lab-gui` works from a text console without a desktop.

The isolation badge checks Debian's network only. It says "not isolated" while the management card is connected. This is intended.

## What to do when

| Situation | Step |
|---|---|
| The sample looked up a domain, then stopped | It may stop because the domain exists. Make it non-existent in the DNS rules and run it again |
| It tried a port that does not answer | Open a listener on that port and run it again |
| It connected straight to an IP address | Nothing, redirection is automatic. The original address is on the Live screen and in the pcap |
| It asked for a file with specific content | Add `http_static_fakefile` to `/etc/inetsim/inetsim.conf` and put the file in `/var/lib/inetsim/http/fakefiles` |
| HTTPS fails | The sample rejects the fake certificate. The domain stays visible, the content does not |
| `enp0s3 does not have 10.10.10.1` | `sudo nmcli con up lab` |
| `WARNING: this machine still has a way out` | The management card is connected. Unplug it: `isolation.sh manage-off DEBIAN_VM` on your computer |
| The panel does not open | `systemctl status byt3-control`, then `journalctl -u byt3-control` |

## Components

| Component | Installed at | Role |
|---|---|---|
| `debian/lab` | `/usr/local/sbin/lab` | Starts and stops the session. Works without the panel |
| `backend/lab_server.py` | `/opt/byt3-control/` | Reads logs and packets and serves them as JSON |
| `web/` | `/opt/byt3-control/web/` | The interface |
| `debian/lab-gui` | `/usr/local/bin/lab-gui` | Shows the interface in a window, without a browser |
| `byt3-control.service` | systemd | Runs the server on `127.0.0.1:8088` |
| `inetsim.service` | systemd | Makes sure every INetSim process ends on stop |
| `dnsmasq-lab.conf` | `/etc/dnsmasq.d/lab.conf` | Points every name to `10.10.10.1` |

Logs: `/var/log/dnsmasq-lab.log` and `/var/log/inetsim/service.log`. Rules added in the panel: `/etc/dnsmasq.d/lab-rules.conf`.

## API
Local only. Requests that change something need the header `X-Lab: 1`.

| Request | Result |
|---|---|
| `GET /api/status` | Session and service state |
| `GET /api/events?after=N` | Events after number N |
| `GET /api/iocs` | Indicators |
| `GET /api/captures` | List of pcap files |
| `GET /api/captures/FILE` | Download a pcap file |
| `GET` and `PUT /api/dns/rules` | DNS rules |
| `GET` and `POST /api/listeners` | Open ports, or open one |
| `DELETE /api/listeners/PORT` | Close a port |
| `POST /api/session/start` and `/stop` | Start and stop the session |

```bash
curl -s http://127.0.0.1:8088/api/iocs
```
