# byt3-control

English | [العربية](README.ar.md)

Local control panel for a malware analysis lab. A Debian machine plays the internet for an isolated Windows machine and records everything the sample tries to reach.

The panel's interface is currently in Arabic. The `lab` command and the API are in English.

## Features
- **One session, one command:** `lab start` brings up DNS, fake services, address redirection and packet capture together, and `lab stop` closes them all.
- **Fixed addresses are caught:** an nftables rule redirects any connection made straight to an IP address, so traffic that never uses DNS is not lost.
- **Live view:** DNS queries, HTTP requests and connections as they happen, filtered by type.
- **Warns about a way out:** `lab start` and the panel tell you when Debian is still connected to another network, before you run a sample.
- **DNS rules from the panel:** make a domain non-existent or point it elsewhere. Useful with samples that stop when a certain domain exists.
- **TCP listeners:** open any port and read what arrives, as hex and text.
- **Report-ready indicators:** domains, addresses and URLs, defanged, with a Markdown table.
- **Light:** the server uses only the Python standard library, the interface is static files without dependencies, and it runs on Debian with 2 GB of memory.

## Compared with the alternatives
This project does not replace INetSim. It builds on INetSim, dnsmasq, tcpdump and nftables, and joins them in one session and one panel.

| | What it offers | The difference here |
|---|---|---|
| [INetSim](https://www.inetsim.org/) alone | Many simulated services, redirection of IP connections, logs and a text report | A panel with a live view, packet capture, and DNS rules and listeners during the session |
| [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng) | Usually runs inside Windows with the sample, so it knows which process made each connection. Writes a pcap and an HTML report | A separate machine whose logs the sample cannot reach. It does not know the process name |
| [REMnux](https://remnux.org/) | A full analysis distribution, including INetSim, FakeNet-NG, Wireshark and mitmproxy | One role, the network, on a light Debian. Not a substitute for the rest of its tools |

**Limits:** HTTPS content is not visible if the sample checks the certificate, and the answers are generic, so a specific C2 protocol is not simulated.

## Install on Debian 13
```bash
sudo apt install -y git
git clone https://github.com/UnRev0k3d/byt3-control && cd byt3-control
sudo ./debian/install.sh
```
Which Debian image to download and how to install it: [byt3-vm guide](https://github.com/UnRev0k3d/byt3-vm/blob/main/GUIDE.md#1-debian).

## Use
```bash
lab-gui                  # the window; also works from a text console. Quit: Ctrl+Q
sudo lab start sample1   # the same session from the command line
sudo lab status
sudo lab stop
```
[Usage guide](docs/USAGE.md): a full session, every screen, troubleshooting, components and the API.

## Contents

| Folder | Content |
|---|---|
| `web/` | The interface. To try it alone open `web/index.html?mock=1` |
| `backend/` | The API server and its tests: `python3 backend/test_lab_server.py` |
| `debian/` | The `lab` command, the `lab-gui` window, services and the installer |

## Security
- The server listens on `127.0.0.1` only, so the sample's machine cannot reach it.
- Everything from logs and packets is untrusted: it is parsed and shown as text, and never becomes part of a command.
- The isolation badge checks Debian's addresses and routes only. Check the VirtualBox network type yourself (Internal Network).
- Do not put samples or pcap files in this repository.

## Related projects
Each project works alone. Together they form a complete lab.
- [byt3-vm](https://github.com/UnRev0k3d/byt3-vm): builds the Windows machine in front of this panel, with a guide to the whole lab.
- [byt3-lab](https://github.com/UnRev0k3d/byt3-lab): harmless training programs and analysis cases for beginners.

For learning and defensive analysis inside an isolated environment that you own.

License: MIT.
