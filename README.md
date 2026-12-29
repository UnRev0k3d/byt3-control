# byt3-control

English | [العربية](README.ar.md)

Local control panel for a malware analysis lab. A Debian machine plays the internet for an isolated Windows machine and records everything the sample tries to reach.

The panel's interface is currently in Arabic. The `lab` command and the API are in English.

<p align="center"><img src="docs/images/preview.png" alt="The live view: DNS, HTTP and direct connections (demo data)" width="640"></p>

## Features
- **One session, one command:** `lab start` brings up DNS, fake services, address redirection and packet capture together, and `lab stop` closes them all.
- **Fixed addresses are caught:** an nftables rule redirects connections made straight to an IP address to this machine, on the same port, so attempts that never use DNS still appear in the live view and the pcap.
- **Live view:** DNS queries, HTTP requests and connections as they happen, filtered by type.
- **Warns about a way out:** `lab start` and the panel tell you when Debian is still connected to another network, before you run a sample.
- **DNS rules from the panel:** make a domain non-existent or point it elsewhere. Useful with samples that stop when a certain domain exists.
- **TCP listeners:** open any free port and read what arrives, as hex and text (the first 16 KB per port).
- **Report-ready indicators:** domains, addresses and URLs, defanged, with a Markdown table.
- **Light:** the server uses only the Python standard library, the interface is static files without dependencies, and it runs on Debian with 2 GB of memory.

## Compared with the alternatives
This project does not replace INetSim. It builds on INetSim, dnsmasq, tcpdump and nftables, and joins them in one session and one panel.

| | What it offers | The difference here |
|---|---|---|
| [INetSim](https://www.inetsim.org/) alone | Many simulated services, redirection of IP connections, logs and a text report | A panel with a live view, packet capture, and DNS rules and listeners during the session |
| [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng) | Usually runs inside Windows with the sample, so it knows which process made each connection. It can also run on a separate Linux machine. Answers on any port, writes a pcap and an HTML report | A panel with a live view, and DNS rules and listeners you change during the session. byt3-control does not see the process name |
| [REMnux](https://remnux.org/) | A full analysis distribution, including INetSim, FakeNet-NG, Wireshark and mitmproxy | One role, the network, on a light Debian. Not a substitute for the rest of its tools |

**Limits:** a connection to a port with no service is recorded but not answered until you open a listener there. HTTPS content is not visible if the sample checks the certificate. The answers are generic, so a specific C2 protocol is not simulated.

## Install on Debian 13
You need a Debian VM with two network cards: the first on the Internal Network `malnet` (`enp0s3`), the second on NAT for installation, unplugged during analysis. If the internal card has another name, run the installer with `sudo LAB_IF=NAME ./debian/install.sh`.
```bash
sudo apt install -y git
git clone https://github.com/UnRev0k3d/byt3-control && cd byt3-control
sudo ./debian/install.sh
```
Which Debian image to download and how to install it: [byt3-vm guide](https://github.com/UnRev0k3d/byt3-vm/blob/main/GUIDE.md#1-debian).

The Windows VM goes on the same internal network: address `10.10.10.10/24`, gateway and DNS `10.10.10.1`, IPv6 off. [byt3-vm](https://github.com/UnRev0k3d/byt3-vm) sets this with `network.ps1 -Lab`.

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
- The isolation badge checks Debian's own cards and routes only. Check in VirtualBox yourself that the first card is on the Internal Network and the second is unplugged.
- Do not put samples or pcap files in this repository.

## Related projects
Each project works alone. Together they form a complete lab.
- [byt3-vm](https://github.com/UnRev0k3d/byt3-vm): builds the Windows machine in front of this panel, with a guide to the whole lab.
- [byt3-lab](https://github.com/UnRev0k3d/byt3-lab): harmless training programs and analysis cases for beginners.

For learning and defensive analysis inside an isolated environment that you own.

License: MIT.
