#!/bin/bash
# Install or update byt3-control on the Debian VM. Safe to run again.
# Usage, inside the VM: sudo ./debian/install.sh   (needs internet the first time)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
LAB_USER="${SUDO_USER:?run with sudo from your normal user}"
LAB_IF="${LAB_IF:-enp0s3}"
cd "$(dirname "$(readlink -f "$0")")/.."

need=()
for p in network-manager inetsim dnsmasq tcpdump nftables cage python3-gi gir1.2-webkit2-4.1; do
  dpkg -s "$p" >/dev/null 2>&1 || need+=("$p")
done
if [ ${#need[@]} -gt 0 ]; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}"
  systemctl disable --now inetsim dnsmasq || true
  pkill -f '^inetsim_' || true
fi

install -m644 debian/dnsmasq-lab.conf /etc/dnsmasq.d/lab.conf
install -m644 debian/inetsim.service /etc/systemd/system/inetsim.service
conf=/etc/inetsim/inetsim.conf
[ -e $conf.orig ] || cp $conf $conf.orig
sed -i -E 's/^#?service_bind_address .*/service_bind_address 10.10.10.1/
           s/^#?dns_default_ip .*/dns_default_ip 10.10.10.1/
           s/^start_service dns$/#start_service dns  # handled by dnsmasq/' $conf

# Earlier name of this project
if [ -e /etc/systemd/system/lab-control.service ]; then
  systemctl disable -q --now lab-control || true
  rm -f /etc/systemd/system/lab-control.service
  rm -rf /opt/lab-control
fi
install -d /opt/byt3-control/web /var/lib/lab
install -d -o "$LAB_USER" "$(getent passwd "$LAB_USER" | cut -d: -f6)/captures"
install -m644 web/index.html web/style.css web/app.js /opt/byt3-control/web/
install -m644 backend/lab_server.py /opt/byt3-control/
install -m755 debian/lab /usr/local/sbin/lab
install -m755 debian/lab-gui /usr/local/bin/lab-gui
home="$(getent passwd "$LAB_USER" | cut -d: -f6)"
sed -e "s|^Environment=SUDO_USER=.*|Environment=SUDO_USER=$LAB_USER LAB_IF=$LAB_IF LAB_CAPDIR=$home/captures|" \
  debian/byt3-control.service > /etc/systemd/system/byt3-control.service

if ! nmcli -t -f NAME con show | grep -qx lab; then
  # With a second card (NAT, for SSH and updates) the lab card can always keep its fixed address
  auto=no; [ "$(nmcli -t -f TYPE dev | grep -c '^ethernet$')" -lt 2 ] || auto=yes
  nmcli con add type ethernet ifname "$LAB_IF" con-name lab autoconnect $auto connection.autoconnect-priority 10 \
    ipv4.method manual ipv4.addresses 10.10.10.1/24 ipv6.method disabled
  [ $auto = no ] || nmcli con up lab
fi
systemctl daemon-reload
systemctl enable -q byt3-control
systemctl restart byt3-control
echo "done. window: lab-gui   command line: sudo lab status"
