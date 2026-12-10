#!/bin/sh
# Suricata en modo IDS sobre la interfaz WAN del firewall del CPD.
set -eu
IFACE=${SENSOR_IFACE:-wan}
echo "[suricata] escuchando en $IFACE"
exec suricata -i "$IFACE" -k none \
    -S /etc/suricata/rules/local.rules \
    -l /var/log/suricata \
    --set vars.address-groups.HOME_NET="[192.168.0.0/16]" \
    --set vars.address-groups.EXTERNAL_NET="!\$HOME_NET"
