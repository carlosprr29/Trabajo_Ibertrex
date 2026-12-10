#!/bin/sh
# Zeek escucha en la interfaz WAN del firewall del CPD (comparte su espacio de red).
# -C: ignora checksums (las veth de Docker usan checksum offload).
set -eu
IFACE=${SENSOR_IFACE:-wan}
mkdir -p /logs && cd /logs
echo "[zeek] escuchando en $IFACE, logs en /logs"
exec zeek -C -i "$IFACE" local /config/local.zeek
