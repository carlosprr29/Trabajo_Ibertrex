#!/bin/sh
# Borra los datos generados por el laboratorio (logs de sensores, capturas,
# resultados). Solo actúa dentro de la carpeta datos/ del repositorio.
set -eu
cd "$(dirname "$0")/../datos"
for d in zeek suricata pcap resultados; do
    [ -d "$d" ] && find "$d" -mindepth 1 -delete && rmdir "$d"
done
[ -f escaneos.log ] && rm -f escaneos.log
echo "datos/ limpio"
