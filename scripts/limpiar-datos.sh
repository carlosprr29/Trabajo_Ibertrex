#!/bin/sh
# Borra los datos generados por el laboratorio (registros de los sensores,
# capturas y resultados). Solo actúa dentro de la carpeta datos/ del repositorio.
# Conserva las carpetas versionadas (datos/ y datos/resultados/).
set -eu
cd "$(dirname "$0")/../datos"
for d in zeek zeek-lan suricata pcap; do
    if [ -d "$d" ]; then find "$d" -mindepth 1 -delete; rmdir "$d"; fi
done
if [ -d resultados ]; then find resultados -mindepth 1 ! -name .gitkeep -delete; fi
rm -f escaneos.log
echo "datos/ limpio"
