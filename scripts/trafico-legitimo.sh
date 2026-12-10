#!/bin/bash
# Tráfico de fondo de un usuario normal: visitas irregulares a la intranet
# de su sede y algún ping. Sirve de "ruido" para medir falsos positivos.
SEDE=${SEDE:-sede1}
echo "[cliente] generando tráfico legítimo hacia http://$SEDE/"
while true; do
    curl -s -o /dev/null -m 5 "http://$SEDE/" || true
    [ $(( RANDOM % 4 )) -eq 0 ] && ping -c 1 -W 1 192.168.20.10 >/dev/null 2>&1
    sleep $(( 5 + RANDOM % 55 ))
done
