#!/bin/bash
# Tráfico de fondo de un usuario normal. Sirve de "ruido" para medir
# falsos positivos de Zeek, Suricata y RITA.
#   - Siempre: visitas irregulares a la intranet de su sede y algún ping.
#   - Si EXTERNA tiene una URL: además, de vez en cuando, visita esa web de
#     Internet (navegación humana: intervalos irregulares).
#   - Si PERIODICO tiene una URL: un proceso aparte la consulta cada
#     INTERVALO_PERIODICO segundos exactos, como un agente legítimo de
#     actualizaciones o de monitorización.
SEDE=${SEDE:-sede1}
EXTERNA=${EXTERNA:-}
PERIODICO=${PERIODICO:-}
INTERVALO_PERIODICO=${INTERVALO_PERIODICO:-60}
echo "[cliente] intranet=http://$SEDE/ internet=${EXTERNA:-no} periodico=${PERIODICO:-no}"

if [ -n "$PERIODICO" ]; then
    ( while true; do
          curl -s -o /dev/null -m 5 "$PERIODICO" || true
          sleep "$INTERVALO_PERIODICO"
      done ) &
fi

while true; do
    curl -s -o /dev/null -m 5 "http://$SEDE/" || true
    if [ -n "$EXTERNA" ] && [ $(( RANDOM % 3 )) -eq 0 ]; then
        curl -s -o /dev/null -m 5 "$EXTERNA" || true
    fi
    [ $(( RANDOM % 4 )) -eq 0 ] && ping -c 1 -W 1 192.168.20.10 >/dev/null 2>&1
    sleep $(( 5 + RANDOM % 55 ))
done
