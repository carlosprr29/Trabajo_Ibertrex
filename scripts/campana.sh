#!/bin/bash
# Campaña completa de escaneos de la Práctica 5, tal como se midió en la memoria:
# 2 escaneos dentro de la LAN de la sede central y 19 técnicas contra la DMZ,
# separados 20 s para que sus ventanas de tiempo no se mezclen.
# Uso (desde la raíz del repositorio, con el laboratorio en marcha):
#   ./scripts/campana.sh            # unos 25-30 minutos
# Después: ./scripts/deteccion-zeek.sh y ./scripts/deteccion-suricata.sh
set -u
cd "$(dirname "$0")/.."
PAUSA=20
esc() {
    docker compose exec -T atacante /lab/scripts/escaneos.sh "$@" || echo "[campaña] $1 terminó con error"
    sleep "$PAUSA"
}
echo "[campaña] dentro de la LAN de la sede central"
esc ping 192.168.50.0/24
esc syn 192.168.50.10
echo "[campaña] contra la DMZ"
for t in icmp timestamp mascara protocolo syn connect ack udp so \
         fin null xmas puerto53 fragmentado badsum senuelos versiones scripts sip; do
    esc "$t"
done
echo "[campaña] terminada; escaneos anotados en datos/escaneos.log"
