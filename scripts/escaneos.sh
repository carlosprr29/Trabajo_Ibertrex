#!/bin/bash
# Escaneos de reconocimiento desde el equipo atacante (toma libre de la Sede 1).
# Uso (desde el host):  docker compose exec atacante /lab/scripts/escaneos.sh <tipo> [objetivo]
# Registra cada ejecución con hora de inicio y fin en /lab/datos/escaneos.log
# para poder cruzarla después con las alertas (verdad de referencia).
TIPO=${1:-syn}
OBJ=${2:-192.168.20.0/24}
REG=/lab/datos/escaneos.log
case "$TIPO" in
    ping)     ARGS="-sn" ;;
    syn)      ARGS="-sS -T4 --top-ports 1000" ;;
    connect)  ARGS="-sT -T4 --top-ports 1000" ;;
    versiones) ARGS="-sS -sV -T4 --top-ports 100" ;;
    udp)      ARGS="-sU -T4 --top-ports 50" ;;
    lento)    ARGS="-sS -T1 -p 21,22,23,25,80,443,3306,5060,8080" ;;
    sip)      ARGS="-sU -p 5060 --script sip-methods,sip-enum-users" ;;
    *) echo "tipos: ping syn connect versiones udp lento sip"; exit 1 ;;
esac
INI=$(date -u +%FT%TZ)
echo "[escaneo] nmap $ARGS $OBJ"
nmap $ARGS "$OBJ"
FIN=$(date -u +%FT%TZ)
echo "$INI;$FIN;$TIPO;$OBJ;nmap $ARGS" >> "$REG"
echo "[escaneo] registrado en $REG ($INI -> $FIN)"
