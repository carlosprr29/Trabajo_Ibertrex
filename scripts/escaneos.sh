#!/bin/bash
# Escaneos de reconocimiento desde el equipo atacante (toma libre de la sede central).
# Reproducen las técnicas de la Práctica 5 (apartados 4.2 y 4.3).
# Uso (desde el host):  docker compose exec atacante /lab/scripts/escaneos.sh <tipo> [objetivo]
# Objetivo por defecto: la DMZ. Cada ejecución queda en /lab/datos/escaneos.log
# con su hora de inicio y fin (verdad de referencia para medir la detección).
TIPO=${1:-}
OBJ=${2:-192.168.20.0/24}
REG=/lab/datos/escaneos.log
P="--top-ports 100"
case "$TIPO" in
    # Descubrimiento de equipos (P5 4.2.4 y 4.2.5)
    ping)       ARGS="-sn" ;;
    icmp)       ARGS="-sn -PE" ;;
    timestamp)  ARGS="-sn -PP" ;;
    mascara)    ARGS="-sn -PM" ;;
    arp)        ARGS="-sn -PR" ;;
    protocolo)  ARGS="-sn -PO" ;;
    # Escaneo de puertos (P5 4.2.1 a 4.2.3 y 4.2.6)
    syn)        ARGS="-sS -T4 --top-ports 1000" ;;
    connect)    ARGS="-sT -T4 --top-ports 1000" ;;
    ack)        ARGS="-sA -T4 $P" ;;
    udp)        ARGS="-sU -T4 --top-ports 50" ;;
    so)         ARGS="-O -T4 $P" ;;
    # Técnicas sigilosas (P5 4.2.8)
    fin)        ARGS="-sF -T4 $P" ;;
    null)       ARGS="-sN -T4 $P" ;;
    xmas)       ARGS="-sX -T4 $P" ;;
    lento)      ARGS="-sS -T1 --max-rate 10 -p 21,22,23,25,80,443,5060,8080" ;;
    senuelos)   ARGS="-sS -T4 -D 192.168.50.20,192.168.50.21,ME $P" ;;
    suplantado) ARGS="-sS -T4 -Pn -e eth0 -S 192.168.50.99 $P" ;;
    puerto53)   ARGS="-sS -T4 -g 53 $P" ;;
    fragmentado) ARGS="-sS -T4 -f $P" ;;
    badsum)     ARGS="-sS -T4 --badsum $P" ;;
    # Técnicas avanzadas (P5 4.3 y 7.2)
    versiones)  ARGS="-sS -sV -T4 $P" ;;
    scripts)    ARGS="-sS -sC -T4 $P" ;;
    sip)        ARGS="-sU -p 5060 --script sip-methods,sip-enum-users" ;;
    *)
        echo "Uso: escaneos.sh <tipo> [objetivo]"
        echo "  descubrimiento: ping icmp timestamp mascara arp protocolo"
        echo "  puertos:        syn connect ack udp so"
        echo "  sigilosos:      fin null xmas lento senuelos suplantado puerto53 fragmentado badsum"
        echo "  avanzados:      versiones scripts sip"
        exit 1 ;;
esac
INI=$(date -u +%FT%TZ)
echo "[escaneo] nmap $ARGS $OBJ"
nmap $ARGS "$OBJ"
FIN=$(date -u +%FT%TZ)
echo "$INI;$FIN;$TIPO;$OBJ;nmap $ARGS" >> "$REG"
echo "[escaneo] registrado en $REG ($INI -> $FIN)"
