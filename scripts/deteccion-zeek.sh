#!/bin/bash
# Detección de escaneos a partir de los registros de Zeek (conn.log).
#
# Para cada escaneo anotado en datos/escaneos.log, y para cada sensor
# (zeek = WAN del CPD, zeek-lan = LAN de la sede central), cuenta las
# conexiones que inició el atacante dentro de la ventana del escaneo:
#   - equipos distintos contactados
#   - destinos distintos (equipo:puerto/protocolo)
#   - cómo terminaron (conn_state: S0, REJ, SF, OTH...)
# Criterio: se considera DETECTADO si el atacante tocó al menos
# UMBRAL_PUERTOS destinos distintos o UMBRAL_HOSTS equipos distintos.
# Ningún equipo legítimo del laboratorio se acerca a esos valores.
#
# Uso (desde la raíz del repo):  ./scripts/deteccion-zeek.sh
# Resultado también en datos/resultados/deteccion-zeek.csv
# Nota: Zeek escribe cada conexión cuando la da por cerrada; tras un
# escaneo, espera unos minutos antes de ejecutar este script.
set -eu
cd "$(dirname "$0")/.."
ATACANTE=${ATACANTE:-192.168.50.11}
UMBRAL_PUERTOS=${UMBRAL_PUERTOS:-20}
UMBRAL_HOSTS=${UMBRAL_HOSTS:-10}
MARGEN=${MARGEN:-10}          # segundos añadidos al final de la ventana
# La ventana de cada escaneo va de su inicio a su fin + MARGEN, pero nunca
# pasa del inicio del escaneo siguiente: así dos escaneos seguidos no se
# atribuyen las conexiones del otro.
REG=datos/escaneos.log
OUT=datos/resultados/deteccion-zeek.csv

[ -s "$REG" ] || { echo "No hay escaneos registrados en $REG"; exit 1; }
mkdir -p datos/resultados
echo "inicio;tipo;objetivo;sensor;conexiones;equipos;destinos;estados;detectado" > "$OUT"
printf '%-20s %-11s %-16s %-8s %6s %7s %8s  %-26s %s\n' \
    INICIO TIPO OBJETIVO SENSOR CONEX EQUIPOS DESTINOS ESTADOS DETECTADO

mapfile -t LINEAS < "$REG"
for i in "${!LINEAS[@]}"; do
    IFS=';' read -r ini fin tipo obj _ <<< "${LINEAS[$i]}"
    sig=""
    if [ $((i+1)) -lt ${#LINEAS[@]} ]; then sig=${LINEAS[$((i+1))]%%;*}; fi
    for sensor in zeek zeek-lan; do
        f="datos/$sensor/conn.log"
        [ -s "$f" ] || continue
        IFS=$'\t' read -r n h p e d < <(jq -rs \
            --arg a "$ATACANTE" --arg ini "$ini" --arg fin "$fin" --arg sig "$sig" \
            --argjson m "$MARGEN" --argjson up "$UMBRAL_PUERTOS" --argjson uh "$UMBRAL_HOSTS" '
            ($ini | fromdateiso8601) as $t0
            | ([ ($fin | fromdateiso8601) + $m,
                 (if $sig == "" then infinite else ($sig | fromdateiso8601) end) ] | min) as $t1
            | [ .[] | select(."id.orig_h" == $a and .ts >= $t0 and .ts < $t1) ] as $c
            | ($c | length) as $n
            | ([ $c[] | ."id.resp_h" ] | unique | length) as $h
            | ([ $c[] | "\(."id.resp_h"):\(."id.resp_p")/\(.proto)" ] | unique | length) as $p
            | ([ $c[] | .conn_state ] | group_by(.) | map("\(.[0])=\(length)") | join(",")) as $e
            | [ $n, $h, $p, (if $e == "" then "-" else $e end),
                (if $p >= $up or $h >= $uh then "SI" else "no" end) ] | @tsv' "$f")
        printf '%-20s %-11s %-16s %-8s %6s %7s %8s  %-26s %s\n' "$ini" "$tipo" "$obj" "$sensor" "$n" "$h" "$p" "$e" "$d"
        echo "$ini;$tipo;$obj;$sensor;$n;$h;$p;$e;$d" >> "$OUT"
    done
done
echo
echo "Criterio: detectado si >= $UMBRAL_PUERTOS destinos o >= $UMBRAL_HOSTS equipos distintos desde $ATACANTE."
echo "Resultado guardado en $OUT"
