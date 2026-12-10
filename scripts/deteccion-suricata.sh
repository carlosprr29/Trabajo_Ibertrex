#!/bin/bash
# Detección de escaneos a partir de las alertas de Suricata (eve.json).
#
# Para cada escaneo anotado en datos/escaneos.log, busca las alertas cuyo
# origen es el atacante dentro de la ventana del escaneo (misma ventana que
# deteccion-zeek.sh) y muestra:
#   - cuántas alertas hubo y de qué reglas (sid)
#   - cuántos segundos pasaron desde el inicio del escaneo hasta la primera
#     alerta (latencia de detección)
# Criterio: se considera DETECTADO si hubo al menos una alerta.
#
# Uso (desde la raíz del repo):  ./scripts/deteccion-suricata.sh
# Resultado también en datos/resultados/deteccion-suricata.csv
set -eu
cd "$(dirname "$0")/.."
ATACANTE=${ATACANTE:-192.168.50.11}
MARGEN=${MARGEN:-10}
REG=datos/escaneos.log
EVE=datos/suricata/eve.json
OUT=datos/resultados/deteccion-suricata.csv

[ -s "$REG" ] || { echo "No hay escaneos registrados en $REG"; exit 1; }
[ -s "$EVE" ] || { echo "No existe $EVE"; exit 1; }
mkdir -p datos/resultados
echo "inicio;tipo;objetivo;alertas;reglas;primera_alerta_s;detectado" > "$OUT"
printf '%-20s %-11s %-16s %7s  %-22s %10s  %s\n' INICIO TIPO OBJETIVO ALERTAS REGLAS "1ª ALERTA" DETECTADO

# Solo las alertas, con la hora en segundos (eve usa "2026-12-10T16:33:36.805947+0000")
ALERTAS=$(jq -c 'select(.event_type == "alert")
    | { t: ((.timestamp[0:19] + "Z" | fromdateiso8601) + ("0" + .timestamp[19:26] | tonumber)),
        src: .src_ip, sid: .alert.signature_id }' "$EVE")

mapfile -t LINEAS < "$REG"
for i in "${!LINEAS[@]}"; do
    IFS=';' read -r ini fin tipo obj _ <<< "${LINEAS[$i]}"
    sig=""
    if [ $((i+1)) -lt ${#LINEAS[@]} ]; then sig=${LINEAS[$((i+1))]%%;*}; fi
    IFS=$'\t' read -r n reglas lat d < <(printf '%s\n' "$ALERTAS" | jq -rs \
        --arg a "$ATACANTE" --arg ini "$ini" --arg fin "$fin" --arg sig "$sig" --argjson m "$MARGEN" '
        ($ini | fromdateiso8601) as $t0
        | ([ ($fin | fromdateiso8601) + $m,
             (if $sig == "" then infinite else ($sig | fromdateiso8601) end) ] | min) as $t1
        | [ .[] | select(. != null and .src == $a and .t >= $t0 and .t < $t1) ] as $c
        | [ ($c | length),
            ([ $c[].sid | tostring ] | unique | join(",") | if . == "" then "-" else . end),
            (if ($c | length) > 0 then ([ $c[].t ] | min - $t0 | . * 10 | round / 10 | tostring) else "-" end),
            (if ($c | length) > 0 then "SI" else "no" end) ] | @tsv')
    printf '%-20s %-11s %-16s %7s  %-22s %10s  %s\n' "$ini" "$tipo" "$obj" "$n" "$reglas" "$lat" "$d"
    echo "$ini;$tipo;$obj;$n;$reglas;$lat;$d" >> "$OUT"
done
echo
echo "Criterio: detectado si hay al menos una alerta de Suricata con origen $ATACANTE."
echo "Reglas: 1000001 = escaneo SYN, 1000002 = escaneo UDP, 1000003 = sondeo SIP."
echo "Resultado guardado en $OUT"
