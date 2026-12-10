#!/bin/bash
# Beaconing simulado: el equipo "infectado" de la Sede 2 consulta a su C2
# cada BEACON_INTERVAL segundos, con un jitter aleatorio de 0..BEACON_JITTER s.
# No es malware: es una petición HTTP periódica con curl.
C2=${C2_URL:-http://192.0.2.100/}
INTERVALO=${BEACON_INTERVAL:-10}
JITTER=${BEACON_JITTER:-2}
UA=${BEACON_UA:-Mozilla/5.0 (Windows NT 10.0; Win64; x64)}
echo "[beacon] destino=$C2 intervalo=${INTERVALO}s jitter=${JITTER}s"
while true; do
    curl -s -o /dev/null -m 5 -A "$UA" "$C2" || true
    sleep $(( INTERVALO + RANDOM % (JITTER + 1) ))
done
