#!/bin/bash
# Escenario de prueba de la ampliación y de la excelencia (ia/verdad.json):
#   1. escaneo SYN del atacante (192.168.50.11) contra Apache;
#   2. 30 conexiones casi simultáneas del cliente legítimo (192.168.50.10);
#   3. escaneo con señuelos, que hace aparecer 192.168.50.20 y .21 como atacantes.
# Uso (desde la raíz del repositorio): ./scripts/escenario-triaje.sh
# Después, en los 10 minutos siguientes: docker compose run --rm triaje --ultimos 10
# El script espera 60 s al final: Zeek no escribe una conexión sin respuesta en
# conn.log hasta unos segundos después, y sin esa espera el resumen saldría incompleto.
set -eu
cd "$(dirname "$0")/.."
docker compose exec -T atacante /lab/scripts/escaneos.sh syn 192.168.20.10
sleep 20
echo "[escenario] 30 conexiones del cliente de la sede central a su web"
docker exec ibertex-cliente-sede1 bash -c 'for i in $(seq 30); do curl -s -o /dev/null http://192.168.20.10/ & done; wait'
sleep 20
docker compose exec -T atacante /lab/scripts/escaneos.sh senuelos 192.168.20.10
echo "[escenario] esperando 60 s a que Zeek termine de escribir las conexiones..."
sleep 60
echo "[escenario] terminado a las $(date -u +%H:%M:%S) UTC"
