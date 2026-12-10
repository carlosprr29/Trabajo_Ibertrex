#!/bin/sh
# Importa en RITA los logs de Zeek y guarda el resultado en CSV.
# Uso (desde el host, en la raíz del repo): ./scripts/rita.sh [base_de_datos]
set -eu
DB=${1:-ibertex}
mkdir -p datos/resultados
docker compose --profile rita up -d clickhouse
docker compose --profile rita run --rm rita import --database="$DB" --logs=/logs --rebuild
docker compose --profile rita run --rm rita view --stdout "$DB" > "datos/resultados/rita-$DB.csv"
echo "Resultado en datos/resultados/rita-$DB.csv"
head -5 "datos/resultados/rita-$DB.csv"
