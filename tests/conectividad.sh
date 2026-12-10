#!/bin/bash
# Comprueba la matriz de accesos esperada (P7 + políticas de Ibertex).
# Uso (desde el host, en la raíz del repo): ./tests/conectividad.sh
# Cada prueba indica si el acceso DEBE funcionar (si) o NO (no).
cd "$(dirname "$0")/.." || exit 1
ok=0; fallo=0

prueba() {  # prueba <esperado si|no> <contenedor> <descripción> <comando...>
    local esperado=$1 cont=$2 desc=$3; shift 3
    if docker exec "$cont" "$@" >/dev/null 2>&1; then r=si; else r=no; fi
    if [ "$r" = "$esperado" ]; then
        printf '  OK     %-55s (esperado: %s)\n' "$desc" "$esperado"; ok=$((ok+1))
    else
        printf '  FALLO  %-55s (esperado: %s, obtenido: %s)\n' "$desc" "$esperado" "$r"; fallo=$((fallo+1))
    fi
}

echo "== Rutas y servicios permitidos"
prueba si ibertex-cliente-sede1 "Sede1 -> web sede1 (Apache DMZ)"      curl -sf -m 3 http://sede1/
prueba si ibertex-cliente-sede2 "Sede2 -> web sede2 (Apache DMZ)"      curl -sf -m 3 http://sede2/
prueba si ibertex-cliente-sede1 "Sede1 -> ping Apache"                 ping -c1 -W2 192.168.20.10
prueba si ibertex-beacon        "Sede2 -> C2 en Internet (HTTP)"       curl -sf -m 3 http://192.0.2.100/
prueba si ibertex-c2            "Internet -> web publicada (DNAT)"     curl -sf -m 3 http://192.0.2.1/
prueba si ibertex-apache        "Apache -> MySQL 3306"                 bash -c 'echo > /dev/tcp/192.168.11.2/3306'
echo "== Accesos que deben estar bloqueados"
prueba no ibertex-cliente-sede1 "Sede1 -> MySQL 3306"                  bash -c 'timeout 3 bash -c "echo > /dev/tcp/192.168.11.2/3306"'
prueba no ibertex-cliente-sede1 "Sede1 -> Apache 22/tcp"               bash -c 'timeout 3 bash -c "echo > /dev/tcp/192.168.20.10/22"'
prueba no ibertex-c2            "Internet -> cliente Sede1"            ping -c1 -W2 192.168.50.10
prueba no ibertex-apache        "DMZ -> cliente Sede2 (entrada a sede)" ping -c1 -W2 192.168.70.10
prueba no ibertex-cliente-sede2 "Sede2 -> cliente Sede1 (entrada a sede)" ping -c1 -W2 192.168.50.10

echo "== Resultado: $ok correctas, $fallo fallidas"
[ "$fallo" -eq 0 ]
