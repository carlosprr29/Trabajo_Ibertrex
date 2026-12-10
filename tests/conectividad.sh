#!/bin/bash
# Comprueba la matriz de accesos esperada del escenario Ibertex.
# Uso (desde el host, en la raíz del repo): ./tests/conectividad.sh
#
# Los accesos bloqueados se comprueban por TCP y exigen que la conexión se
# quede sin respuesta (timeout): eso solo ocurre si un firewall descarta el
# paquete. Si no hubiera firewall y no hubiera servicio, el destino
# respondería con RST (conexión rechazada) y la prueba FALLARÍA.
cd "$(dirname "$0")/.." || exit 1
ok=0; fallo=0

marca() {  # marca <ok:0|1> <descripción> <detalle>
    if [ "$1" -eq 0 ]; then printf '  OK     %-48s %s\n' "$2" "$3"; ok=$((ok+1))
    else printf '  FALLO  %-48s %s\n' "$2" "$3"; fallo=$((fallo+1)); fi
}

permitido() {  # permitido <contenedor> <descripción> <comando...>
    local cont=$1 desc=$2; shift 2
    if docker exec "$cont" "$@" >/dev/null 2>&1; then marca 0 "$desc" "(funciona)"
    else marca 1 "$desc" "(esperado: funciona; obtenido: no)"; fi
}

filtrado() {  # filtrado <contenedor> <descripción> <ip> <puerto>
    local cont=$1 desc=$2 ip=$3 puerto=$4 rc
    docker exec "$cont" timeout 3 bash -c "echo > /dev/tcp/$ip/$puerto" >/dev/null 2>&1
    rc=$?
    case $rc in
        124) marca 0 "$desc" "(descartado por firewall)" ;;
        0)   marca 1 "$desc" "(esperado: descartado; obtenido: conexión abierta)" ;;
        *)   marca 1 "$desc" "(esperado: descartado; obtenido: rechazado o sin ruta, rc=$rc)" ;;
    esac
}

echo "== Accesos permitidos"
permitido ibertex-cliente-sede1 "Sede1 -> web sede1 (Apache DMZ)"   curl -sf -m 3 http://sede1/
permitido ibertex-cliente-sede2 "Sede2 -> web sede2 (Apache DMZ)"   curl -sf -m 3 http://sede2/
permitido ibertex-cliente-sede1 "Sede1 -> ping Apache"              ping -c1 -W2 192.168.20.10
permitido ibertex-cliente-sede1 "Sede1 -> VoIP SIP 5060/tcp"        bash -c 'echo > /dev/tcp/192.168.20.11/5060'
permitido ibertex-cliente-sede2 "Sede2 -> VoIP SIP 5060/tcp"        bash -c 'echo > /dev/tcp/192.168.20.11/5060'
permitido ibertex-beacon        "Sede2 -> C2 en Internet (HTTP 80)" curl -sf -m 3 http://192.0.2.100/
permitido ibertex-c2            "Internet -> web publicada (DNAT)"  curl -sf -m 3 http://192.0.2.1/

echo "== Accesos que el firewall debe descartar"
filtrado ibertex-cliente-sede1 "Sede1 -> Apache 22/tcp"              192.168.20.10 22
filtrado ibertex-cliente-sede1 "Sede1 -> Internet 8080/tcp"          192.0.2.100   8080
filtrado ibertex-c2            "Internet -> firewall 22/tcp"         192.0.2.1     22
filtrado ibertex-c2            "Internet -> cliente Sede1 80/tcp"    192.168.50.10 80
filtrado ibertex-apache        "DMZ -> cliente Sede2 80/tcp"         192.168.70.10 80
filtrado ibertex-cliente-sede2 "Sede2 -> cliente Sede1 80/tcp"       192.168.50.10 80

echo "== Resultado: $ok correctas, $fallo fallidas"
[ "$fallo" -eq 0 ]
