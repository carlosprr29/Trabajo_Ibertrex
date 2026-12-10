#!/bin/sh
# Arranque común de todos los equipos del laboratorio.
#
#  IFACES  "nombre=IP ..."  renombra la interfaz que tiene esa IP (wan, lan...)
#                           para que las reglas nftables sean legibles.
#  ROUTES  "ruta;ruta;..."  rutas estáticas, p. ej. "default via 192.168.40.1"
#  NFT     fichero .nft     reglas de firewall que se cargan al arrancar
#  NAT_PAT 1                (firewalls de sede) carga también nat-pat.nft
#
# Al terminar crea /run/lab-listo (lo usa el healthcheck) y ejecuta el CMD.
set -eu

log() { echo "[lab-init $(hostname)] $*"; }

for par in ${IFACES:-}; do
    nombre=${par%%=*}
    dir=${par#*=}
    actual=$(ip -o -4 addr show | awk -v ip="$dir" '{split($4, a, "/"); if (a[1] == ip) print $2}')
    if [ -z "$actual" ]; then
        log "ERROR: ninguna interfaz tiene la IP $dir"; exit 1
    fi
    if [ "$actual" != "$nombre" ]; then
        ip link set dev "$actual" down
        ip link set dev "$actual" name "$nombre"
        ip link set dev "$nombre" up
        log "interfaz $actual -> $nombre ($dir)"
    fi
done

if [ -n "${ROUTES:-}" ]; then
    viejo_ifs=$IFS; IFS=';'
    for r in $ROUTES; do
        IFS=$viejo_ifs
        # shellcheck disable=SC2086
        ip route replace $r
        log "ruta: $r"
        IFS=';'
    done
    IFS=$viejo_ifs
fi

if [ -n "${NFT:-}" ]; then
    nft -f "$NFT"
    log "reglas cargadas: $NFT"
    if [ "${NAT_PAT:-0}" = "1" ] && [ -f "$(dirname "$NFT")/nat-pat.nft" ]; then
        nft -f "$(dirname "$NFT")/nat-pat.nft"
        log "NAT PAT activado (ejercicio 5.2.4 de la P7)"
    fi
fi

touch /run/lab-listo
exec "$@"
