#!/bin/sh
# Permite el enrutamiento entre las redes del laboratorio en el host.
#
# Por qué: las redes del laboratorio son "internal" y Docker añade reglas
# (cadena DOCKER-INTERNAL) que descartan todo paquete cuyo origen o destino no
# pertenezca a la subred del bridge. Si el módulo br_netfilter está cargado
# (bridge-nf-call-iptables=1), esas reglas se aplican también al tráfico que
# atraviesa los bridges y rompen el enrutamiento entre sedes, que en este
# laboratorio hacen los propios contenedores (isp, fw-*).
#
# Solución acotada: aceptar en DOCKER-USER (se evalúa antes que las reglas de
# Docker) solo el tráfico que entra y sale por bridges del laboratorio
# (prefijo ibx-). No abre nada hacia el host ni hacia Internet.
# Requiere root. Es idempotente. Para deshacerlo: ./scripts/preparar-host.sh --quitar
set -eu
REGLA="-i ibx-+ -o ibx-+ -m comment --comment ibertex-lab -j ACCEPT"
if [ "${1:-}" = "--quitar" ]; then
    # shellcheck disable=SC2086
    iptables -D DOCKER-USER $REGLA 2>/dev/null && echo "Regla eliminada" || echo "No había regla"
    exit 0
fi
# shellcheck disable=SC2086
if iptables -C DOCKER-USER $REGLA 2>/dev/null; then
    echo "Regla DOCKER-USER del laboratorio ya presente"
else
    # shellcheck disable=SC2086
    iptables -I DOCKER-USER $REGLA
    echo "Regla DOCKER-USER del laboratorio añadida"
fi
