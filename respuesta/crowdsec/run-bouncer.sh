#!/bin/sh
set -eu
sed "s/__BOUNCER_KEY__/${CROWDSEC_BOUNCER_KEY}/" /config/bouncer.yaml.plantilla > /tmp/bouncer.yaml
echo "[bouncer] esperando a la API local de CrowdSec..."
until curl -s -o /dev/null http://172.31.255.10:8080/health; do sleep 2; done
exec crowdsec-firewall-bouncer -c /tmp/bouncer.yaml
