# Ibertex Logística · Laboratorio NDR (Trabajo 5)

Laboratorio reproducible en Docker para el **Trabajo 5 (Detección y respuesta de red)** del módulo de Seguridad de Redes. Reproduce el escenario reducido del caso Ibertex (sede central, delegación, firewall del CPD, DMZ con web y VoIP, e Internet), con el direccionamiento de la **Práctica 7**, y añade los sensores (Zeek, Suricata y RITA) y la respuesta automática (CrowdSec con bouncer nftables, o fail2ban).

## 1. Topología

```
          SEDE 1 (sede central)                         SEDE 2 (delegación)
  cliente-sede1 .10   atacante .11            cliente-sede2 .10   beacon .11
          └── LAN 192.168.50.0/24 ──┐                 ┌── LAN 192.168.70.0/24 ──┘
                          fw-sede1 .1 / .2       fw-sede2 .1 / .2
                    WAN 192.168.40.0/24 │             │ WAN 192.168.60.0/24
                                        └──── isp ────┘      (.1 en cada red)
                                               │ 192.168.30.0/24 (WAN CPD)
                                         fw-dc .2  ◄── Zeek + Suricata en "wan"
                                          │     │
   DMZ 192.168.20.0/24 (.1) ──────────────┘     └── Internet 192.0.2.0/24 (.1)
     apache .10 (vhosts sede1, sede2)                 c2 .100 (TEST-NET-1)
     voip   .11 (Asterisk, extensión 100)                web-externa .80 (web normal)
```

| Escenario Ibertex | En este laboratorio | Comentario |
|---|---|---|
| Sede central | Sede 1 de la P7: `fw-sede1`, `cliente-sede1`, `atacante` | WAN 192.168.40.0/24, LAN 192.168.50.0/24. El atacante está en una toma de esta LAN. |
| Delegación | Sede 2 de la P7: `fw-sede2`, `cliente-sede2`, `beacon` | WAN 192.168.60.0/24, LAN 192.168.70.0/24. |
| Firewall | `fw-dc` (Linux + nftables) | Sustituye al firewall comercial de la P7. |
| DMZ: web y VoIP | `apache` (.10) y `voip` (Asterisk, .11) | Mismas IP que el frontend de la P7. |
| Internet | Red `internet` 192.0.2.0/24 con `c2` y `web-externa` | `c2` (.100) es el destino del beaconing; `web-externa` (.80) el del tráfico legítimo hacia fuera. |
| Tránsito entre sedes y CPD | Un único router `isp` | Simplifica los routers Red-ISP-1…5 de la P7. |

No se incluyen las sedes 3 y 4, el backend (MySQL) ni el puesto del administrador de la P7: no forman parte del escenario reducido de Ibertex.

**Puntos de captura:**
- **WAN del CPD** (`zeek`, `suricata`, comparten la red de `fw-dc` y escuchan en `wan`). La salida a Internet de las sedes está centralizada en el CPD, así que aquí se ve tanto el escaneo de la sede central hacia la DMZ como el beaconing de la delegación hacia Internet.
- **LAN de la sede central** (`zeek-lan`, escucha en el bridge `ibx-lan-sede1` del host, como un puerto espejo del switch). Cubre el escaneo del atacante contra su propia LAN, que no pasa por ningún firewall.

### Políticas de firewall (nftables)
- **fw-sede1 / fw-sede2** (P7, ejercicio 5.2.1): la LAN puede salir y desde fuera no se puede iniciar ninguna conexión. Con `NAT_PAT=1` en `.env` se activa además el NAT PAT del ejercicio 5.2.4.
- **fw-dc**: las sedes acceden a la web (Apache 80/tcp), a la VoIP (Asterisk 5060/udp y tcp) y hacen ping a la DMZ. Hacia Internet solo pueden usar web y DNS (80 y 443/tcp, 53/udp; P7, ejercicio propuesto 7.1). Desde Internet solo se llega a Apache:80, mediante DNAT sobre 192.0.2.1 (P7, apartado 4.2). Todo lo demás se descarta.

## 2. Requisitos
- Linux (probado en Kali) con Docker Engine y el plugin Compose v2.
- Conexión a Internet **solo durante la construcción** de las imágenes y la primera descarga del hub de CrowdSec.
- RAM orientativa: unos 2 GB para la topología con los sensores, y unos 2 GB más con RITA y ClickHouse.
- Usuario con permiso para usar Docker (grupo `docker`).

## 3. Despliegue (un solo comando)

```bash
docker compose up -d --build
```

Con eso se construyen las imágenes, se crean las redes y arrancan la topología y los sensores (perfil `ndr`, activo por defecto en `.env`). Para comprobarlo: `docker compose ps` (todos los equipos deben aparecer como `healthy`) y `./tests/conectividad.sh` (matriz de accesos permitidos y descartados).

El primer servicio que arranca, `preparar-host`, es un contenedor de un solo uso que añade **una única regla** en la cadena `DOCKER-USER` del host. Esa regla acepta el tráfico que entra y sale por los bridges del laboratorio (prefijo `ibx-`). Sin ella, si el módulo `br_netfilter` está cargado, las reglas `DOCKER-INTERNAL` de Docker descartan los paquetes enrutados entre subredes y las sedes no se ven entre sí. La regla no abre nada hacia el host ni hacia Internet y desaparece al reiniciar el host. Para quitarla antes: `sudo iptables -D DOCKER-USER -i ibx-+ -o ibx-+ -m comment --comment ibertex-lab -j ACCEPT`.

Las redes del laboratorio son `internal` y tienen `inhibit_ipv4`: el host no tiene IP en ellas, no forma parte del laboratorio y no hay salida real a Internet.

Las redes del laboratorio son `internal` y tienen `inhibit_ipv4`: el host no tiene IP en ellas, no forma parte del laboratorio y no hay salida real a Internet.

## 4. Uso: nivel mínimo (Zeek + Suricata + RITA)

```bash
# Escaneo desde el atacante (sin argumentos muestra los tipos de la P5)
docker compose exec atacante /lab/scripts/escaneos.sh syn                 # contra la DMZ
docker compose exec atacante /lab/scripts/escaneos.sh syn 192.168.50.10   # dentro de su LAN
cat datos/suricata/fast.log       # alertas de Suricata (reglas en sensores/suricata/local.rules)
ls datos/zeek/ datos/zeek-lan/    # conn.log, http.log... en JSON (WAN del CPD y LAN de la sede central)
./scripts/deteccion-zeek.sh       # ¿qué escaneos detecta Zeek? -> datos/resultados/deteccion-zeek.csv
./scripts/rita.sh                 # importa datos/zeek en RITA -> datos/resultados/rita-ibertex.csv
```

- **Verdad de referencia:** cada escaneo queda anotado en `datos/escaneos.log` con su hora de inicio y de fin, para cruzarlo con las alertas y calcular la tasa de detección.
- **Tráfico legítimo hacia Internet (control para RITA):** `cliente-sede1` visita `web-externa` de forma irregular, y `cliente-sede2` la consulta cada 60 s exactos, como un agente de actualizaciones (prueba de falso positivo).
- **Beaconing:** el contenedor `beacon` (192.168.70.11) hace un GET a `http://192.0.2.100/` cada `BEACON_INTERVAL` segundos, más un jitter aleatorio de 0 a `BEACON_JITTER` segundos (10 y 2 s por defecto, configurables en `.env`).
- **Captura de 60 s en la WAN del CPD** (queda en `datos/pcap/`):
  ```bash
  docker run --rm --network container:ibertex-fw-dc --cap-add NET_RAW \
    -v "$PWD/datos/pcap:/pcap" --entrypoint timeout ibertex/equipo:2.0 \
    60 tcpdump -i wan -w /pcap/captura.pcap
  ```

## 5. Uso: ampliación (bloqueo automático)

```bash
COMPOSE_PROFILES=ndr,crowdsec docker compose up -d     # o ndr,fail2ban (no los dos a la vez)
docker compose exec atacante /lab/scripts/escaneos.sh syn
docker exec ibertex-crowdsec cscli decisions list       # bloqueos de CrowdSec
docker exec ibertex-fail2ban fail2ban-client status suricata-ibertex   # bloqueos de fail2ban
```

- **CrowdSec** lee el `eve.json` de Suricata (colección `crowdsecurity/suricata`) y publica las decisiones en su API local. La API central (CAPI) está desactivada (`DISABLE_ONLINE_API=true`).
- **Bouncer nftables:** el contenedor `crowdsec-bouncer` comparte el espacio de red de `fw-dc` y engancha las cadenas **input y forward**.
- **fail2ban** usa la misma fuente (alertas de severidad 1 de Suricata) y el mismo punto de bloqueo (tabla `inet f2b`, hooks forward e input).

## 6. Parar y limpiar

```bash
docker compose --profile "*" down            # para todo, incluidos los perfiles
docker compose --profile "*" down -v         # además borra los volúmenes (ClickHouse, CrowdSec)
sudo ./scripts/limpiar-datos.sh              # borra datos/ (los ficheros los crean los contenedores como root)
```

## 7. Estructura

```
compose.yaml            topología, sensores y perfiles (ndr, rita, crowdsec, fail2ban)
.env                    perfiles por defecto, beaconing, NAT, versiones de imagen
docker/                 Dockerfile (targets equipo, fw, web) y lab-init.sh
red/nft/                políticas nftables de cada firewall
servicios/              web (virtualhosts), voip (Asterisk) y c2
sensores/               configuración de Zeek y reglas de Suricata
respuesta/              CrowdSec (acquis y bouncer) y fail2ban (jail, filtro, acción)
rita/                   configuración de RITA v5.1.2 (sin feeds online ni update check)
scripts/                beaconing, tráfico legítimo, escaneos, RITA, limpieza de datos
tests/conectividad.sh   matriz de accesos esperados
datos/                  salida de sensores, capturas y resultados (no se versiona)
```

## 8. Limitaciones conocidas
- El tráfico entre sedes no atraviesa ningún sensor. Dentro de las LAN solo se vigila la de la sede central.
- Con `NAT_PAT=1`, el sensor ve la IP WAN del firewall de sede en lugar de la del equipo atacante. CrowdSec y fail2ban bloquearían entonces a **toda la sede**.
- El beaconing es HTTP en claro y con un periodo corto, pensado para que la demostración sea rápida. Un C2 real usa TLS y periodos más largos.
