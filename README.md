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
- Linux (probado en Kali 2025 con 6 núcleos y 10 GB de RAM) con Docker Engine y el plugin Compose v2.
- Usuario con permiso para usar Docker (grupo `docker`) y `jq` en el host (lo usan los scripts de detección).
- Conexión a Internet para construir las imágenes y descargar las de terceros, la primera vez que arranca CrowdSec (colección del hub) y la primera vez que se usa el triaje (modelo de Ollama, 2,5 GB). Después, el laboratorio funciona sin Internet.
- RAM orientativa: unos 2 GB para la topología con los sensores; unos 2 GB más con RITA y ClickHouse; unos 3,5 GB más con Ollama durante el triaje.
- Disco: unos 15 GB con todos los perfiles (imágenes, base de datos de RITA y modelo de Ollama).

## 3. Despliegue (un solo comando)

```bash
docker compose up -d --build
```

Con eso se construyen las imágenes, se crean las redes y arrancan la topología y los sensores (perfil `ndr`, activo por defecto en `.env`). Para comprobarlo: `docker compose ps` (todos los equipos deben aparecer como `healthy`) y `./tests/conectividad.sh` (matriz de accesos permitidos y descartados).

El primer servicio que arranca, `preparar-host`, es un contenedor de un solo uso que añade **una única regla** en la cadena `DOCKER-USER` del host. Esa regla acepta el tráfico que entra y sale por los bridges del laboratorio (prefijo `ibx-`). Sin ella, si el módulo `br_netfilter` está cargado, las reglas `DOCKER-INTERNAL` de Docker descartan los paquetes enrutados entre subredes y las sedes no se ven entre sí. La regla no abre nada hacia el host ni hacia Internet y desaparece al reiniciar el host. Para quitarla antes: `sudo iptables -D DOCKER-USER -i ibx-+ -o ibx-+ -m comment --comment ibertex-lab -j ACCEPT`.

Las redes del laboratorio son `internal` y tienen `inhibit_ipv4`: el host no tiene IP en ellas, no forma parte del laboratorio y no hay salida real a Internet.

## 4. Uso: nivel mínimo (Zeek + Suricata + RITA)

```bash
# Escaneo desde el atacante (sin argumentos muestra los tipos de la P5)
docker compose exec atacante /lab/scripts/escaneos.sh syn                 # contra la DMZ
docker compose exec atacante /lab/scripts/escaneos.sh syn 192.168.50.10   # dentro de su LAN
cat datos/suricata/fast.log       # alertas de Suricata (reglas en sensores/suricata/local.rules)
ls datos/zeek/ datos/zeek-lan/    # conn.log, http.log... en JSON (WAN del CPD y LAN de la sede central)
./scripts/campana.sh              # campaña completa de la memoria: 2 escaneos en la LAN y 19 contra la DMZ (~30 min)
./scripts/deteccion-zeek.sh       # ¿qué escaneos detecta Zeek? -> datos/resultados/deteccion-zeek.csv
./scripts/deteccion-suricata.sh   # ¿qué escaneos detecta Suricata? -> datos/resultados/deteccion-suricata.csv
./scripts/rita.sh                 # importa datos/zeek en RITA -> datos/resultados/rita-ibertex.csv
```

- **Registros de Zeek:** Zeek vuelve a escribir sus registros desde cero cada vez que arranca su contenedor. Para analizar con RITA o con el triaje varias horas de tráfico, no reinicies el laboratorio entre medias (o copia antes `datos/zeek/`).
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

CrowdSec y fail2ban leen las mismas alertas (las de prioridad 1 de Suricata en `eve.json`) y bloquean en el mismo sitio (`fw-dc`, cadenas *input* y *forward*), para poder compararlos. **No deben funcionar a la vez**: se usa una y, antes de pasar a la otra, se para la primera.

### CrowdSec (perfil `crowdsec`)

```bash
COMPOSE_PROFILES=ndr,crowdsec docker compose up -d
docker exec ibertex-crowdsec cscli bouncers list          # el bouncer fw_dc debe aparecer como válido
docker compose exec atacante /lab/scripts/escaneos.sh syn 192.168.20.10
docker exec ibertex-crowdsec cscli alerts list            # historial de detecciones
docker exec ibertex-crowdsec cscli decisions list         # bloqueos activos (4 h)
docker exec ibertex-fw-dc nft list table ip crowdsec      # la lista de IP en el firewall
docker exec ibertex-crowdsec cscli decisions delete --ip 192.168.50.11   # desbloquear (o --all)
```

- El agente usa la colección `crowdsecurity/suricata`. Su escenario `suricata-major-severity` bloquea con **una** alerta de prioridad 1 (TCP); `profiles.yaml` fija el bloqueo en 4 horas.
- El bouncer (`crowdsec-bouncer`) comparte la red de `fw-dc`, consulta la API local cada 5 s y crea su propia tabla `ip crowdsec`.
- **Lista blanca:** la imagen trae `crowdsecurity/whitelists`, que ignora todas las IP privadas (192.168.0.0/16 incluida) y por tanto al atacante interno. `compose.yaml` la quita (`DISABLE_PARSERS`) y monta `respuesta/crowdsec/lista-blanca.yaml`, que solo protege 127.0.0.0/8 y la DMZ (192.168.20.0/24), igual que el `ignoreip` de fail2ban.
- La API central de CrowdSec está desactivada (`DISABLE_ONLINE_API=true`).

### fail2ban (perfil `fail2ban`)

```bash
# Las tres pruebas de la memoria (escaneo, falso positivo y señuelos): ./scripts/escenario-triaje.sh
docker compose --profile crowdsec stop crowdsec crowdsec-bouncer   # si CrowdSec estaba en marcha
COMPOSE_PROFILES=ndr,fail2ban docker compose up -d
docker exec ibertex-fail2ban fail2ban-client status suricata-ibertex   # coincidencias y bloqueos
docker logs ibertex-fail2ban 2>&1 | grep -E "Found|Ban"               # hora exacta de cada bloqueo
docker exec ibertex-fw-dc nft list table inet f2b
docker exec ibertex-fail2ban fail2ban-client set suricata-ibertex unbanip 192.168.50.11   # o: unban --all
```

- **Cárcel** (`jail.local`): 1 coincidencia en 60 s bloquea 600 s; no bloquea nunca 127.0.0.0/8 ni la DMZ. Apaga la cárcel `sshd` que activa el paquete de Debian, porque en el contenedor no hay SSH y fail2ban no arrancaría.
- **Filtro** (`filter.d/suricata-ibertex.conf`): alertas con `"severity":1`. No empieza por `timestamp` porque fail2ban recorta la fecha de la línea antes de aplicar el patrón. Para probarlo sin bloquear a nadie:
  ```bash
  docker run --rm --entrypoint fail2ban-regex -v "$PWD/datos/suricata:/var/log/suricata:ro" \
    -v "$PWD/respuesta/fail2ban/filter.d/suricata-ibertex.conf:/filtro.conf:ro" \
    ibertex/fw:2.0 /var/log/suricata/eve.json /filtro.conf
  ```
- **Acción** (`action.d/nftables-forward.conf`): crea la tabla `inet f2b` con el conjunto `baneadas` y lo aplica en *forward* e *input*.

## 6. Uso: excelencia (triaje de alertas con un LLM local)

Un LLM local (Ollama) resume y clasifica las alertas de Suricata. `ia/triaje.py` prepara antes, sin IA, un resumen por IP de origen con las alertas y lo que Zeek vio de esa IP; el modelo solo recibe ese resumen, nunca los registros en bruto. `ia/verificar.py` compara cada respuesta con la verdad de referencia (`ia/verdad.json`) y con una regla fija sin IA.

```bash
COMPOSE_PROFILES=ndr,ia docker compose up -d                 # laboratorio + Ollama (0.40.21)
./scripts/escenario-triaje.sh                                 # escaneo SYN, 30 conexiones del cliente y señuelos (~1 min)
docker compose run --rm triaje --ultimos 10 --solo-resumen    # el resumen que recibirá el modelo
docker compose run --rm triaje --ultimos 10                   # triaje (descarga el modelo la primera vez, 2,5 GB)
docker compose run --rm triaje --ultimos 10 --prompt v2 --repeticiones 5
docker compose run --rm --entrypoint python3 triaje /ia/verificar.py
```

Para que todas las repeticiones reciban exactamente el mismo resumen, usa una ventana fija en lugar de `--ultimos` (horas en UTC, por ejemplo `--desde 2026-12-11T09:00 --hasta 2026-12-11T09:10`, que es la del experimento de la memoria).

- **Modelo**: `qwen3:4b-instruct-2507-q4_K_M` (`OLLAMA_MODELO` en `.env`). La etiqueta `qwen3:4b` es la variante *thinking*, que razona antes de responder y en CPU tarda minutos por respuesta.
- **Instrucciones**: `v1` (reglas básicas) y `v2` (añade el significado de los estados de Zeek, cuándo salta la regla de Suricata y cómo se ve un escaneo con señuelos). Las dos están en `triaje.py`.
- **Resultados**: cada ejecución se guarda en `datos/resultados/triaje-<versión>-<fecha>.json` con el modelo, las instrucciones, el resumen, la respuesta y los tokens y tiempos; la verificación, en `datos/resultados/verificacion.csv`.
- **Redes**: Ollama usa la red `hub` solo para descargar el modelo; el contenedor de triaje está únicamente en la red interna `ia`.
- `verdad.json` describe el escenario de `scripts/escenario-triaje.sh`. Para otro escenario hay que escribir su propia verdad.
- Antes de usar el modelo conviene parar lo que no haga falta (`docker compose --profile rita stop clickhouse`): necesita unos 3,3 GB de RAM.

## 7. Parar y limpiar

```bash
docker compose --profile "*" down            # para todo, incluidos los perfiles
docker compose --profile "*" down -v         # además borra los volúmenes (ClickHouse, CrowdSec, modelo de Ollama)
sudo ./scripts/limpiar-datos.sh              # borra datos/ (los ficheros los crean los contenedores como root)
```

## 8. Estructura

```
compose.yaml            topología, sensores y perfiles (ndr, rita, crowdsec, fail2ban, ia, triaje)
.env                    perfiles por defecto, beaconing, NAT, versiones de imagen
docker/                 Dockerfile (targets equipo, fw, web) y lab-init.sh
red/nft/                políticas nftables de cada firewall
servicios/              web (virtualhosts), voip (Asterisk) y c2
sensores/               configuración de Zeek y reglas de Suricata
respuesta/              CrowdSec (acquis, lista blanca, bouncer) y fail2ban (jail, filtro, acción)
ia/                     triaje con LLM (triaje.py), verificación (verificar.py) y verdad de referencia
rita/                   configuración de RITA v5.1.2 (sin feeds online ni update check)
scripts/                beaconing, tráfico legítimo, escaneos, campaña, escenario de pruebas, detección, RITA, limpieza
tests/conectividad.sh   matriz de accesos esperados
datos/                  salida de sensores, capturas y resultados (no se versiona)
```

## 9. Limitaciones conocidas
- El tráfico entre sedes no atraviesa ningún sensor. Dentro de las LAN solo se vigila la de la sede central.
- Con `NAT_PAT=1`, el sensor ve la IP WAN del firewall de sede en lugar de la del equipo atacante. CrowdSec y fail2ban bloquearían entonces a **toda la sede**.
- CrowdSec y fail2ban bloquean con una sola alerta de prioridad 1: un cliente que abre unas 30 conexiones web seguidas queda bloqueado (falso positivo), y un escaneo con señuelos (`nmap -D`) hace bloquear IP inocentes de la misma LAN.
- El bloqueo se aplica en `fw-dc`: no impide que el atacante escanee su propia LAN, porque ese tráfico no pasa por ningún firewall.
- El beaconing es HTTP en claro y con un periodo corto, pensado para que la demostración sea rápida. Un C2 real usa TLS y periodos más largos.
- El triaje con LLM se ha medido en un solo escenario (4 IP) y 11 ejecuciones. El modelo acierta el 25 % (v1) y el 40 % (v2) de las clasificaciones, menos que la regla fija sin IA (50 %), y no detecta los señuelos. Sirve para redactar resúmenes, no para decidir ni para alimentar el bloqueo automático.
