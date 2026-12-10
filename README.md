# Ibertex Logística · Laboratorio NDR (Trabajo 5)

Laboratorio reproducible en Docker para el **Trabajo 5 (Detección y respuesta de red)** del módulo de Seguridad de Redes. Reproduce, de forma reducida, el **caso práctico del apartado 5 de la Práctica 7**, manteniendo su direccionamiento original, y añade los sensores (Zeek, Suricata y RITA) y la respuesta automática (CrowdSec con bouncer nftables, o fail2ban).

## 1. Topología

```
          SEDE 1 (sede central)                         SEDE 2 (delegación)
  cliente-sede1 .10   atacante .11            cliente-sede2 .10   beacon .11
          └── LAN 192.168.50.0/24 ──┐                 ┌── LAN 192.168.70.0/24 ──┘
                          fw-sede1 .1 / .2       fw-sede2 .1 / .2
                    WAN 192.168.40.0/24 │             │ WAN 192.168.60.0/24
                                        └──── isp ────┘      (.1 en cada red)
                                               │ 192.168.30.0/24 (WAN CPD)
   ┌───────────────────────────────────────── fw-dc .2  ◄── Zeek + Suricata en "wan"
   │ CPD                                     │   │   │
   │  frontend/DMZ 192.168.20.0/24 (.1) ─────┘   │   └── inet 192.0.2.0/24 (.1) ── c2 .100
   │     apache .10 (vhosts sede1, sede2)        │        (Internet, TEST-NET-1)
   │  enlace 192.168.10.0/24 (.1) ───────── fw-backend .2 / .1
   │                                              └── backend 192.168.11.0/24 ── mysql .2
   └───────────────────────────────────────────────────────────────────────────────
```

| Elemento P7 (figura 4) | En este laboratorio | Comentario |
|---|---|---|
| Sedes 1 y 2 (WAN VID 40/60, LAN VID 50/70) | `fw-sede1`, `fw-sede2` + clientes | Mismo direccionamiento. Cada VLAN es una red Docker. |
| Sedes 3 y 4 | No incluidas | No aportan casos de detección nuevos. |
| Routers del ISP (Red-ISP-1…5) | Un único router `isp` | Se simplifica el tránsito. Las WAN de sede y la del CPD conservan sus redes. |
| Firewall comercial del CPD | `fw-dc` (Linux + nftables) | Concentra el tráfico de las sedes hacia la DMZ y hacia Internet. |
| Frontend: Apache .10, Asterisk .11 | `apache` (vhosts `sede1`, `sede2`) | Asterisk no se incluye (ver limitaciones). |
| Backend: Kali+iptables, MySQL | `fw-backend` + `mysql` (MariaDB) | MySQL solo acepta conexiones de Apache, como en la P7. |
| (no existe en la P7) | Red `internet` 192.0.2.0/24 con `c2` | Servidor de mando y control del beaconing simulado. |

**Decisión de diseño:** la salida a Internet de las sedes está centralizada en el CPD, algo habitual en redes con un operador WAN o MPLS. Por eso un único punto de captura, la interfaz `wan` de `fw-dc`, ve tanto el escaneo de la Sede 1 hacia la DMZ como el beaconing de la Sede 2 hacia Internet. El tráfico entre sedes (Sede 1 ↔ Sede 2) no pasa por el CPD y queda fuera del sensor. Es una limitación que se documenta.

### Políticas de firewall (nftables)
- **fw-sede1 / fw-sede2**: P7, ejercicio 5.2.1. La LAN puede salir y desde fuera no se puede iniciar ninguna conexión. Con `NAT_PAT=1` en `.env` se activa además el NAT PAT del ejercicio 5.2.4.
- **fw-dc**: las sedes pueden acceder a Apache (80/443 y ping) y a Internet. Desde Internet solo se llega a Apache:80, mediante DNAT sobre 192.0.2.1 (P7, apartado 4.2). Apache puede conectar con MySQL:3306. Todo lo demás se descarta.
- **fw-backend**: solo permite 192.168.20.10 → 192.168.11.2:3306.

## 2. Requisitos
- Kali Linux (o cualquier Linux) con Docker Engine y el plugin Compose v2.
- Conexión a Internet **solo durante la construcción** de las imágenes y la primera descarga del hub de CrowdSec.
- RAM orientativa: unos 2 GB para la topología con los sensores, y unos 2 GB más con RITA y ClickHouse.
- Usuario con permiso para usar Docker (grupo `docker`). No hace falta `sudo`.

## 3. Despliegue (un solo comando)

```bash
docker compose up -d --build
```

Con eso se construyen las imágenes, se crean las redes y arrancan la topología y los sensores (perfil `ndr`, activo por defecto en `.env`). Para comprobarlo: `docker compose ps` (todos los equipos deben aparecer como `healthy`) y `./tests/conectividad.sh` (matriz de accesos permitidos y denegados).

El primer servicio que arranca, `preparar-host`, es un contenedor de un solo uso que añade **una única regla** en la cadena `DOCKER-USER` del host. Esa regla acepta el tráfico que entra y sale por los bridges del laboratorio (prefijo `ibx-`). Sin ella, si el módulo `br_netfilter` está cargado, las reglas `DOCKER-INTERNAL` de Docker descartan los paquetes enrutados entre subredes y las sedes no se ven entre sí. La regla no abre nada hacia el host ni hacia Internet y desaparece al reiniciar el host. Para quitarla antes: `sudo iptables -D DOCKER-USER -i ibx-+ -o ibx-+ -m comment --comment ibertex-lab -j ACCEPT`.

Las redes del laboratorio son `internal` y tienen `inhibit_ipv4`: el host no tiene IP en ellas, no forma parte del laboratorio y no hay salida real a Internet.

## 4. Uso: nivel mínimo (Zeek + Suricata + RITA)

```bash
make escaneo TIPO=syn        # también: connect, versiones, udp, lento, sip, ping
cat datos/suricata/fast.log  # alertas de Suricata (reglas en sensores/suricata/local.rules)
ls datos/zeek/               # conn.log, http.log... en JSON
make rita                    # importa datos/zeek en RITA -> datos/resultados/rita-ibertex.csv
```

- **Verdad de referencia:** cada escaneo queda anotado en `datos/escaneos.log` con su hora de inicio y de fin, para cruzarlo con las alertas y calcular la tasa de detección.
- **Beaconing:** el contenedor `beacon` (192.168.70.11) hace un GET a `http://192.0.2.100/` cada `BEACON_INTERVAL` segundos, más un jitter aleatorio de 0 a `BEACON_JITTER` segundos (10 y 2 s por defecto, configurables en `.env`). Los dos clientes generan tráfico legítimo irregular, que sirve como ruido para medir falsos positivos.
- **Captura de tráfico:** `make captura` guarda 60 s de tráfico de la WAN del CPD en `datos/pcap/`.

## 5. Uso: ampliación (bloqueo automático)

```bash
make crowdsec        # COMPOSE_PROFILES=ndr,crowdsec
make escaneo TIPO=syn
make decisiones      # cscli decisions list
make test            # el atacante deja de llegar a la DMZ; el resto, igual
```

- **CrowdSec** lee el `eve.json` de Suricata (colección `crowdsecurity/suricata`) y publica las decisiones en su API local. La API central (CAPI) está desactivada (`DISABLE_ONLINE_API=true`), así que no se envían señales fuera del laboratorio ni se usa la blocklist comunitaria.
- **Bouncer nftables:** el contenedor `crowdsec-bouncer` comparte el espacio de red de `fw-dc` y engancha las cadenas **input y forward**. El atacante es interno (Sede 1 → DMZ), por lo que el bloqueo útil es el de *forward*.
- **fail2ban:** `make fail2ban`, que no debe usarse a la vez que CrowdSec. Usa la misma fuente (alertas de severidad 1 de Suricata) y el mismo punto de bloqueo (tabla `inet f2b`, hooks forward e input). Así la comparación con CrowdSec es justa. Para la memoria se proponen estas métricas: tiempo desde el primer SYN hasta el bloqueo, falsos positivos con el tráfico legítimo, esfuerzo de configuración y posibilidad de compartir decisiones entre varios firewalls.

## 6. Estructura

```
compose.yaml            topología, sensores y perfiles (ndr, rita, crowdsec, fail2ban)
.env                    perfiles por defecto, beaconing, NAT, versiones de imagen
docker/                 Dockerfile (targets equipo, fw, web, db) y lab-init.sh
red/nft/                políticas nftables de cada firewall
sensores/               configuración de Zeek y reglas de Suricata
respuesta/              CrowdSec (acquis y bouncer) y fail2ban (jail, filtro, acción)
rita/                   configuración de RITA v5.1.2 (sin feeds online ni update check)
scripts/                beaconing, tráfico legítimo, escaneos, RITA, preparación del host
tests/conectividad.sh   matriz de accesos esperados
datos/                  salida de sensores, capturas y resultados (no se versiona)
```

## 7. Estado de validación

Validado en Docker 29 con imágenes sustitutas para los equipos (sin acceso a los repositorios de Debian):
- Arranque de los 14 contenedores con renombrado de interfaces, rutas y carga de nftables.
- Matriz de conectividad: 11 de 11 pruebas correctas.
- Zeek 9.0.2 LTS y Suricata 8.0.8 capturando en la `wan` de `fw-dc`. El escaneo SYN generó las alertas `sid:1000001` y unas 6000 conexiones S0 en `conn.log`. El beaconing se ve en `conn.log` y `http.log` con un intervalo de 10 a 12 s.
- Expresión regular de fail2ban contrastada con alertas reales de `eve.json`. Acción nftables probada: bloquea al atacante en forward y no afecta al cliente legítimo.
- Imagen de CrowdSec v1.8.3: verificado el registro del bouncer con `BOUNCER_KEY_fw_dc`, `DISABLE_ONLINE_API` y el directorio `acquis.d`.

**Pendiente de comprobar en Kali (con Internet):**
1. Construcción de las imágenes propias (`docker compose build`), en especial la instalación del bouncer desde el repositorio de CrowdSec.
2. Que la colección `crowdsecurity/suricata` contenga un escenario que reaccione a las alertas de severidad 1 (`cscli scenarios list`). Si no lo hubiera, se añade un escenario local.
3. Importación en RITA (la imagen de ghcr.io no se pudo descargar en el entorno de prueba).

## 8. Limitaciones conocidas
- No se incluyen las sedes 3 y 4, Asterisk ni el puesto del administrador. Para los ejercicios SIP de la P7 (5.2.7) se puede añadir un contenedor Asterisk en 192.168.20.11.
- El tráfico entre sedes no atraviesa el sensor del CPD.
- Con `NAT_PAT=1`, el sensor ve la IP WAN del firewall de sede en lugar de la del equipo atacante. CrowdSec y fail2ban bloquearían entonces a **toda la sede**. Esta pérdida de atribución es un buen punto de análisis para la memoria.
- El beaconing es HTTP en claro y con un periodo corto, pensado para que la demostración sea rápida. Un C2 real usa TLS y periodos más largos.
