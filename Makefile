# Atajos del laboratorio Ibertex (trabajo 5, NDR). Uso: make <objetivo>
SUDO ?= $(shell [ "$$(id -u)" -eq 0 ] || echo sudo)
DC    = docker compose
TIPO ?= syn
TODOS = COMPOSE_PROFILES=ndr,rita,crowdsec,fail2ban

.PHONY: up down estado test escaneo rita crowdsec fail2ban decisiones captura logs limpiar

up:            ## Topología + Zeek + Suricata
	$(SUDO) ./scripts/preparar-host.sh
	$(DC) up -d --build
	@echo "Comprueba con: make estado && make test"

crowdsec:      ## Topología + sensores + CrowdSec y su bouncer nftables
	$(SUDO) ./scripts/preparar-host.sh
	COMPOSE_PROFILES=ndr,crowdsec $(DC) up -d --build

fail2ban:      ## Topología + sensores + fail2ban (alternativa a CrowdSec)
	$(SUDO) ./scripts/preparar-host.sh
	COMPOSE_PROFILES=ndr,fail2ban $(DC) up -d --build

estado:
	$(DC) ps --format 'table {{.Name}}\t{{.Status}}'

test:          ## Matriz de accesos esperados (11 pruebas)
	./tests/conectividad.sh

escaneo:       ## make escaneo TIPO=syn|connect|versiones|udp|lento|sip|ping
	$(DC) exec atacante /lab/scripts/escaneos.sh $(TIPO)

rita:          ## Importa los logs de Zeek en RITA y genera el CSV
	./scripts/rita.sh ibertex

decisiones:    ## Bloqueos activos de CrowdSec / fail2ban
	-docker exec ibertex-crowdsec cscli decisions list
	-docker exec ibertex-fail2ban fail2ban-client status suricata-ibertex

captura:       ## 60 s de captura en la WAN del CPD -> datos/pcap/
	mkdir -p datos/pcap
	docker run --rm --network container:ibertex-fw-dc --cap-add NET_RAW \
	  -v $(CURDIR)/datos/pcap:/pcap --entrypoint timeout ibertex/equipo:2.0 \
	  60 tcpdump -i wan -w /pcap/captura-$$(date +%Y%m%d-%H%M%S).pcap

logs:
	$(DC) logs -f --tail 20 zeek suricata beacon

down:
	$(TODOS) $(DC) down

limpiar:       ## Borra contenedores, volúmenes, datos generados y la regla del host
	$(TODOS) $(DC) down -v
	$(SUDO) ./scripts/limpiar-datos.sh
	$(SUDO) ./scripts/preparar-host.sh --quitar
