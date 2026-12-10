# Imagen única con varios "targets" para los equipos del laboratorio Ibertex.
#   equipo : clientes, atacante, beacon, routers y C2
#   fw     : firewalls (nftables) + bouncer de CrowdSec + fail2ban
#   web    : Apache con un virtualhost por sede (P7, apartado 5.1)
#   db     : MariaDB del backend (P7: solo acepta conexiones desde Apache)

FROM debian:bookworm-slim AS equipo
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        iproute2 iputils-ping nmap ncat curl ca-certificates \
        python3 nftables tcpdump dnsutils procps less && \
    rm -rf /var/lib/apt/lists/*
COPY docker/lab-init.sh /usr/local/bin/lab-init
RUN chmod +x /usr/local/bin/lab-init
ENTRYPOINT ["/usr/local/bin/lab-init"]
CMD ["sleep", "infinity"]

# ---------------------------------------------------------------------------
FROM equipo AS fw
# fail2ban desde Debian. iptables lo usa el servicio "preparar-host" para
# añadir la regla del laboratorio en el host. El bouncer de CrowdSec, desde el
# repositorio oficial de CrowdSec: solo se extrae el binario del paquete (sin
# ejecutar postinst, que espera systemd).
RUN apt-get update && \
    apt-get install -y --no-install-recommends fail2ban gnupg iptables && \
    curl -fsSL https://install.crowdsec.net | sh && \
    cd /tmp && apt-get download crowdsec-firewall-bouncer-nftables && \
    dpkg-deb -x crowdsec-firewall-bouncer-nftables_*.deb /tmp/cfb && \
    install -m 0755 /tmp/cfb/usr/bin/crowdsec-firewall-bouncer /usr/local/bin/ && \
    rm -rf /tmp/cfb /tmp/*.deb /var/lib/apt/lists/* && \
    crowdsec-firewall-bouncer -V || true

# ---------------------------------------------------------------------------
FROM equipo AS web
RUN apt-get update && \
    apt-get install -y --no-install-recommends apache2 mariadb-client && \
    rm -rf /var/lib/apt/lists/*
COPY servicios/web/sedes.conf /etc/apache2/sites-available/sedes.conf
RUN a2ensite sedes && \
    for s in sede1 sede2; do mkdir -p /var/www/$s && \
      echo "<h1>Ibertex - intranet $s</h1>" > /var/www/$s/index.html; done
CMD ["apache2ctl", "-D", "FOREGROUND"]

# ---------------------------------------------------------------------------
FROM equipo AS db
RUN apt-get update && \
    apt-get install -y --no-install-recommends mariadb-server && \
    rm -rf /var/lib/apt/lists/*
COPY servicios/db/arranque-db.sh /usr/local/bin/arranque-db
COPY servicios/db/init.sql /docker/init.sql
RUN chmod +x /usr/local/bin/arranque-db
CMD ["/usr/local/bin/arranque-db"]
