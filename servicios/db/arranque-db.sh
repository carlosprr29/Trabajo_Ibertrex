#!/bin/sh
# Arranca MariaDB escuchando en todas las interfaces y aplica init.sql una vez.
set -eu
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld
if [ ! -f /var/lib/mysql/.ibertex-init ]; then
    mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/dev/null
    mysqld_safe --user=mysql --bind-address=0.0.0.0 &
    until mariadb-admin ping --silent 2>/dev/null; do sleep 1; done
    mariadb < /docker/init.sql
    touch /var/lib/mysql/.ibertex-init
    mariadb-admin shutdown
    wait || true
fi
exec mysqld_safe --user=mysql --bind-address=0.0.0.0
