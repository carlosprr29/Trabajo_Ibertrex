-- Base de datos de ejemplo. El usuario solo existe para el origen 192.168.20.10 (Apache).
CREATE DATABASE IF NOT EXISTS ibertex;
CREATE USER IF NOT EXISTS 'app'@'192.168.20.10' IDENTIFIED BY 'app-lab';
GRANT SELECT, INSERT, UPDATE ON ibertex.* TO 'app'@'192.168.20.10';
CREATE TABLE IF NOT EXISTS ibertex.envios (id INT PRIMARY KEY AUTO_INCREMENT, destino VARCHAR(64));
INSERT INTO ibertex.envios (destino) VALUES ('Sevilla'), ('Madrid');
FLUSH PRIVILEGES;
