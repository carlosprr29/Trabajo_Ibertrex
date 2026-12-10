@load policy/tuning/json-logs

# Redes "de casa" de Ibertex. Solo estas: por defecto Zeek también trata como
# locales todos los rangos reservados (incluido 192.0.2.0/24, que en el
# laboratorio hace de Internet) y marcaría al C2 como interno (local_resp=T).
redef Site::private_address_space_is_local = F;
redef Site::local_nets += {
    192.168.0.0/16
};
