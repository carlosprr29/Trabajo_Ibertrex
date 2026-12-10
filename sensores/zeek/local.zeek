@load policy/tuning/json-logs

redef Site::local_nets += {
    192.168.0.0/16
};
