#!/bin/sh
# Keeps the ZAP website scanner from reaching private networks, cloud metadata or the host itself.
# The app already refuses private targets; this is the second lock in case a site redirects ZAP inward.
# Idempotent. Run as root after Docker starts (see zap-firewall.service).
set -eu
IF=jvt-zap
add() { chain=$1; shift; iptables -C "$chain" "$@" 2>/dev/null || iptables -I "$chain" "$@"; }

for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8 0.0.0.0/8; do
  add DOCKER-USER -i "$IF" -d "$net" -j DROP
done
# inserted last so it sits first: traffic between the worker and ZAP on the same bridge stays allowed
add DOCKER-USER -i "$IF" -o "$IF" -j RETURN
# nothing on the ZAP network may open connections to the host (its public IP included)
add INPUT -i "$IF" -m conntrack --ctstate NEW -j DROP
