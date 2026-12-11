#!/bin/bash
# run-set.sh SETNAME RULEFILE  — offline replay of the 14/02/2018 pcaps through Suricata 8.0.8, 14 containers in parallel.
# Environment tooling (set up with Claude, declared in the AI Use Statement); not part of the artefact.
set -e
SET=$1; RULES=$2; N=14
D=~/px/uni/data/cse-cic-ids2018/pcap/Wednesday-14-02-2018/pcap
B=~/px/uni/suricata; O=$B/out/$SET; S=$B/split
[ -s "$RULES" ] || { echo "no rules $RULES"; exit 1; }
rm -rf "$O" "$S"; mkdir -p "$O" "$S"
# balance files into N bins by size (largest first), hard links so nothing is copied
find "$D" -maxdepth 1 -type f -printf '%s %f\n' | sort -rn | awk -v n=$N '{m=0; for(i=1;i<n;i++) if(t[i]<t[m]) m=i; t[m]+=$1; print m, $2}' | while read b f; do mkdir -p "$S/$b"; ln "$D/$f" "$S/$b/$f"; done
cp "$RULES" "$O/rules.rules"
t=$(date +%s)
for b in $(seq 0 $((N-1))); do
  mkdir -p "$O/$b"
  docker run --rm -d --name sur-$SET-$b \
    -v "$S/$b":/pcap:ro -v "$O/$b":/log -v "$O/rules.rules":/rules/r.rules:ro -v $B/suricata-run.yaml:/etc/suricata/suricata.yaml:ro \
    jasonish/suricata:latest suricata -c /etc/suricata/suricata.yaml -r /pcap -k none --runmode autofp \
      -S /rules/r.rules -l /log >/dev/null
done
for b in $(seq 0 $((N-1))); do docker wait sur-$SET-$b >/dev/null 2>&1 || true; done
while [ -n "$(docker ps -q --filter name=sur-$SET-)" ]; do sleep 5; done
docker run --rm -v "$O":/o alpine chown -R 1000:1001 /o
true
echo "$SET done in $(( $(date +%s)-t )) s"
