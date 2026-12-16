#!/bin/bash
# Measures the tailnet from this Mac, the same way for Taillight and for Tailscale's own app, to compare them.
# Usage: measure.sh PEER URL [PROCESS]
#   PEER     a peer's tailnet address that answers ping (Tailscale nodes do)
#   URL      a file of at least 500 kB on a peer, over the tailnet, served without compression
#   PROCESS  the tunnel's process name, for its CPU and memory: com.brianmacy.taillight.tunnel (the default), or
#            io.tailscale.ipn.macsys.network-extension for Tailscale's own app
# Prints the warm round trip, how long a peer stays on DERP after an idle spell, and the download speed.
set -euo pipefail
PEER=${1:?peer address}
URL=${2:?url of a large file}
PROCESS=${3:-com.brianmacy.taillight.tunnel}
IDLE=62       # longer than the 45 s after which tailscale-rs forgets an idle peer
FETCHES=40    # of URL, over one connection

rtts() { ping -c "$1" -i 0.25 "$PEER" | sed -n 's/.*time=\([0-9.]*\).*/\1/p'; }
median() { sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }

echo "warm round trip: $(rtts 20 | median) ms (median of 20)"

for trial in 1 2 3; do
  sleep "$IDLE"
  # The first answer under three times the warm round trip is taken as direct.
  times=$(rtts 40 | tr '\n' ' ')
  direct=$(echo "$times" | awk -v warm="$(rtts 5 | median)" '{for (i=1;i<=NF;i++) if ($i < 3*warm) {print (i-1)*0.25 " s"; exit} print "not within 10 s"}')
  echo "after ${IDLE} s idle, trial $trial: direct after $direct; first round trips: $(echo "$times" | cut -d' ' -f1-6)"
done

pid=$(pgrep -f "$PROCESS" | head -1 || true)
args=()
for _ in $(seq "$FETCHES"); do args+=(-o /dev/null "$URL"); done
start=$(python3 -c 'import time; print(time.time())')
bytes=$(curl -s -m 120 -H 'Accept-Encoding: identity' "${args[@]}" -w '%{size_download}\n' | awk '{t+=$1} END{print t}')
seconds=$(python3 -c "import time; print('%.2f' % (time.time() - $start))")
echo "download: $bytes bytes in $seconds s = $(python3 -c "print('%.1f' % ($bytes * 8 / $seconds / 1e6))") Mbit/s"
if [ -n "$pid" ]; then
  echo "tunnel process: $(ps -o %cpu=,rss= -p "$pid" | awk '{printf "%s%% CPU, %d MB", $1, $2/1024}')"
fi
