#!/bin/bash
# Measures the way out through an exit node from this Mac, the same way for Taillight and for Tailscale's own app, to
# compare them (brianmacy/taillight#32, rows 24 and 25 of docs/exit-node-acceptance.md). It only reads: it changes no
# setting, and the exit node must be on already.
# Usage: measure-exit.sh DOWN_URL UP_URL PING_HOST [PROCESS]
#   DOWN_URL   a large file outside the tailnet, served without compression (at least 100 MB is best)
#   UP_URL     a URL outside the tailnet that takes an upload (a POST of any body)
#   PING_HOST  a host outside the tailnet that answers ping
#   PROCESS    the tunnel's process name, for its processor time and memory: com.brianmacy.taillight.tunnel (the default),
#              or io.tailscale.ipn.macsys.network-extension for Tailscale's own app
# Environment: TRIES (3) of each transfer, UP_BYTES (100 MB) per upload, LOADED (20) seconds of pings under load,
# MAX_TIME (120) seconds at most per transfer.
# Prints the round trip idle and under load, each transfer's speed and their median, and the tunnel's processor time and
# largest memory over the whole run. The fail-over time is live test L1's.
set -euo pipefail
DOWN_URL=${1:?url of a large file}
UP_URL=${2:?url that takes an upload}
PING_HOST=${3:?host that answers ping}
PROCESS=${4:-com.brianmacy.taillight.tunnel}
TRIES=${TRIES:-3}
UP_BYTES=${UP_BYTES:-100000000}
LOADED=${LOADED:-20}
MAX_TIME=${MAX_TIME:-120}

pid=$(pgrep -f "$PROCESS" | head -1 || true)
[ -n "$pid" ] || { echo "no process $PROCESS: is the right app connected?" >&2; exit 1; }

median() { { grep . || true; } | sort -n | awk '{a[NR]=$1} END{if (NR) print a[int((NR+1)/2)]; else print "none"}'; }
p95() { { grep . || true; } | sort -n | awk '{a[NR]=$1} END{if (NR) print a[int(NR*0.95+0.5)]; else print "none"}'; }
# Lost pings are counted, not taken as a failure: ping's status says only that some were lost.
rtts() { { ping -c "$1" -i 0.2 "$PING_HOST" 2>/dev/null || true; } | sed -n 's/.*time=\([0-9.]*\).*/\1/p'; }
count() { grep -c . || true; }
# Processor time in seconds (user and system) of the tunnel so far, from ps's [[dd-]hh:]mm:ss.cc.
cpu() {
  ps -o time= -p "$pid" | python3 -c '
import sys
days, _, rest = sys.stdin.read().strip().rpartition("-")
seconds = 0.0
for part in rest.split(":"):
    seconds = seconds * 60 + float(part)
print(seconds + 86400 * int(days or 0))'
}
rss_mb() { ps -o rss= -p "$pid" | awk '{printf "%d", $1/1024}'; }
largest=0
note_rss() { local now; now=$(rss_mb); [ "$now" -gt "$largest" ] && largest=$now; true; }
mbit() { awk -v b="$1" 'BEGIN{printf "%.1f", b*8/1e6}'; }

echo "$(date '+%Y-%m-%d %H:%M %Z'), $PROCESS (pid $pid), ping $PING_HOST"
cpu_start=$(cpu)
note_rss

idle=$(rtts 25)
echo "round trip idle: median $(echo "$idle" | median) ms, 95% $(echo "$idle" | p95) ms ($(echo "$idle" | count) of 25)"

downs=()
for try in $(seq "$TRIES"); do
  speed=$(curl -s -f -m "$MAX_TIME" -H 'Accept-Encoding: identity' -o /dev/null -w '%{speed_download}' "$DOWN_URL")
  downs+=("$speed")
  echo "download $try: $(mbit "$speed") Mbit/s"
  note_rss
done
echo "download median: $(mbit "$(printf '%s\n' "${downs[@]}" | median)") Mbit/s"

ups=()
for try in $(seq "$TRIES"); do
  speed=$(head -c "$UP_BYTES" /dev/zero | curl -s -f -m "$MAX_TIME" -X POST -H 'Content-Type: application/octet-stream' \
    --data-binary @- -o /dev/null -w '%{speed_upload}' "$UP_URL")
  ups+=("$speed")
  echo "upload $try: $(mbit "$speed") Mbit/s"
  note_rss
done
echo "upload median: $(mbit "$(printf '%s\n' "${ups[@]}" | median)") Mbit/s"

# Pings while a download runs: latency under load.
curl -s -m "$((LOADED + 5))" -H 'Accept-Encoding: identity' -o /dev/null "$DOWN_URL" &
load=$!
sleep 1
loaded=$(rtts "$((LOADED * 5))")
note_rss
kill "$load" 2>/dev/null || true
wait "$load" 2>/dev/null || true
echo "round trip under load: median $(echo "$loaded" | median) ms, 95% $(echo "$loaded" | p95) ms" \
  "($(echo "$loaded" | count) of $((LOADED * 5)))"

cpu_end=$(cpu)
echo "tunnel: $(awk -v a="$cpu_start" -v b="$cpu_end" 'BEGIN{printf "%.1f", b-a}') s of processor time over the run," \
  "largest memory $largest MB"
