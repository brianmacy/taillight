#!/bin/bash
# Counts how often an idle engine wakes: the context switches per second of the offline test harness with the engine
# Running and no traffic, and of the same harness without the engine. Their difference is the engine's.
# macOS's idle-wakeup count (top's IDLEW) stays 0 for an ordinary process, so context switches stand in for it.
# Usage: package/idle-wakeups.sh [SECONDS]  (default 60; the tests stay quiet for 70 s)
set -euo pipefail
cd "$(dirname "$0")/.."
SECONDS_MEASURED=${1:-60}

binary=$(cargo test -p taillight-engine --lib --no-run --message-format=json 2>/dev/null |
    python3 -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "taillight_engine" and m.get("executable"):
        print(m["executable"])')

switches() { top -l 1 -stats pid,csw -pid "$1" | awk -v p="$1" '$1 == p { gsub(/\+/, "", $2); print $2 }'; }

measure() {
    local test=$1 log
    log=$(mktemp)
    "$binary" --ignored --exact "full_path_test::$test" --nocapture > "$log" 2>&1 &
    local runner=$!
    until grep -q IDLE-START "$log"; do
        kill -0 $runner 2> /dev/null || { cat "$log"; exit 1; }
        sleep 0.5
    done
    local pid before after
    pid=$(sed -n 's/.*IDLE-START pid=\([0-9]*\).*/\1/p' "$log")
    before=$(switches "$pid")
    sleep "$SECONDS_MEASURED"
    after=$(switches "$pid")
    wait $runner
    rm -f "$log"
    python3 -c "print(f'$test: {($after - $before) / $SECONDS_MEASURED:.1f} context switches per second')"
}

measure idle_engine
measure idle_harness_alone
