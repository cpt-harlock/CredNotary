#!/bin/sh
B=/mnt/host/build
for n in 0 1000 4000; do
	pids=""; i=0
	while [ $i -lt $n ]; do sleep 600 & pids="$pids $!"; i=$((i+1)); done
	$B/crednotary -m log -v -T -s 200 -t 4 > /tmp/pg.log 2>&1
	echo "TIMER tasks=$(ls -d /proc/[0-9]* | wc -l)"; grep -E "in-kernel|timer sweep|failed|rror|ready" /tmp/pg.log | tail -5
	[ -n "$pids" ] && kill $pids 2>/dev/null
	for p in $pids; do wait $p 2>/dev/null; done
done
exit 0
