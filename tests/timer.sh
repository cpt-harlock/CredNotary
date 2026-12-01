#!/bin/sh
# In-kernel sweep (-T), run inside the VM: vm/run.sh tests/timer.sh
# The "dormant" scenario overwrites its cred and spins in user space without
# system calls for ~3 s: only a sweep can see it. In kill mode a sweep kills it
# within one period; without a sweep it dies at its first checkpoint, after the spin.
B=/mnt/host/build
PG=${PG:-$B/crednotary}
ALICE="$B/runas 1000"
PINS=/sys/fs/bpf/crednotary

insmod ${PRIVSIM:-/mnt/host/testmod/privsim.ko} i_understand_this_grants_root=1 || exit 1
echo "lab-secret-42" > /root/secret-lab; chmod 600 /root/secret-lab; chmod 711 /root
cp $B/suid-check /tmp/suid-check && chmod 4755 /tmp/suid-check

start_pinned() {	# $@ = extra options; the loader exits right after start-up
	: > /tmp/pg.log
	$PG -m kill -s 200 -P $PINS "$@" > /tmp/pg.log 2>&1 &
	P=$!
	for i in $(seq 100); do grep -q "ready" /tmp/pg.log && break; sleep 0.1; done
	sleep 0.5
	kill $P; wait $P 2>/dev/null
	grep -q "in-kernel" /tmp/pg.log && echo "  (in-kernel sweep armed)"
}

up() { cut -d' ' -f1 /proc/uptime; }

dormant() {	# verdict by elapsed time: a sweep kills the task within ~0.3 s, otherwise it dies after the ~3 s spin
	t0=$(up)
	$ALICE $B/privsim-test dormant > /tmp/dormant.out 2>&1; rc=$?
	t1=$(up)
	el=$(echo "$t0 $t1" | awk '{printf "%.1f", $2-$1}')
	if [ $rc -ge 128 ]; then
		if echo "$el" | awk '{exit !($1 < 1.5)}'; then v=killed-by-sweep; else v=killed-after-spin; fi
	else
		v=not-killed
	fi
	echo "RESULT $1: $v elapsed=${el}s rc=$rc"
}

echo "---- loader exited, no sweep at all (expected: killed-after-spin)"
start_pinned -N
dormant no-sweep
$PG -U $PINS >/dev/null

echo "---- loader exited, in-kernel sweep, the default with -P (expected: killed-by-sweep)"
start_pinned
echo "RESULT pins: $(ls $PINS | wc -l) pg_timer=$([ -e $PINS/pg_timer ] && echo yes || echo no)"
dormant timer-sweep
echo "---- the event produced while no loader ran is still in the pinned ring buffer"
$PG -E $PINS -t 1 > /tmp/ev.log 2>&1
grep -q "CRED_TAMPER hook=sweep" /tmp/ev.log && echo "RESULT events-after-loader-exit: sweep event found" || { echo "RESULT events-after-loader-exit: NOT found"; sed 's/^/    /' /tmp/ev.log; }
echo "---- legitimate transitions while the timer runs"
$ALICE /tmp/suid-check
/tmp/suid-check dance
$PG -U $PINS
echo "---- after -U: sweep must be gone (no pins, no kill)"
echo "RESULT pins-after-U: $(ls $PINS 2>/dev/null | wc -l)"
dormant after-unpin

echo "---- unpinned loader killed: the timer must die with the map reference"
: > /tmp/pg.log
$PG -m kill -T -s 200 > /tmp/pg.log 2>&1 &
P=$!
for i in $(seq 100); do grep -q "in-kernel" /tmp/pg.log && break; sleep 0.1; done
kill -9 $P; wait $P 2>/dev/null
sleep 1
$B/bpftool-static/bpftool prog show 2>/dev/null | grep -c pg_ | sed 's/^/RESULT programs-left-after-kill: /'
exit 0
