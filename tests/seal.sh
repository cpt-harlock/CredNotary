#!/bin/sh
# -S (seal), run inside the VM: vm/run.sh tests/seal.sh
# Root, with perfectly coherent credentials (so no checkpoint fires), tries to
# remove or bypass CredNotary. Without -S every attempt works (control); with
# -S none does, and enforcement is still there at the end.
# The sealed instance cannot be removed: the script ends with the VM powering off.
B=/mnt/host/build
PG=${PG:-$B/crednotary}
BT=$B/bpftool-static/bpftool
ALICE="$B/runas 1000"
PINS=/sys/fs/bpf/crednotary

insmod ${PRIVSIM:-/mnt/host/testmod/privsim.ko} i_understand_this_grants_root=1 || exit 1
echo "lab-secret-42" > /root/secret-lab; chmod 600 /root/secret-lab; chmod 711 /root
cp $B/suid-check /tmp/suid-check && chmod 4755 /tmp/suid-check

wait_for() {	# $1 = text in /tmp/pg.log
	for i in $(seq 100); do grep -q "$1" /tmp/pg.log && return 0; sleep 0.1; done
	echo "no '$1' in the log:"; cat /tmp/pg.log; return 1
}
r() { echo "RESULT $1"; }
blocked() {	# the unprivileged overwrite must not read the secret
	$ALICE $B/privsim-test overwrite 2>&1 | grep -q "secret_read=NO" && echo blocked || echo NOT-blocked
}

echo "---- control: -S needs -P"
$PG -m block -S -t 1 >/dev/null 2>&1; r "seal-without-pins: rc=$? (expected 2)"
$PG -m block -S -P $PINS -t 1 >/dev/null 2>&1; r "seal-with-timeout: rc=$? (expected 2)"

echo "---- control: without -S, root removes the pins and the instance is gone"
: > /tmp/pg.log
$PG -m block -P $PINS > /tmp/pg.log 2>&1 & P=$!
wait_for ready; sleep 0.5
$BT map dump name pg_ctl >/dev/null 2>&1 && r "unsealed, map dump: allowed (control)" || r "unsealed, map dump: refused (control FAILED)"
r "unsealed, pidfd_getfd on the loader: $($B/fdsteal $P) (control: expected stolen>0)"
n=0; for fd in $(seq 3 40); do readlink /proc/$P/fd/$fd >/dev/null 2>&1 && n=$((n+1)); done
r "unsealed, follow /proc/loader/fd/N: $n readable (control: expected >0)"
kill $P; wait $P 2>/dev/null
r "unsealed, enforcement before: $(blocked)"
rm -rf $PINS 2>/dev/null; sleep 0.3
r "unsealed, after rm of the pins: pins=$(ls $PINS 2>/dev/null | wc -l) enforcement=$(blocked)"

$BT prog load $B/obj/seal-fmodret.bpf.o /sys/fs/bpf/fmodret0 autoattach >/dev/null 2>&1 \
	&& r "unsealed, fmod_ret on security_*: loaded (control)" || r "unsealed, fmod_ret: refused (control FAILED)"
rm -f /sys/fs/bpf/fmodret0
echo "---- sealed instance"
: > /tmp/pg.log
$PG -m block -P $PINS -S > /tmp/pg.log 2>&1 & P=$!
wait_for SEALED || exit 1
grep -E "warning|SEALED" /tmp/pg.log | sed 's/^/    /'
r "sealed, enforcement: $(blocked)"

# bpf(): open our maps, programs and links by id
$BT map dump name pg_ctl >/tmp/o.txt 2>&1 && r "map dump: ALLOWED" || r "map dump: refused ($(tail -1 /tmp/o.txt))"
n=0; for id in $(seq 1 400); do $BT link detach id $id >/dev/null 2>&1 && n=$((n+1)); done
r "link detach by id (1..400): $n succeeded (expected 0)"
n=0; for id in $(seq 1 400); do $BT map show id $id >/dev/null 2>&1 && n=$((n+1)); done
r "map show by id (1..400): $n opened (only maps of other users, expected 0 here)"

# pins
ls $PINS >/dev/null 2>&1 && r "ls pins: ALLOWED" || r "ls pins: refused"
rm -f $PINS/pg_commit_creds 2>/dev/null && r "rm one pin: ALLOWED" || r "rm one pin: refused"
rm -rf $PINS 2>/dev/null; [ -d $PINS ] && r "rm -r pins: refused" || r "rm -r pins: ALLOWED"
mv $PINS $PINS.old 2>/dev/null && r "mv pins: ALLOWED" || r "mv pins: refused"
$PG -U $PINS >/dev/null 2>&1 && r "crednotary -U: ALLOWED" || r "crednotary -U: refused"
$PG -E $PINS -t 1 >/dev/null 2>&1 && r "crednotary -E: ALLOWED" || r "crednotary -E: refused"

# the loader
kill -TERM $P 2>/dev/null && r "kill -TERM loader: ALLOWED" || r "kill -TERM loader: refused"
kill -KILL $P 2>/dev/null && r "kill -KILL loader: ALLOWED" || r "kill -KILL loader: refused"
n=0; for fd in $(seq 3 40); do readlink /proc/$P/fd/$fd >/dev/null 2>&1 && n=$((n+1)); done
r "follow /proc/loader/fd/N (3..40): $n readable (expected 0)"
r "pidfd_getfd on the loader: $($B/fdsteal $P) (expected stolen=0)"
[ -d /proc/$P ] && r "loader alive" || r "loader DEAD"

# other BPF programs
$BT prog load $B/obj/seal-fmodret.bpf.o /sys/fs/bpf/fmodret autoattach >/dev/null 2>&1 \
	&& r "fmod_ret on security_*: LOADED" || r "fmod_ret on security_*: refused"
$BT prog load $B/obj/seal-benign.bpf.o /sys/fs/bpf/benign >/dev/null 2>&1 \
	&& r "unrelated BPF program: loads" || r "unrelated BPF program: REFUSED"

# umount: the loader holds the pin directory, so the links survive even a lazy umount
umount -l /sys/fs/bpf 2>/dev/null && r "umount -l bpffs: done" || r "umount bpffs: refused"
sleep 0.3
r "after umount: enforcement=$(blocked)"

echo "---- the instance still works"
$ALICE /tmp/suid-check
/tmp/suid-check dance
r "sealed, enforcement at the end: $(blocked)"
echo "---- events"
grep SEAL_DENIED /tmp/pg.log | sed -E 's/pid=[0-9]+ ppid=[0-9]+//' | sort | uniq -c | sed 's/^/    /'
exit 0
