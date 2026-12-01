#!/bin/sh
# Cost of -S (inode_permission runs for every path component): base and block
# alternate as in bench.sh, then the sealed instance (it cannot be removed, so it
# runs last, in the same boot):   vm/run.sh bench/seal-bench.sh > seal-bench.log
B=/mnt/host/build
PGB=$B/pgbench
REPS=${REPS:-5}

run_ops() {
	for spec in null:2000000 open:200000 stat:200000 setuid:200000 fork:5000 exec:2000; do
		op=${spec%%:*}; n=${spec##*:}
		echo "CFG=$1 $($PGB $op $n)"
	done
}
start() {	# $@ = loader options
	: > /tmp/pg.log
	$B/crednotary "$@" > /tmp/pg.log 2>&1 &
	PGPID=$!
	for i in $(seq 100); do grep -q "ready" /tmp/pg.log && break; sleep 0.1; done
}

mkdir -p /tmp/b/1/2/3/4/5/6 && : > /tmp/b/1/2/3/4/5/6/f
echo "BENCH-ENV kernel=$(uname -r) nproc=$(nproc) reps=$REPS"
for r in $(seq $REPS); do
	echo "== round $r"
	run_ops base
	start -m block
	run_ops crednotary-block
	kill $PGPID; wait $PGPID 2>/dev/null
done
start -m block -P /sys/fs/bpf/crednotary -S
for r in $(seq $REPS); do
	echo "== sealed round $r"
	run_ops crednotary-block-sealed
done
exit 0
