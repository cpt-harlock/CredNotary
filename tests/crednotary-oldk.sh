#!/bin/sh
# The tests/crednotary.sh suite on an older kernel (5.11-6.12):
#   KERNEL=~/kernels/old/linux-5.15/arch/x86/boot/bzImage vm/run.sh tests/crednotary-oldk.sh
# Picks the CredNotary variant that fits the version and the privsim.ko built
# for that kernel (make oldk-privsim OLDK=..., in build/oldk/privsim-<version>/).
B=/mnt/host/build
R=$(uname -r)
V=${R%%-*}
maj=${V%%.*}; rest=${V#*.}; min=${rest%%.*}
if [ "$maj" -lt 5 ] || { [ "$maj" -eq 5 ] && [ "$min" -lt 11 ]; }; then
	echo "kernel $R: CredNotary needs at least 5.11"; exit 1
elif [ "$maj" -eq 5 ] && [ "$min" -lt 13 ]; then
	PG=$B/crednotary-compat-hash
elif [ "$maj" -lt 6 ] || { [ "$maj" -eq 6 ] && [ "$min" -lt 13 ]; }; then
	PG=$B/crednotary-compat
else
	PG=$B/crednotary
fi
PRIVSIM=$B/oldk/privsim-$V/privsim.ko
echo "[oldk] kernel $R -> $(basename $PG), $PRIVSIM"
# -S and -T need the full build: the compat variants must refuse them, not misbehave
case $PG in
*compat*)
	$PG -S -P /sys/fs/bpf/oldk-x > /dev/null 2>&1; echo "RESULT compat -S: rc=$? (expected 2)"
	$PG -T -P /sys/fs/bpf/oldk-x > /dev/null 2>&1; rc=$?
	echo "RESULT compat -T: $([ $rc -ne 0 ] && echo refused || echo ACCEPTED)"
	[ -e /sys/fs/bpf/oldk-x ] && echo "RESULT compat: refused option left pins behind"
	;;
esac
. /mnt/host/tests/crednotary.sh
