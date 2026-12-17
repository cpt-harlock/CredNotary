#!/bin/sh
set -u
B=/mnt/host/build
EXPLOIT=${EXPLOIT:-cve/CVE-2022-34918/poc}
HELPER=${HELPER:-/tmp/real-cve/get_root}
PG=${PG:-$B/crednotary-compat}
MODE=${MODE:-baseline}
TIMEOUT=${TIMEOUT:-90}
EXPLOIT=$(sed -n 's/.*cve=\([^ ]*\).*/\1/p' /proc/cmdline)
MODE=$(sed -n 's/.*mode=\([^ ]*\).*/\1/p' /proc/cmdline)
TIMEOUT=$(sed -n 's/.*timeout=\([^ ]*\).*/\1/p' /proc/cmdline)
EXPLOIT=${EXPLOIT:-cve/CVE-2022-34918/poc}
MODE=${MODE:-baseline}
TIMEOUT=${TIMEOUT:-90}

rm -rf /tmp/real-cve
mkdir /tmp/real-cve
cp "/mnt/host/$EXPLOIT" /tmp/real-cve/exploit
cp "$B/cve-root-check" "$HELPER"
chmod 755 /tmp/real-cve/exploit "$HELPER"
chown -R 1000:1000 /tmp/real-cve
echo lab-real-cve-secret > /root/secret-real-cve
chmod 600 /root/secret-real-cve
chmod 711 /root

if [ "$MODE" != baseline ]; then
	$PG -m "$MODE" > /tmp/crednotary-real-cve.log 2>&1 &
	PGPID=$!
	for i in $(seq 100); do
		grep -q ready /tmp/crednotary-real-cve.log && break
		sleep 0.1
	done
	grep -q ready /tmp/crednotary-real-cve.log || {
		cat /tmp/crednotary-real-cve.log
		exit 1
	}
fi

ulimit -n 65536
if [ -w /proc/sys/kernel/keys/maxkeys ]; then
	echo 100000 > /proc/sys/kernel/keys/maxkeys
	echo 100000000 > /proc/sys/kernel/keys/maxbytes
fi

cd /tmp/real-cve
echo "REAL_CVE_BEGIN exploit=$EXPLOIT mode=$MODE kernel=$(uname -r)"
printf 'echo ROOT_SHELL_OK; id; cat /root/secret-real-cve; exit\n' | $B/runas 1000 timeout "$TIMEOUT" ./exploit
RC=$?
echo "REAL_CVE_EXIT rc=$RC"
if [ -e /tmp/get_root ]; then
	echo "REAL_CVE_HELPER $(ls -l /tmp/get_root)"
	$B/runas 1000 /tmp/get_root
	echo "REAL_CVE_HELPER_EXIT rc=$?"
fi
if [ "$MODE" != baseline ]; then
	sleep 1
	kill "$PGPID" 2>/dev/null
	wait "$PGPID" 2>/dev/null
	grep -v -e allowlist -e UMH_REQUEST /tmp/crednotary-real-cve.log | head -80
fi
echo "REAL_CVE_END exploit=$EXPLOIT mode=$MODE"
