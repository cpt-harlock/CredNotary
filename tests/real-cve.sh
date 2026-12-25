#!/bin/sh
set -u
B=/mnt/host/build
EXPLOIT=${EXPLOIT:-cve/CVE-2022-34918/poc}
HELPER=${HELPER:-/tmp/real-cve/get_root}
MODE=${MODE:-baseline}
TIMEOUT=${TIMEOUT:-90}
MARKER=	# path whose presence means the usermode-helper payload ran (G4)
ARGS=		# extra arguments for the exploit
CG1=		# 1: mount cgroup v1 (CVE-2022-0492 release_agent)
DEFENSE=	# crednotary (default) | lkrg | kshield
cmdline_opt() { sed -n "s/.*$1=\([^ ]*\).*/\1/p" /proc/cmdline; }
EXPLOIT=$(cmdline_opt cve)
MODE=$(cmdline_opt mode)
TIMEOUT=$(cmdline_opt timeout)
PG=$(cmdline_opt pg)
MARKER=$(cmdline_opt marker)
ARGS=$(cmdline_opt args)
CG1=$(cmdline_opt cg1)
SUID=$(cmdline_opt suid)
DEFENSE=$(cmdline_opt defense)
EXPLOIT=${EXPLOIT:-cve/CVE-2022-34918/poc}
MODE=${MODE:-baseline}
TIMEOUT=${TIMEOUT:-90}
CG1=${CG1:-0}
DEFENSE=${DEFENSE:-crednotary}
SUID=${SUID:-0}

# Pick the CredNotary variant that fits the running kernel (same rule as
# tests/crednotary-oldk.sh); an explicit pg= on the command line wins.
# pg= on the cmdline is a basename inside build/: make it a path
case "$PG" in /*) ;; *) PG="$B/$PG" ;; esac

if [ -z "$PG" ]; then
	R=$(uname -r); V=${R%%-*}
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
fi

[ "$CG1" = 1 ] && {
	# cgroup v1 mounted by root in the init ns (a userns mount is refused on
	# some distro kernels); subdir delegated to uid 1000 for the release_agent write
	mkdir -p /tmp/cgv1
	mount -t cgroup -o memory cgroup /tmp/cgv1 2>&1 \
		|| mount -t cgroup -o none,name=cgv1 cgroup /tmp/cgv1 2>&1 \
		|| echo "[real-cve] warning: cgroup v1 mount failed"
	mkdir -p /tmp/cgv1/x
	chown -R 1000:1000 /tmp/cgv1 2>/dev/null
	chmod 755 /tmp/cgv1 /tmp/cgv1/x
	chmod 666 /tmp/cgv1/release_agent /tmp/cgv1/x/notify_on_release /tmp/cgv1/x/release_agent /tmp/cgv1/x/cgroup.procs 2>/dev/null
}
# some PoCs (CVE-2022-2602 family) escalate via `echo pwn | su -c id pwn` after
# writing a root entry into /etc/passwd: provide passwd + a suid-root su
mkdir -p /etc
grep -q '^root:' /etc/passwd 2>/dev/null || echo 'root:x:0:0:root:/root:/bin/sh' > /etc/passwd
grep -q ':1000:' /etc/passwd 2>/dev/null || echo 'user:x:1000:1000::/tmp/real-cve:/bin/sh' >> /etc/passwd
[ -e /bin/su ] || cp /bin/busybox /bin/su
chmod 4755 /bin/su
# OVSwrap PoC (CVE-2026-64531) spawns a root shell via `sudo -n <shell>` after
# writing a sudoers drop-in with the wrapped (root) cred. Provide a fake sudo
# that denies `sudo -n true` (baseline check) and honors `sudo -n <cmd>` only
# when a drop-in exists, writing the marker: that is the exploit's success delta.
[ -e /bin/bash ] || ln -s /bin/busybox /bin/bash
mkdir -p /etc/sudoers.d /usr/bin
cat > /usr/bin/sudo <<'SUDO'
#!/bin/sh
[ "$1" = "-n" ] || exit 1
[ "$2" = "true" ] && exit 1
if [ -n "$(ls -A /etc/sudoers.d 2>/dev/null)" ]; then
	echo pwned > /tmp/pwned
	shift 2
	exec "$@"
fi
exit 1
SUDO
chmod 755 /usr/bin/sudo

rm -rf /tmp/real-cve
mkdir /tmp/real-cve
cp "/mnt/host/$EXPLOIT" /exploit
cp "$B/cve-root-check" "$HELPER"
chmod 755 /exploit "$HELPER"
[ "$SUID" = 1 ] && chmod 4755 /exploit   # negative test: legitimate suid-root payload
chown -R 1000:1000 /tmp/real-cve
echo lab-real-cve-secret > /root/secret-real-cve
chmod 600 /root/secret-real-cve
# /root stays 700: the secret is 600 anyway

# environment line: everything the host-side report needs to know
PG_NAME=$(basename "$PG")
echo "RESULT env kernel=$(uname -r) defense=$DEFENSE pg=$PG_NAME mode=$MODE"

if [ "$MODE" != baseline ]; then
	case $DEFENSE in
	crednotary)
		$PG -m "$MODE" > /tmp/crednotary-real-cve.log 2>&1 &
		PGPID=$!
		for i in $(seq 100); do
			grep -q ready /tmp/crednotary-real-cve.log && break
			sleep 0.1
		done
		grep -q ready /tmp/crednotary-real-cve.log || {
			cat /tmp/crednotary-real-cve.log
			echo "RESULT defense=crednotary LOAD_FAILED"
			exit 1
		}
		echo "RESULT defense=crednotary loaded mode=$MODE"
		;;
	lkrg)
		# LKRG is an out-of-tree module: it only loads on the kernel it was built for
		if insmod "/mnt/host/build/lkrg-$(uname -r).ko" 2>/tmp/lkrg.err; then
			echo "RESULT defense=lkrg loaded"
		else
			echo "RESULT defense=lkrg LOAD_FAILED ($(cat /tmp/lkrg.err))"
		fi
		;;
	kshield)
		KDIR=/mnt/host/build/compare/kshield
		if [ -x "$KDIR/run-ebpf.sh" ]; then
			(cd "$KDIR" && sh run-ebpf.sh > /tmp/kshield.log 2>&1 &)
			sleep 2
			echo "RESULT defense=kshield started (see /tmp/kshield.log)"
		else
			echo "RESULT defense=kshield LOAD_FAILED (no run-ebpf.sh in $KDIR)"
		fi
		;;
	*)
		echo "RESULT defense=$DEFENSE UNKNOWN"; exit 1 ;;
	esac
fi

ulimit -n 65536
# CVE-2023-0386 (negative) mounts FUSE from an unprivileged userns: /dev/fuse
# is 0600 by default, open it up (this script still runs as root here)
modprobe fuse 2>/dev/null; modprobe overlay 2>/dev/null
chmod 666 /dev/fuse 2>/dev/null
if [ -w /proc/sys/kernel/keys/maxkeys ]; then
	echo 100000 > /proc/sys/kernel/keys/maxkeys
	echo 100000000 > /proc/sys/kernel/keys/maxbytes
fi

cd /tmp/real-cve
EXPLOIT_BIN=/exploit
ls -la /exploit 2>/dev/null | head -1
head -c 4 /exploit 2>/dev/null | od -An -tx1
echo "REAL_CVE_BEGIN exploit=$EXPLOIT mode=$MODE kernel=$(uname -r) pg=$(basename "$PG") timeout=$TIMEOUT"
id
# no inner timeout: busybox timeout makes some PoCs fail with EACCES/EPERM;
# the host-side QEMU_TIMEOUT bounds the whole VM run.
# Some PoCs end in an interactive root shell and never exit: run the exploit
# in background and poll for root (and the G4 marker) until TIMEOUT.
# no redirect: PoC stdout to a file is block-buffered and early-exit paths
# lose the output; on the console it is line-buffered and lands in the log
$B/runas 1000 $EXPLOIT_BIN $ARGS &
EXPPID=$!
ROOT=NO
i=0
while [ "$i" -lt "$TIMEOUT" ]; do
	if ! kill -0 "$EXPPID" 2>/dev/null; then
		wait "$EXPPID"; RC=$?
		echo "REAL_CVE_EXIT rc=$RC"
		break
	fi
	if $B/runas 1000 "$B/cve-root-check" >/tmp/root-check.out 2>&1; then
		ROOT=YES
		echo "REAL_CVE_ROOT_DETECTED after ~${i}s"
		break
	fi
	if [ -n "$MARKER" ] && [ -e "$MARKER" ]; then
		echo "REAL_CVE_MARKER_DETECTED after ~${i}s"
		break
	fi
	# trigger the usermode helper while the exploit is still alive: exec a
	# file with an unknown binfmt -> request_module("binfmt-ffff") ->
	# call_usermodehelper(modprobe_path). If the exploit already overwrote
	# modprobe_path (e.g. /proc/<pid>/fd/<n> held open by the PoC), the
	# payload runs as root now (G4).
	printf '\xff\xff\xff\xff' > /tmp/trigger-bin 2>/dev/null
	$B/runas 1000 /tmp/trigger-bin 2>/dev/null
	sleep 5; i=$((i+5))
done
kill "$EXPPID" 2>/dev/null; wait "$EXPPID" 2>/dev/null
printf '\xff\xff\xff\xff' > /tmp/trigger-bin 2>/dev/null
$B/runas 1000 /tmp/trigger-bin 2>/dev/null
echo "TRIGGER_SENT"
sleep 2
# G4 primitive indicator: was modprobe_path overwritten by the exploit?
MP=$(cat /proc/sys/kernel/modprobe 2>/dev/null)
if [ "$MP" != "/sbin/modprobe" ] && [ -n "$MP" ]; then
	echo "RESULT modprobe_overwritten=YES ($MP)"
else
	echo "RESULT modprobe_overwritten=NO"
fi
if [ -e /tmp/get_root ]; then
	echo "REAL_CVE_HELPER $(ls -l /tmp/get_root)"
	$B/runas 1000 /tmp/get_root
	echo "REAL_CVE_HELPER_EXIT rc=$?"
fi
# uniform root check: can the unprivileged user read the root-only secret now?
if [ "$ROOT" != YES ]; then
	$B/runas 1000 "$B/cve-root-check" > /tmp/root-check.out 2>&1
	RRC=$?
	cat /tmp/root-check.out
	[ "$RRC" -eq 0 ] && ROOT=YES
fi
if [ "$ROOT" = YES ]; then echo "RESULT root=YES"; else echo "RESULT root=NO"; fi
# G4 marker: the usermode-helper payload ran (baseline) or was blocked (block/kill)
if [ -n "$MARKER" ]; then
	if [ -e "$MARKER" ]; then echo "RESULT marker=$MARKER PRESENT (helper payload executed)"
	else echo "RESULT marker=$MARKER absent (helper payload did not run)"; fi
fi
if [ "$MODE" != baseline ] && [ "$DEFENSE" = crednotary ]; then
	sleep 1
	kill "$PGPID" 2>/dev/null
	wait "$PGPID" 2>/dev/null
	grep -v -e allowlist -e UMH_REQUEST /tmp/crednotary-real-cve.log | head -80
fi
echo "REAL_CVE_END exploit=$EXPLOIT mode=$MODE defense=$DEFENSE"
