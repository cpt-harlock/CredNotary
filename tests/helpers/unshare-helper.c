/* unshare-helper: minimal `unshare -U -r -m -n ... <cmd>` replacement for the
 * busybox initramfs VMs. busybox unshare writes uid_map before denying
 * setgroups, which the kernel rejects (EACCES) for unprivileged userns.
 * This helper does it in the correct order: setgroups=deny, then uid_map/gid_map.
 * LOCAL to the CredNotary test harness (tests/helpers/). */
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/prctl.h>

static int wf(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY);
	if (fd < 0) return -1;
	if (write(fd, val, strlen(val)) < 0) { close(fd); return -1; }
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	int flags = 0, i = 1;
	for (; i < argc; i++) {
		if (argv[i][0] != '-' || argv[i][1] == '\0') break; /* "-" or first cmd */
		if (strcmp(argv[i], "--") == 0) { i++; break; }
		const char *f;
		for (f = argv[i] + 1; *f; f++) {
			switch (*f) {
			case 'U': flags |= CLONE_NEWUSER; break;
			case 'm': flags |= CLONE_NEWNS; break;
			case 'n': flags |= CLONE_NEWNET; break;
			case 'r': break; /* map root */
			default: fprintf(stderr, "unshare-helper: bad flag -%c (in %s)\n", *f, argv[i]); return 2;
			}
		}
	}
	if (i >= argc) { fprintf(stderr, "usage: unshare-helper [-U][-r][-m][-n] cmd...\n"); return 2; }
	prctl(PR_SET_DUMPABLE, 1);
	uid_t ruid = getuid(); gid_t rgid = getgid(); /* before userns: getuid() would overflow */
	if (flags & CLONE_NEWUSER) {
		if (unshare(CLONE_NEWUSER)) { perror("unshare(CLONE_NEWUSER)"); return 1; }
		if (wf("/proc/self/setgroups", "deny\n")) { perror("setgroups"); return 1; }
		char map[64];
		snprintf(map, sizeof map, "0 %d 1\n", ruid);
		if (wf("/proc/self/uid_map", map)) { perror("uid_map"); return 1; }
		snprintf(map, sizeof map, "0 %d 1\n", rgid);
		if (wf("/proc/self/gid_map", map)) { perror("gid_map"); return 1; }
		flags &= ~CLONE_NEWUSER;
	}
	if (flags && unshare(flags)) { perror("unshare"); return 1; }
	execvp(argv[i], &argv[i]);
	perror("exec");
	return 127;
}
