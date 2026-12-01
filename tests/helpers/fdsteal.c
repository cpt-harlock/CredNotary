/* Test helper for tests/seal.sh: tries to duplicate the descriptors of a process
 * with pidfd_getfd (what an attacker would do to get the loader's BPF fds).
 * usage: fdsteal PID   -> prints "stolen=N"                                    */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>

int main(int argc, char **argv)
{
	int pidfd, n = 0;

	if (argc != 2)
		return 2;
	pidfd = syscall(SYS_pidfd_open, atoi(argv[1]), 0);
	if (pidfd < 0) {
		printf("pidfd_open failed\n");
		return 1;
	}
	for (int fd = 3; fd < 128; fd++) {
		int dup = syscall(SYS_pidfd_getfd, pidfd, fd, 0);

		if (dup >= 0) {
			n++;
			close(dup);
		}
	}
	printf("stolen=%d\n", n);
	return 0;
}
