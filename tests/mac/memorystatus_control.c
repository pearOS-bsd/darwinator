/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * memorystatus_control(2) as a desktop Mac answers it (no jetsam there).  Prints every answer; run as a user and as root on both.
 * cc -O1 -o memorystatus_control memorystatus_control.c
 */
#include <sys/syscall.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static char buf[1 << 20];

static void
ask(int cmd, int pid, int flags, void *p, size_t n)
{
	int r;

	errno = 0;
	memset(buf, 0, 256);
	r = syscall(440, cmd, pid, flags, p, n);
	printf("cmd %2d pid %d flags %d size %zu: %d errno %d", cmd, pid != 0, flags, n, r, r == -1 ? errno : 0);
	if (r == 0 && p != NULL && n >= 16 && n <= 256)
		printf(" [%d %d %d %d]", ((int *)buf)[0], ((int *)buf)[1], ((int *)buf)[2], ((int *)buf)[3]);
	printf("\n");
}

int
main(void)
{
	int me = getpid(), c;

	printf("uid %d\n", getuid() != 0);
	ask(4, 0, 0, NULL, 0);
	ask(4, me, 0, buf, 16);
	ask(8, me, 0, buf, 16);
	ask(8, me, 0, NULL, 0);
	for (c = 5; c <= 6; c++)
		ask(c, me, 100, NULL, 0);
	for (c = 13; c <= 38; c++) {
		if (c == 20 || c == 23)
			continue;
		ask(c, me, 0, buf, 64);
	}
	ask(3, 0, 0, NULL, 0);
	ask(21, 0, 0, NULL, 0);
	ask(99, 0, 0, NULL, 0);
	ask(4, 0, 0, buf, 70000);
	ask(1, me, 0, buf, 256);
	ask(1, 0, 0, NULL, 0);
	return (0);
}
