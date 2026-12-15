/*
 * reboot(2) of Darwin (system call 55).  Reads one letter from its standard input:
 *   'h' halt (on a Mac and here the machine powers off), 'r' restart: as root, by hand, on a test machine;
 *   anything else: a child that gave up root calls reboot and must get EPERM, and the machine stays up (this is what CI runs).
 */
#include "dsys.h"

#define	SYS_fork	2
#define	SYS_wait4	7
#define	SYS_setuid	23
#define	SYS_sync	36
#define	SYS_reboot	55
#define	RB_AUTOBOOT	0
#define	RB_HALT		0x8

static void out(const char *s) { u64 n = 0; while (s[n]) n++; dsys(SYS_write, 1, (i64)s, (i64)n, 0, 0, 0); }

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n");
#endif

__attribute__((used)) void
cmain(void)
{
	char c = 0;
	int status = 0;
	i64 pid, r;

	dsys(SYS_read, 0, (i64)&c, 1, 0, 0, 0);
	if (c == 'h' || c == 'r') {
		dsys(SYS_sync, 0, 0, 0, 0, 0, 0);
		r = dsys(SYS_reboot, c == 'h' ? RB_HALT : RB_AUTOBOOT, 0, 0, 0, 0, 0);
		out(r == 0 ? "ok reboot accepted\n" : "FAIL reboot\n");
		dsys(SYS_exit, r != 0, 0, 0, 0, 0, 0);
	}
	pid = dsys(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (pid == 0) {
		dsys(SYS_setuid, 65534, 0, 0, 0, 0, 0);
		r = dsys(SYS_reboot, RB_HALT, 0, 0, 0, 0, 0);
		dsys(SYS_exit, r == -1 ? 0 : 1, 0, 0, 0, 0, 0);
	}
	dsys(SYS_wait4, pid, (i64)&status, 0, 0, 0, 0);
	out(status == 0 ? "ok reboot refused without privilege (EPERM)\n" : "FAIL reboot without privilege\n");
	dsys(SYS_exit, status != 0, 0, 0, 0, 0, 0);
}
