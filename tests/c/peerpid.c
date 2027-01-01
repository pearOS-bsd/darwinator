/*
 * peerpid: getsockopt on a Unix socket says who is at the other end: LOCAL_PEERPID and LOCAL_PEEREPID (FreeBSD has other options under these numbers, so darwinator
 * answered 0 for the process) and LOCAL_PEERCRED.  Raw system calls, no libSystem: it runs in CI.  The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_getpid	20
#define	SYS_getsockopt	118
#define	SYS_socketpair	135

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static int check(const char *what, int bad) { out(bad ? "FAIL " : "ok "); out(what); out("\n"); return bad; }

void cmain(void)
{
	int sv[2], bad = 0, pid, opt;
	unsigned len, cred[19] = { 0xff };
	i64 me = dsys(SYS_getpid, 0, 0, 0, 0, 0, 0);

	bad += check("socketpair", dsys(SYS_socketpair, 1, 1, 0, (i64)sv, 0, 0) != 0);
	for (opt = 2; opt <= 3; opt++) {
		pid = 0; len = sizeof(pid);
		bad += check(opt == 2 ? "LOCAL_PEERPID" : "LOCAL_PEEREPID", dsys(SYS_getsockopt, sv[0], 0, opt, (i64)&pid, (i64)&len, 0) != 0 || pid != (int)me || len != 4);
	}
	len = sizeof(cred);
	bad += check("LOCAL_PEERCRED: version 0", dsys(SYS_getsockopt, sv[0], 0, 1, (i64)cred, (i64)&len, 0) != 0 || cred[0] != 0);
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
