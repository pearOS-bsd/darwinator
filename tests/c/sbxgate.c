/*
 * sbxgate: the system calls of a process with a sandbox profile (src/sandbox.c).  The profile is built here, in the byte code of
 * macOS 26.7.2 (src/sb_eval.c has the layout): everything is allowed except what is named below.  Prints "name errno" lines;
 * tests/run.sh knows what they are in report only mode and when it is enforced.  The files are /tmp/sbxt/ok/a and /tmp/sbxt/no/a.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "dsys.h"

#define	SYS_fork	2
#define	SYS_execve	59
#define	SYS_wait4	7
#define	SYS_mkdir	136
#define	SYS_mac_syscall	381

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static void
line(const char *name, i64 r)
{
	char n[24];
	int i = sizeof(n) - 1;
	u64 v = r < 0 ? -r : 0;

	n[i] = 0;
	n[--i] = '\n';
	do { n[--i] = '0' + v % 10; v /= 10; } while (v != 0);
	out(name); out(" "); out(n + i);
}

/* ---- the profile ---- */

enum { ALLOW, DENY, READ_PATH, WRITE_EXT, NNODES };
/* the numbers of the operations (src/sb_ops.h) */
#define	OP_FILE_READ_DATA	24
#define	OP_FILE_WRITE_CREATE	34
#define	OP_FILE_WRITE_DATA	35
#define	OP_FILE_WRITE_UNLINK	42
#define	OP_PROCESS_FORK		123

static unsigned char prof[1024];

static void put16(unsigned at, unsigned v) { prof[at] = v; prof[at + 1] = v >> 8; }

static unsigned
build(void)
{
	static const char under[] = "/tmp/sbxt/ok", cls[] = "com.example.class";
	unsigned ops = 16, nodes = (16 + 2 * 200 + 7) & ~7u, pool = nodes + 8 * NNODES, at, i, n = sizeof(under) - 1;

	put16(2, NNODES);
	prof[4] = 200;
	put16(ops + 2 * OP_FILE_READ_DATA, READ_PATH);
	put16(ops + 2 * OP_FILE_WRITE_CREATE, DENY);
	put16(ops + 2 * OP_FILE_WRITE_DATA, WRITE_EXT);
	put16(ops + 2 * OP_FILE_WRITE_UNLINK, DENY);
	put16(ops + 2 * OP_PROCESS_FORK, DENY);
	prof[nodes + 8 * ALLOW] = 1;
	prof[nodes + 8 * DENY] = 1;
	prof[nodes + 8 * DENY + 1] = 1;
	prof[nodes + 8 * READ_PATH + 1] = 1;		/* path */
	put16(nodes + 8 * READ_PATH + 2, 0);
	put16(nodes + 8 * READ_PATH + 4, ALLOW);
	put16(nodes + 8 * READ_PATH + 6, DENY);
	prof[nodes + 8 * WRITE_EXT + 1] = 23;		/* extension */
	put16(nodes + 8 * WRITE_EXT + 2, 8);
	put16(nodes + 8 * WRITE_EXT + 4, ALLOW);
	put16(nodes + 8 * WRITE_EXT + 6, DENY);
	/* (subpath under): the literal, then "/" or the end */
	at = pool + 2;
	prof[at++] = 0x40 + n - 1;
	for (i = 0; i < n; i++)
		prof[at++] = under[i];
	prof[at++] = 0x0f; prof[at++] = 0x40; prof[at++] = '/'; prof[at++] = 0x80; prof[at++] = 0x0a;
	prof[at++] = 0x00; prof[at++] = 0x0f; prof[at++] = 0x0a;
	put16(pool, at - pool - 2);
	put16(pool + 64, sizeof(cls));
	for (i = 0; i < sizeof(cls); i++)
		prof[pool + 66 + i] = cls[i];
	return (pool + 66 + sizeof(cls));
}

static i64 sbx(i64 call, const void *a) { return dsys(SYS_mac_syscall, (i64)"Sandbox", call, (i64)a, 0, 0, 0); }

static i64
try_open(const char *path, int flags)
{
	i64 fd = dsys(SYS_open, (i64)path, flags, 0644, 0, 0, 0);

	if (fd >= 0)
		dsys(6, fd, 0, 0, 0, 0, 0);
	return (fd < 0 ? fd : 0);
}

static char tok[0x4000];

void cmain(void)
{
	static u64 a[7], q[20], result, handle;
	unsigned len = build();
	i64 r;

	/* a token for the directory "no" while nothing restricts: consumed below */
	a[0] = (u64)"com.example.class"; a[1] = 0; a[2] = (u64)"/tmp/sbxt/ext"; a[3] = 0; a[4] = (u64)tok;
	line("issue", sbx(5, a));
	a[0] = (u64)prof; a[1] = len; a[2] = 0; a[3] = 0;
	line("apply", sbx(0, a));
	line("read-allowed", try_open("/tmp/sbxt/ok/a", 0));
	line("read-denied", try_open("/tmp/sbxt/no/a", 0));
	line("read-denied-dots", try_open("/tmp/sbxt/ok/../no/a", 0));
	line("read-denied-link", try_open("/tmp/sbxt/ok/link", 0));
	line("create-denied", try_open("/tmp/sbxt/ok/new", O_WRONLY | O_CREAT));
	line("write-before-extension", try_open("/tmp/sbxt/ext/a", O_WRONLY));
	a[0] = (u64)tok; a[1] = slen(tok) + 1; a[2] = (u64)&handle;
	line("consume", sbx(6, a));
	line("write-after-extension", try_open("/tmp/sbxt/ext/a", O_WRONLY));
	line("unlink-denied", dsys(SYS_unlink, (i64)"/tmp/sbxt/no/b", 0, 0, 0, 0, 0));
	/* sandbox_check of itself: {result, pid, operation, filter path, value, flags} */
	q[0] = (u64)&result; q[1] = dsys(SYS_getpid, 0, 0, 0, 0, 0, 0); q[2] = (u64)"file-read-data"; q[3] = 1;
	q[4] = (u64)"/tmp/sbxt/no/a"; q[5] = 0;
	result = 0;
	line("check", sbx(2, q));
	line("check-denies", result != 0 ? -1 : 0);
	r = dsys(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (r == 0 || (r > 0 && r == dsys(SYS_getpid, 0, 0, 0, 0, 0, 0)))	/* the child: nothing more to say */
		dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
	line("fork-denied", r < 0 ? r : 0);
	if (r > 0)
		dsys(SYS_wait4, r, 0, 0, 0, 0, 0);
	/* a FreeBSD program: refused when enforced (else it replaces this one and prints nothing more, so it comes last) */
	line("exec-native", q[6] = dsys(SYS_execve, (i64)"/tmp/sbxt/ok/native", 0, 0, 0, 0, 0));
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
