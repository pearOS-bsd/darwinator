/* bootdomains: the bootstrap port of a task is inherited from its parent (fork keeps it, as in XNU), and a task that serves its own bootstrap port is the launchd of a private domain:
 * the tasks below it never reach the system's launchd, and a task that is below no launchd gets the system's.  The messages of a domain's tasks arrive at the port of that domain only.
 * Needs a system with no launchd running (kern.darwinator.bootstrap_system_pid is 0: run.sh checks); run as root.
 *   main
 *    |-- L1  sets a receive right of its own as its bootstrap port: the first launchd of uid 0 = the system's
 *    |-- L2  does the same while L1 lives: a private domain;   L2 --- D2  a child of L2
 *    `-- C   no launchd above it
 * D2 and C look up their bootstrap port (task_get_special_port) and send a message to it: id 2002 (D2) and 1001 (C).  L1 must receive 1001 only, L2 2002 only; each of them
 * ends with the status  1 (got 1001) + 2 (got 2002) + 4 (got something else).
 * Freestanding, no libSystem (like syscalls.c); the exit status is the number of failures. */
#include "dsys.h"

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; dsys(SYS_write, 1, (i64)s, (i64)n, 0, 0, 0); }
static void num(i64 v)
{
	char b[24]; int i = 23, neg = v < 0; b[i] = 0; if (neg) v = -v;
	do { b[--i] = '0' + v % 10; v /= 10; } while (v);
	if (neg) b[--i] = '-';
	out(b + i);
}
/* a Mach trap: the result is a kern_return_t (no carry flag) */
static i64 dmach(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
#if defined(__x86_64__)
	register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f;
	i64 ret = 0x1000000 | n;
	__asm__ volatile("syscall" : "+a"(ret), "+d"(c), "+D"(a), "+S"(b), "+r"(r10), "+r"(r8), "+r"(r9) : : "rcx", "r11", "memory", "cc");
	return ret;
#else
	register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f, x16 __asm__("x16") = -n;
	__asm__ volatile("svc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5) : "r"(x16) : "memory", "cc");
	return x0;
#endif
}
/* mach_msg_trap: the seventh argument on the stack on x86-64, x6 on arm64 */
static i64 dmach7(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g)
{
#if defined(__x86_64__)
	register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f;
	i64 ret = 0x1000000 | n;
	__asm__ volatile("push %7; push $0; syscall; add $16, %%rsp" : "+a"(ret), "+d"(c), "+D"(a), "+S"(b), "+r"(r10), "+r"(r8), "+r"(r9) : "r"(g) : "rcx", "r11", "memory", "cc");
	return ret;
#else
	register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f, x6 __asm__("x6") = g, x16 __asm__("x16") = -n;
	__asm__ volatile("svc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6) : "r"(x16) : "memory", "cc");
	return x0;
#endif
}
#define	S(n, a, b, c, d, e, f)	dsys(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))
#define	SYS_fork	2
#define	SYS_wait4	7
#define	SYS_ulock_wait	515
static volatile unsigned sleepword = 1;
static void msleep(int ms) { S(SYS_ulock_wait, 1, &sleepword, 1, ms * 1000, 0, 0); }

static int fails;
static void check(const char *name, int cond, i64 detail)
{
	if (cond) { out("ok   "); out(name); out("\n"); }
	else { out("FAIL "); out(name); out(" ("); num(detail); out(")\n"); fails++; }
}

static unsigned task_self;
/* task_set_special_port(self, TASK_BOOTSTRAP_PORT, a send right made from the receive right P): the message that libsystem sends (id 3410) */
static i64 set_bootstrap(unsigned P)
{
	unsigned rp = (unsigned)dmach(26, 0, 0, 0, 0, 0, 0), req[16]; int k;
	for (k = 0; k < 16; k++) req[k] = 0;
	req[0] = 0x80000000u | 19 | (21 << 8); req[1] = 52; req[2] = task_self; req[3] = rp; req[5] = 3410; req[6] = 1; req[7] = P; req[9] = 20 << 16; req[12] = 4;
	return dmach7(31, (i64)req, 3, 52, 64, rp, 2000, 0) == 0 && req[5] == 3510 && req[8] == 0 ? 0 : -1;
}
/* task_get_special_port(self, TASK_BOOTSTRAP_PORT): the name of the send right (id 3409), 0 when there is none */
static unsigned get_bootstrap(void)
{
	unsigned rp = (unsigned)dmach(26, 0, 0, 0, 0, 0, 0), q[16]; int k;
	for (k = 0; k < 16; k++) q[k] = 0;
	q[0] = 19 | (21 << 8); q[1] = 36; q[2] = task_self; q[3] = rp; q[5] = 3409; q[8] = 4;
	if (dmach7(31, (i64)q, 3, 36, 64, rp, 3000, 0) == 0 && q[5] == 3509) return q[7];
	return 0;
}
static void send_id(unsigned port, unsigned id)
{
	unsigned m[7] = { 19, 28, port, 0, 0, id, 0xb007 };
	dmach7(31, (i64)m, 1, 28, 0, 0, 0, 0);
}
static int ready(const char *path)
{
	struct dstat64 st;
	return S(338, path, &st, 0, 0, 0, 0) == 0;
}
static void touch(const char *path) { i64 fd = S(SYS_open, path, O_WRONLY | O_CREAT, 0644, 0, 0, 0); if (fd >= 0) S(SYS_close, fd, 0, 0, 0, 0, 0); }
static void wait_for(const char *path) { int i; for (i = 0; i < 100 && !ready(path); i++) msleep(50); }

/* a launchd: its own bootstrap port, a flag file, up to two receives (1500 ms each); the status says what came */
static void launchd(const char *flag, int with_child)
{
	unsigned P = 0, rcv[16]; int got = 0, i, k;

	dmach(16, task_self, 1, (i64)&P, 0, 0, 0); dmach(21, task_self, P, P, 20, 0, 0);
	if (set_bootstrap(P) != 0) S(SYS_exit, 100, 0, 0, 0, 0, 0);
	if (with_child) {
		i64 ch = S(SYS_fork, 0, 0, 0, 0, 0, 0);
		if (ch == 0) { unsigned b = get_bootstrap(); if (b) send_id(b, 2002); S(SYS_exit, 0, 0, 0, 0, 0, 0); }
	}
	touch(flag);
	for (i = 0; i < 2; i++) {
		for (k = 0; k < 16; k++) rcv[k] = 0;
		if (dmach7(31, (i64)rcv, 2 | 0x100, 0, 64, P, 1500, 0) != 0) break;
		got |= rcv[5] == 1001 ? 1 : rcv[5] == 2002 ? 2 : 4;
	}
	S(SYS_exit, got, 0, 0, 0, 0, 0);
}

int cmain(void)
{
	i64 l1, l2, c; int st1 = -1, st2 = -1, stc = -1;

	task_self = (unsigned)dmach(28, 0, 0, 0, 0, 0, 0);
	S(10, "/tmp/.bd-l1", 0, 0, 0, 0, 0); S(10, "/tmp/.bd-l2", 0, 0, 0, 0, 0);
	l1 = S(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (l1 == 0) launchd("/tmp/.bd-l1", 0);
	wait_for("/tmp/.bd-l1");
	check("the first launchd of uid 0 is up (it set its own bootstrap port)", ready("/tmp/.bd-l1"), 0);
	l2 = S(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (l2 == 0) launchd("/tmp/.bd-l2", 1);
	wait_for("/tmp/.bd-l2");
	check("a second launchd is up while the first lives (a private domain)", ready("/tmp/.bd-l2"), 0);
	c = S(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (c == 0) { unsigned b = get_bootstrap(); if (b) send_id(b, 1001); S(SYS_exit, b ? 0 : 1, 0, 0, 0, 0, 0); }
	S(SYS_wait4, c, &stc, 0, 0, 0, 0);
	S(SYS_wait4, l1, &st1, 0, 0, 0, 0);
	S(SYS_wait4, l2, &st2, 0, 0, 0, 0);
	check("a task below no launchd has a bootstrap port (the system's)", stc == 0, stc);
	check("the system's launchd (the first) got the message of that task, and nothing of the private domain (status 1)", (st1 >> 8) == 1, st1 >> 8);
	check("the private domain's launchd got the message of its child, and nothing of the system (status 2)", (st2 >> 8) == 2, st2 >> 8);
	S(10, "/tmp/.bd-l1", 0, 0, 0, 0, 0); S(10, "/tmp/.bd-l2", 0, 0, 0, 0, 0);
	S(SYS_exit, fails, 0, 0, 0, 0, 0);
	return fails;
}
#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
