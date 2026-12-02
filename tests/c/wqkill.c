/*
 * wqkill: a process whose threads of the workqueue pool are parked is ended by SIGKILL (the raw Darwin calls of libpthread, no libSystem, no Apple file: it runs in CI).
 * The child registers a thread entry (bsdthread_register), asks for four threads (workq_kernreturn REQTHREADS) that park (THREAD_RETURN), and its main thread ends
 * (bsdthread_terminate: as dispatch_main() ends it), so the oldest thread that is left, which FreeBSD picks for a signal sent from outside, is a parked thread of the pool.
 * A parked thread that took SIGKILL went round its loop for ever (tsleep gave ERESTART at once; it never returned to user space, where the signal ends the process): the
 * Mach daemons that were killed that way stayed at 50 to 100 % CPU in darwin_workq_kernreturn and could not be killed again (load 45, 6 FPS on the lab VM).
 * Prints "ok sigkill ..." for each round, and the exit status is the number of failures.  x86-64 only (the entry of the pool threads is assembler).
 * If the fix is missing, the children stay at 100 % CPU until the next boot (nothing can end them).
 */
#include "dsys.h"

#define	SYS_fork	2
#define	SYS_wait4	7
#define	SYS_kill	37
#define	SYS_select	93
#define	SYS_bsdthread_terminate	361
#define	SYS_bsdthread_register	366
#define	SYS_workq_open		367
#define	SYS_workq_kernreturn	368
#define	WQOPS_THREAD_RETURN	0x004
#define	WQOPS_QUEUE_REQTHREADS	0x020
#define	ROUNDS			6

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static void num(i64 v)
{
	char b[24]; int i = 23; u64 u = v < 0 ? -(u64)v : (u64)v;
	b[i] = 0;
	do { b[--i] = '0' + u % 10; u /= 10; } while (u);
	if (v < 0) b[--i] = '-';
	out(b + i);
}
static void msleep(int ms) { struct dtimeval tv = { ms / 1000, (ms % 1000) * 1000, 0 }; dsys(SYS_select, 0, 0, 0, 0, (i64)&tv, 0); }

#if defined(__x86_64__)
/* the thread of the pool: it starts here (kernel: rdi pthread, rsi kport, rdx stack, rcx kevent list, r8 flags, r9 count) every time it leaves the park with work */
void wq_entry(void);
__asm__(".globl wq_entry\nwq_entry:\n\tandq $-16, %rsp\n\tcall wq_main\n\tud2\n");
void thread_start(void);
__asm__(".globl thread_start\nthread_start:\n\tud2\n");

__attribute__((used)) void wq_main(void)
{
	for (;;)
		dsys(SYS_workq_kernreturn, WQOPS_THREAD_RETURN, 0, 0, 0, 0, 0);	/* no work: park (returns only if the park is left without work: the loop parks again) */
}

static void child(int r)
{
	dsys(SYS_bsdthread_register, (i64)thread_start, (i64)wq_entry, 0x1000, 0, 0, 0);
	dsys(SYS_workq_open, 0, 0, 0, 0, 0, 0);
	dsys(SYS_workq_kernreturn, WQOPS_QUEUE_REQTHREADS, 0, 4 + r, 0x2000 /* a QoS: user initiated */, 0, 0);
	msleep(300);						/* the threads start and park */
	dsys(SYS_bsdthread_terminate, 0, 0, 0, 0, 0, 0);	/* the main thread goes; the pool threads keep the process alive */
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
}
#endif

void cmain(void);
void
cmain(void)
{
	int r, fails = 0;

#if !defined(__x86_64__)
	out("skip sigkill of a process with parked workqueue threads (x86-64 only)\n");
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
#else
	for (r = 0; r < ROUNDS; r++) {
		i64 c = dsys(SYS_fork, 0, 0, 0, 0, 0, 0);
		int st = 0, done = 0, waited;

		if (c == 0) { child(r); }
		if (c < 0) { out("FAIL fork\n"); fails++; break; }
		msleep(600);
		if (r & 1) { dsys(SYS_kill, c, 17 /* SIGSTOP */, 1, 0, 0, 0); msleep(50); }	/* odd rounds: stopped first (the parked threads are suspended), then killed */
		dsys(SYS_kill, c, 9, 1, 0, 0, 0);
		for (waited = 0; waited < 5000 && !done; waited += 10) {		/* up to 5 s */
			if (dsys(SYS_wait4, c, (i64)&st, 1 /* WNOHANG */, 0, 0, 0) == c) done = 1;
			else msleep(10);
		}
		if (!done) { out("FAIL round "); num(r); out(": the child is still there 5 s after SIGKILL (pid "); num(c); out("): a parked thread spins in the kernel\n"); fails++; }
		else if ((st & 0x7f) != 9) { out("FAIL round "); num(r); out(": the child ended with status "); num(st); out(", not by SIGKILL\n"); fails++; }
		else { out("ok   sigkill of a process with parked workqueue threads, round "); num(r); out("\n"); }
	}
	dsys(SYS_exit, fails, 0, 0, 0, 0, 0);
#endif
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
