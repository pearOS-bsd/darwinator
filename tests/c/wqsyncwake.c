/*
 * wqsyncwake: a wake of the workloop synchronisation (NOTE_WL_SYNC_WAKE) ends the wait (NOTE_WL_SYNC_WAIT) of the same workloop of the same process only, with the raw Darwin calls (x86-64 only).
 *
 * The ident of these changes is a thread port name, and a port name is unique only inside its process: the main thread has the same one in every process.  XNU keeps the knote in the workloop of
 * the process.  darwinator kept the waiters in one table by the ident alone: a wake that had come first (libdispatch: the owner handed the queue over before the waiter slept) stayed there, and
 * the wait of any other process with that port name returned at once.  Its thread went on as the owner of a queue that it did not hold, and libdispatch stopped the program later
 * ("release of a locked queue" or a queue with corrupt state), in clients that did nothing wrong, at busy moments such as the death of a service.
 *  1. a process leaves a wake for the ident on a workloop; a second process (a child) waits for the same ident on the same workloop address: it must sleep.
 *  2. in the first process a wait on ANOTHER workloop with the same ident must sleep too.
 *  3. a wait on the workloop of the wake returns at once (the wake was kept).
 */
#include "dsys.h"

#define	SYS_fork	2
#define	SYS_wait4	7
#define	SYS_kill	37
#define	SYS_select	93
#define	SYS_bsdthread_register	366
#define	SYS_workq_open		367
#define	SYS_workq_kernreturn	368
#define	SYS_kevent_id		375
#define	WQOPS_THREAD_RETURN	0x004
#define	WQOPS_QUEUE_REQTHREADS	0x020
#define	WQ_FLAG_THREAD_WORKLOOP	0x00400000

#define	EVFILT_WORKLOOP_D	(-17)
#define	EV_ADD			0x0001
#define	EV_ENABLE		0x0004
#define	NOTE_WL_THREAD_REQUEST	0x1u
#define	KEVENT_FLAG_IMMEDIATE	1
#define	KEVENT_FLAG_ERROR_EVENTS 2

#define	WQOPS_THREAD_WORKLOOP_RETURN	0x100
#define	EV_DELETE		0x0002
#define	EV_ERROR		0x4000
#define	ESTALE_D		70

#define	MASK			0xff00ULL
#define	S1			0x0100ULL
#define	S2			0x0200ULL
#define	WL1			0x7000ULL
#define	WL2			0x7100ULL

struct kev {			/* kevent_qos_s */
	u64 ident; short filter; unsigned short flags; int qos; u64 udata; unsigned fflags, xflags; i64 data; u64 ext[4];
};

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
static void zero(void *p, int n) { char *c = p; while (n--) *c++ = 0; }

#if defined(__x86_64__)
/* a call with eight arguments: the seventh and the eighth go on the stack above a slot for the return address, as the kernel of the Mac (and darwinator) reads them */
static inline i64
dsys8(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, i64 h)
{
	register i64 r10 __asm__("r10") = d;
	register i64 r8 __asm__("r8") = e;
	register i64 r9 __asm__("r9") = f;
	i64 ret = 0x2000000 | n;
	unsigned char err;
	__asm__ volatile("pushq %[h]\n\tpushq %[g]\n\tpushq $0\n\tsyscall\n\tsetc %[err]\n\taddq $24, %%rsp"
	    : "+a"(ret), [err] "=q"(err), "+d"(c), "+D"(a), "+S"(b), "+r"(r10), "+r"(r8), "+r"(r9)
	    : [g] "r"(g), [h] "r"(h) : "rcx", "r11", "memory", "cc");
	return err ? -ret : ret;
}

/* the thread of the pool: it starts here (kernel: rdi pthread, rsi kport, rdx stack, rcx kevent list, r8 flags, r9 count) every time it leaves the park with work */
void wq_entry(void);
__asm__(".globl wq_entry\nwq_entry:\n\tandq $-16, %rsp\n\tcall wq_main\n\tud2\n");
void thread_start(void);
__asm__(".globl thread_start\nthread_start:\n\tud2\n");

__attribute__((used)) void wq_main(void) { }		/* (dsys8's file declares the entry of a pool thread; none is made here) */

#define	NOTE_WL_SYNC_WAIT	0x4u
#define	NOTE_WL_SYNC_WAKE	0x8u
#define	EV_DISABLE		0x0008
#define	IDENT			0x103ULL
#define	WL			0x7000ULL
#define	OTHER			0x7100ULL

static int
sync_change(u64 wl, unsigned fflags)
{
	struct kev k, e;

	zero(&k, sizeof(k)); zero(&e, sizeof(e));
	k.ident = IDENT; k.filter = EVFILT_WORKLOOP_D; k.flags = EV_ADD | EV_DISABLE; k.fflags = fflags; k.udata = wl;
	return (int)dsys8(SYS_kevent_id, (i64)wl, (i64)&k, 1, (i64)&e, 1, 0, 0, KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS);
}

/* a child waits on wl: 1 when the wait returned within half a second, 0 when it sleeps */
static int
wait_returns(u64 wl)
{
	i64 c = dsys(SYS_fork, 0, 0, 0, 0, 0, 0);
	int st = 0, w, done = 0;

	if (c == 0) { sync_change(wl, NOTE_WL_SYNC_WAIT); dsys(SYS_exit, 0, 0, 0, 0, 0, 0); }
	if (c < 0) { out("FAIL fork\n"); dsys(SYS_exit, 1, 0, 0, 0, 0, 0); }
	for (w = 0; w < 500 && !done; w += 10) {
		if (dsys(SYS_wait4, c, (i64)&st, 1 /* WNOHANG */, 0, 0, 0) == c) done = 1;
		else msleep(10);
	}
	if (!done) { dsys(SYS_kill, c, 9, 1, 0, 0, 0); dsys(SYS_wait4, c, (i64)&st, 0, 0, 0, 0); }
	return done;
}

static int
run(void)
{
	int fails = 0;
	i64 c;
	int st = 0, w;

	if (sync_change(WL, NOTE_WL_SYNC_WAKE) != 0) { out("FAIL the wake is refused\n"); return 1; }
	if (wait_returns(WL)) { out("FAIL another process: its wait took the wake of this one\n"); fails++; }
	else out("ok   another process with the same thread port name sleeps\n");
	/* the same process: a thread cannot be asked from outside whether it sleeps, so the waits run in this child after a fork of its own state */
	c = dsys(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (c == 0) {
		sync_change(WL, NOTE_WL_SYNC_WAKE);
		sync_change(OTHER, NOTE_WL_SYNC_WAIT);		/* sleeps (killed below); were the wake taken, it returns */
		dsys(SYS_exit, 1, 0, 0, 0, 0, 0);
	}
	for (w = 0; w < 500; w += 10) {
		if (dsys(SYS_wait4, c, (i64)&st, 1, 0, 0, 0) == c) break;
		msleep(10);
	}
	if (w < 500) { out("FAIL another workloop: its wait took the wake\n"); fails++; }
	else { dsys(SYS_kill, c, 9, 1, 0, 0, 0); dsys(SYS_wait4, c, (i64)&st, 0, 0, 0, 0); out("ok   another workloop of the same process sleeps\n"); }
	/* the wake of WL was kept for this process: the wait returns (a hang here is the failure that in_child reports) */
	if (sync_change(WL, NOTE_WL_SYNC_WAIT) != 0) { out("FAIL the wait after the wake is refused\n"); fails++; }
	else out("ok   the wait that follows its wake returns\n");
	return fails != 0;
}
#endif

/* runs a round in a child process (a hang or a crash is a failure of that round only) */
static int
in_child(int (*fn)(void), const char *name)
{
	i64 c = dsys(SYS_fork, 0, 0, 0, 0, 0, 0);
	int st = 0, done = 0, waited;

	if (c == 0) { int f = fn(); dsys(SYS_exit, f, 0, 0, 0, 0, 0); }
	if (c < 0) { out("FAIL fork\n"); return 1; }
	for (waited = 0; waited < 120000 && !done; waited += 10) {
		if (dsys(SYS_wait4, c, (i64)&st, 1 /* WNOHANG */, 0, 0, 0) == c) done = 1;
		else msleep(10);
	}
	if (!done) { dsys(SYS_kill, c, 9, 1, 0, 0, 0); msleep(200); out("FAIL "); out(name); out(": no end after 120 s\n"); return 1; }
	if ((st & 0x7f) != 0) { out("FAIL "); out(name); out(": the child died of signal "); num(st & 0x7f); out("\n"); return 1; }
	return ((st >> 8) & 0xff) != 0;
}

void cmain(void);
void
cmain(void)
{
	int fails = 0;

#if !defined(__x86_64__)
	out("skip wqsyncwake (x86-64 only)\n");
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
#else
	fails += in_child(run, "syncwake");
	dsys(SYS_exit, fails, 0, 0, 0, 0, 0);
#endif
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
