/*
 * wqreq: the thread requests of workloops (EVFILT_WORKLOOP with NOTE_WL_THREAD_REQUEST, as libdispatch asks for a thread to run a serial queue) are never lost, with the raw Darwin
 * calls only (no libSystem, no Apple file: it runs in CI; x86-64 only).
 *
 * libdispatch asks for a thread each time that a queue gets work, and asks again (the same workloop, a new expected queue state in ext[1..3]) when the state of the queue has
 * changed since.  A thread of the pool that finds the request judges it against the state of the queue (XNU checks it when the request is made; here it is checked again when a
 * thread takes it, because libdispatch aborts with "Invalid wlh state" when it gets a queue that is no longer enqueued) and the lock is not held for that read.  The thread used
 * to drop the request it had judged: when libdispatch had updated the request in that time, the NEW request, whose state matched, was dropped, and the workloop never got a thread.
 * The connection of an XPC client is such a workloop: its first message was never sent, the client waited for ever in mach_msg, and the server logged nothing (Apple's mdfind
 * lost about 6 of 100 connections even to a 30-line echo server).
 *
 * Each round makes a new workloop, with its queue state in memory: the main thread asks for a thread with the state S1, waits a time that is a little longer each round (so that
 * the moment of the update meets every phase of the pool threads that the first request wakes), then sets the state S2 and asks again (an update: the request now expects S2).
 * A thread of the pool must come for the workloop in every round.  Prints "ok ..." and the exit status is the number of failures (x86-64: 2000 rounds, a few seconds).
 * The window in which the update must come (a thread of the pool between the request and its look at the queue) is a few hundred nanoseconds wide, so tests/run.sh sets
 * kern.darwinator.wq_judge_delay_us=300 for the run: the thread then waits 300 us there and every round has the update inside the window (without it a lost request shows in
 * about one run of three).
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

#define	ROUNDS			2000
#define	MASK			0xff00ULL		/* the bits of the queue state that the request is about */
#define	S1			0x0100ULL
#define	S2			0x0200ULL
#define	WLBASE			0x7000ULL
#define	WLSTEP			0x100ULL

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

static volatile u64 state;			/* the "dq_state" of the workloop of the round */
static volatile int served[ROUNDS];		/* a thread of the pool came for the workloop of this round */

__attribute__((used)) void
wq_main(void *pth, int kport, void *stack, struct kev *list, int flags, int nkev)
{
	(void)pth; (void)kport; (void)stack;
	if ((flags & WQ_FLAG_THREAD_WORKLOOP) != 0 && nkev > 0 && list != 0) {		/* the id of the workloop is 8 bytes before the list */
		u64 id = ((volatile u64 *)list)[-1];

		if (id >= WLBASE && (id - WLBASE) % WLSTEP == 0 && (id - WLBASE) / WLSTEP < ROUNDS)
			served[(id - WLBASE) / WLSTEP] = 1;
	}
	for (;;)
		dsys(SYS_workq_kernreturn, WQOPS_THREAD_RETURN, 0, 0, 0, 0, 0);
}

/* a thread request of the workloop: it expects the state "want" in the bits of MASK of the memory at &state */
static i64
request(u64 wl, u64 want)
{
	struct kev k, e;

	zero(&k, sizeof(k)); zero(&e, sizeof(e));
	k.ident = wl; k.filter = EVFILT_WORKLOOP_D; k.flags = EV_ADD | EV_ENABLE; k.fflags = NOTE_WL_THREAD_REQUEST; k.udata = wl;
	k.qos = 0x2000;
	k.ext[1] = (u64)&state; k.ext[2] = MASK; k.ext[3] = want;
	return dsys8(SYS_kevent_id, (i64)wl, (i64)&k, 1, (i64)&e, 1, 0, 0, KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS);
}

static inline u64 tsc(void) { unsigned lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); return ((u64)hi << 32) | lo; }

static int
round_update(void)
{
	int r, fails = 0, w;

	dsys(SYS_bsdthread_register, (i64)thread_start, (i64)wq_entry, 0x1000, 0, 0, 0);
	dsys(SYS_workq_open, 0, 0, 0, 0, 0, 0);
	dsys(SYS_workq_kernreturn, WQOPS_QUEUE_REQTHREADS, 0, 4, 0x2000 /* a QoS: user initiated */, 0, 0);
	msleep(300);						/* the threads start and park */
	for (r = 0; r < ROUNDS; r++) {
		u64 wl = WLBASE + (u64)r * WLSTEP, t0, wait = (u64)(r % 100) * 3000;	/* the time between the request and its update: 0 to 300000 cycles (about 100 us) */
		i64 rv;

		state = S1;
		if ((rv = request(wl, S1)) != 0) { out("FAIL update: the request is refused ("); num(rv); out(")\n"); return 1; }
		for (t0 = tsc(); tsc() - t0 < wait; )
			__asm__ volatile("pause" ::: "memory");
		state = S2;						/* the queue changed since the first request ... */
		if ((rv = request(wl, S2)) != 0) { out("FAIL update: the update is refused ("); num(rv); out(")\n"); return 1; }		/* ... and libdispatch asks again for the new state */
		for (w = 0; w < 200000 && !served[r]; w++)		/* a short spin ... */
			__asm__ volatile("pause" ::: "memory");
		for (w = 0; w < 500 && !served[r]; w++)		/* ... then 1 ms steps: up to 0.5 s */
			msleep(1);
		if (!served[r]) {
			if (fails < 5) { out("FAIL update: round "); num(r); out(": no thread of the pool came for the workloop that was asked for (the request was dropped)\n"); }
			fails++;
			if (fails >= 10) break;
		}
	}
	if (!fails) { out("ok   update: "); num(ROUNDS); out(" thread requests updated at every phase, a thread came for each\n"); }
	else { out("FAIL update: "); num(fails); out(" lost request(s)\n"); }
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
	out("skip wqreq (x86-64 only)\n");
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
#else
	fails += in_child(round_update, "update");
	dsys(SYS_exit, fails, 0, 0, 0, 0, 0);
#endif
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
