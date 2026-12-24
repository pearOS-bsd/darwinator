/*
 * wqestale: a thread request of a workloop that is taken back too late gets ESTALE as XNU gives it, with the raw Darwin calls only (x86-64 only).
 *
 * libdispatch takes its thread request back (EV_DELETE, without NOTE_WL_IGNORE_ESTALE) when it has drained a queue.  When the queue has got work again in that time, XNU answers
 * ESTALE and libdispatch drains it (_dispatch_kevent_workloop_drain_error): the answer must be the change as it was given (NOTE_WL_THREAD_REQUEST in fflags, the address and the
 * mask in ext[1] and ext[2]; without them libdispatch stops the program: "Unexpected error from kevent") with the state of now in ext[3].  Two ways to make the change:
 *  1. kevent_id: the error is in the event list of the call.
 *  2. with the return of the workloop's thread (WQOPS_THREAD_WORKLOOP_RETURN, libdispatch's deferred changes): XNU starts the SAME thread again with the error events
 *     (workq_handle_stack_events) instead of parking it.  darwinator dropped the error.
 * A take-back that is in time is answered with nothing and the thread parks.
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

static volatile u64 state;			/* the "dq_state" of the workloop */
static struct kev chg;				/* the deferred change of the thread */
static volatile int step;			/* 1: served, 2: came back with the error, 3: came back after a take-back that was in time */
static volatile int fails;
static volatile int kport1;

static void fail(const char *s) { out("FAIL "); out(s); out("\n"); fails++; }

static void
fill(struct kev *k, u64 wl, unsigned short flags, u64 want)
{
	zero(k, sizeof(*k));
	k->ident = wl; k->filter = EVFILT_WORKLOOP_D; k->flags = flags; k->fflags = NOTE_WL_THREAD_REQUEST; k->udata = wl;
	k->qos = 0x2000;
	k->ext[1] = (u64)&state; k->ext[2] = MASK; k->ext[3] = want;
}

static void
check_estale(const struct kev *e, u64 wl)
{
	if (e->ident != wl) fail("ident of the error");
	if (e->filter != EVFILT_WORKLOOP_D) fail("filter of the error");
	if ((e->flags & (EV_ERROR | EV_DELETE)) != (EV_ERROR | EV_DELETE)) fail("flags of the error: EV_ERROR with the flags of the change");
	if (e->data != ESTALE_D) { out("FAIL data "); num(e->data); out("\n"); fails++; }
	if ((e->fflags & NOTE_WL_THREAD_REQUEST) == 0) fail("fflags of the error: NOTE_WL_THREAD_REQUEST is lost");
	if (e->udata != wl) fail("udata of the error");
	if (e->ext[1] != (u64)&state) fail("ext[1] of the error: the address is lost");
	if (e->ext[2] != MASK) fail("ext[2] of the error: the mask is lost");
	if (e->ext[3] != S2) fail("ext[3] of the error: the state of now is not there");
}

__attribute__((used)) void
wq_main(void *pth, int kport, void *stack, struct kev *list, int flags, int nkev)
{
	(void)pth; (void)stack;
	if ((flags & WQ_FLAG_THREAD_WORKLOOP) != 0 && nkev > 0 && list != 0 && ((volatile u64 *)list)[-1] == WL2) {
		if (step == 0) {
			kport1 = kport;
			step = 1;
			state = S2;				/* the queue got work again ... */
			fill(&chg, WL2, EV_DELETE | EV_ENABLE, S1);	/* ... and this take-back is stale */
			dsys(SYS_workq_kernreturn, WQOPS_THREAD_WORKLOOP_RETURN, (i64)&chg, 1, 0, 0, 0);
		} else if (step == 1) {
			if (kport != kport1) fail("the error came to another thread");
			if (nkev != 1) { out("FAIL events: "); num(nkev); out("\n"); fails++; }
			check_estale(&list[0], WL2);
			step = 2;
			fill(&chg, WL2, EV_DELETE | EV_ENABLE, S2);	/* in time */
			dsys(SYS_workq_kernreturn, WQOPS_THREAD_WORKLOOP_RETURN, (i64)&chg, 1, 0, 0, 0);
		} else
			step = 3;
	}
	for (;;)
		dsys(SYS_workq_kernreturn, WQOPS_THREAD_RETURN, 0, 0, 0, 0, 0);
}

static i64
change(u64 wl, unsigned short flags, u64 want, struct kev *e)
{
	struct kev k;

	fill(&k, wl, flags, want); zero(e, sizeof(*e));
	return dsys8(SYS_kevent_id, (i64)wl, (i64)&k, 1, (i64)e, 1, 0, 0, KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS);
}

static int
run(void)
{
	struct kev e;
	i64 rv;
	int w;

	dsys(SYS_bsdthread_register, (i64)thread_start, (i64)wq_entry, 0x1000, 0, 0, 0);
	dsys(SYS_workq_open, 0, 0, 0, 0, 0, 0);
	dsys(SYS_workq_kernreturn, WQOPS_QUEUE_REQTHREADS, 0, 4, 0x2000, 0, 0);
	msleep(300);
	/* 1: the take-back with kevent_id */
	state = S2;
	rv = change(WL1, EV_DELETE | EV_ENABLE, S1, &e);
	if (rv != 1) { out("FAIL kevent_id: "); num(rv); out(" events\n"); fails++; }
	else check_estale(&e, WL1);
	if (!fails) out("ok   kevent_id: ESTALE with the change and the state\n");
	/* 2: with the return of the thread */
	state = S1;
	if ((rv = change(WL2, EV_ADD | EV_ENABLE, S1, &e)) != 0) { out("FAIL the request is refused ("); num(rv); out(")\n"); return 1; }
	for (w = 0; w < 2000 && step < 2; w++)
		msleep(1);
	if (step == 0) fail("no thread came for the request");
	else if (step == 1) fail("the thread did not come back with the error (ESTALE dropped)");
	msleep(200);
	if (step == 3) fail("a take-back in time brought the thread back");
	if (!fails) out("ok   thread return: ESTALE comes back to the same thread; a take-back in time parks it\n");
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
	out("skip wqestale (x86-64 only)\n");
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
#else
	fails += in_child(run, "estale");
	dsys(SYS_exit, fails, 0, 0, 0, 0, 0);
#endif
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
