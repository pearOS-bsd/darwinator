/*
 * kqid: the kqueues behind workloops (kevent_id) and the threads that look for their events, with the raw Darwin calls only (no libSystem, no Apple file: it runs in CI; x86-64 only).
 *
 * libdispatch makes a kqueue per workloop (kevent_id with the address of the queue as the id) and aborts when kevent_id fails ("Unexpected error from kevent"; the Cocoa Finder
 * died of SIGILL that way once in 30 minutes of use, errno 24).  Three things were wrong, and one round tests each:
 *   many  : one process makes 1300 workloops.  The table of ids was shared by all processes and had 1024 slots, so with the daemons and the apps of a session together the
 *           table filled up and kevent_id failed with EMFILE (24).  The ids of a process are now its own, without a limit.
 *   race  : four threads of the pool make the same new workloop at the same moment, each with a knote of its own (the first use of an id made the kqueue after the table lock
 *           was dropped: both threads made one, the second entry replaced the first, and the knote of the first thread went into a kqueue that nobody knew any more: the source
 *           that it stood for never fired.  The listener of iconservicesagent that "stopped getting events" looks like this).  Afterwards every knote must be found in the
 *           workloop (EV_ENABLE of a knote that is not there gives ENOENT).
 *   poll  : 200 workloops, and an event on the last.  The threads of the pool that look for events saw 128 ids only, so the event of the 129th and later workloop of a process
 *           was never delivered (the Finder, NotificationCenter and ControlCenter all have more than that).
 * Prints "ok ..." for each round; the exit status is the number of failures.  The children of a round are ended after 30 s.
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
#define	SYS_kevent_id		375
#define	WQOPS_THREAD_RETURN	0x004
#define	WQOPS_QUEUE_REQTHREADS	0x020
#define	WQ_FLAG_THREAD_WORKLOOP	0x00400000

#define	EVFILT_USER_D		(-10)
#define	EV_ADD			0x0001
#define	EV_ENABLE		0x0004
#define	EV_DISABLE		0x0008
#define	EV_CLEAR		0x0020
#define	NOTE_TRIGGER		0x01000000u
#define	KEVENT_FLAG_IMMEDIATE	1
#define	KEVENT_FLAG_ERROR_EVENTS 2

struct kev {			/* kevent_qos_s */
	u64 ident; short filter; unsigned short flags; int qos; u64 udata; unsigned fflags, xflags; i64 data; u64 ext[4];
};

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
#endif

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

/* a change on a workloop; the result is what the call returned (the number of changes that failed, with the error events) or -errno */
static i64
chg(u64 wl, u64 ident, unsigned short flags, unsigned fflags, struct kev *res)
{
	struct kev k, e;

	zero(&k, sizeof(k)); zero(&e, sizeof(e));
	k.ident = ident; k.filter = EVFILT_USER_D; k.flags = flags; k.fflags = fflags;
#if !defined(__x86_64__)
	(void)wl; (void)ident; (void)flags; (void)fflags; (void)res; (void)k; (void)e;
	return -1;
#else
	i64 r = dsys8(SYS_kevent_id, (i64)wl, (i64)&k, 1, (i64)&e, 1, 0 /* no data buffer */, 0, KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS);
	if (res) *res = e;
	return r;
#endif
}

#if defined(__x86_64__)
/* the thread of the pool: it starts here (kernel: rdi pthread, rsi kport, rdx stack, rcx kevent list, r8 flags, r9 count) every time it leaves the park with work */
void wq_entry(void);
__asm__(".globl wq_entry\nwq_entry:\n\tandq $-16, %rsp\n\tcall wq_main\n\tud2\n");
void thread_start(void);
__asm__(".globl thread_start\nthread_start:\n\tud2\n");

#define	NT		4
#define	ROUNDS		300
static volatile int tickets, started, go, done, nfound_wl, mode;		/* mode 1: the threads of the pool are the workers of the race round */
static volatile u64 got_wl;

static void park(void) { for (;;) dsys(SYS_workq_kernreturn, WQOPS_THREAD_RETURN, 0, 0, 0, 0, 0); }
static void spin(void) { __asm__ volatile("pause" ::: "memory"); }

/* a worker of the "race" round: for each round, at the signal, makes its knote in the workloop of the round, then says that it is done */
static void
race_worker(int ti)
{
	int r;

	__sync_fetch_and_add(&started, 1);
	for (r = 0; r < ROUNDS; r++) {
		while (go != r + 1)
			spin();
		chg(0x5000 + (u64)r * 0x100, (u64)ti + 1, EV_ADD | EV_DISABLE, 0, 0);
		__sync_fetch_and_add(&done, 1);
	}
	park();
}

__attribute__((used)) void
wq_main(void *pth, int kport, void *stack, struct kev *list, int flags, int nkev)
{
	(void)pth; (void)kport; (void)stack;
	if ((flags & WQ_FLAG_THREAD_WORKLOOP) != 0 && nkev > 0 && list != 0) {		/* events of a workloop come to a thread of the pool: the id is 8 bytes before the list */
		got_wl = ((volatile u64 *)list)[-1];
		__sync_fetch_and_add(&nfound_wl, 1);
		park();
	}
	int t = __sync_fetch_and_add(&tickets, 1);
	if (mode == 1 && t < NT)
		race_worker(t);
	park();
}

static void
start_pool(int n)
{
	dsys(SYS_bsdthread_register, (i64)thread_start, (i64)wq_entry, 0x1000, 0, 0, 0);
	dsys(SYS_workq_open, 0, 0, 0, 0, 0, 0);
	dsys(SYS_workq_kernreturn, WQOPS_QUEUE_REQTHREADS, 0, n, 0x2000 /* a QoS: user initiated */, 0, 0);
}

static int
round_many(void)
{
	int i, fails = 0, first = 0;

	for (i = 0; i < 1300; i++) {
		i64 r = chg(0x1000 + (u64)i * 0x100, 1, EV_ADD | EV_DISABLE, 0, 0);

		if (r != 0) { if (!first) { first = i + 1; out("FAIL many: workloop number "); num(i); out(" gives "); num(r); out(" (EMFILE is -24)\n"); } fails++; }
	}
	if (!fails) out("ok   many: 1300 workloops in one process\n");
	return fails != 0;
}

static int
round_race(void)
{
	int r, i, fails = 0, waited;

	mode = 1;
	start_pool(NT);
	for (waited = 0; waited < 10000 && started < NT; waited += 10) msleep(10);
	if (started < NT) { out("FAIL race: only "); num(started); out(" worker threads came\n"); return 1; }
	for (r = 0; r < ROUNDS; r++) {
		done = 0;
		go = r + 1;
		for (waited = 0; waited < 10000 && done < NT; waited += 1) msleep(1);
		if (done < NT) { out("FAIL race: the workers did not finish round "); num(r); out("\n"); return 1; }
		for (i = 0; i < NT; i++) {
			struct kev e;
			i64 rv = chg(0x5000 + (u64)r * 0x100, (u64)i + 1, EV_ENABLE, 0, &e);

			if (rv != 0) {
				if (fails < 3) { out("FAIL race: round "); num(r); out(", the knote of thread "); num(i); out(" is not in the workloop (kevent_id gives "); num(rv); out(", error "); num(e.data); out(")\n"); }
				fails++;
			}
		}
	}
	if (!fails) { out("ok   race: "); num(ROUNDS); out(" workloops each made by "); num(NT); out(" threads at once, every knote found\n"); }
	return fails != 0;
}

static int
round_poll(void)
{
	int i, waited;
	u64 last = 0x9000 + 199 * 0x100;

	start_pool(2);
	msleep(200);
	for (i = 0; i < 200; i++)
		if (chg(0x9000 + (u64)i * 0x100, 1, EV_ADD | EV_CLEAR, 0, 0) != 0) { out("FAIL poll: could not make workloop "); num(i); out("\n"); return 1; }
	chg(0x9000, 1, 0, NOTE_TRIGGER, 0);		/* an event on the first (control); the trigger is a change with no EV_ADD, as libdispatch makes it (FreeBSD does not trigger with EV_ADD on a knote that exists) */
	for (waited = 0; waited < 5000 && nfound_wl == 0; waited += 10) msleep(10);
	if (nfound_wl == 0 || got_wl != 0x9000) { out("FAIL poll: the event of the first workloop was not delivered (test setup)\n"); return 1; }
	chg(last, 1, 0, NOTE_TRIGGER, 0);		/* an event on the 200th */
	for (waited = 0; waited < 5000 && got_wl != last; waited += 10) msleep(10);
	if (got_wl != last) { out("FAIL poll: the event of the 200th workloop was never delivered to a thread of the pool\n"); return 1; }
	out("ok   poll: the event of the 200th workloop reached a thread of the pool\n");
	return 0;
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
	for (waited = 0; waited < 30000 && !done; waited += 10) {
		if (dsys(SYS_wait4, c, (i64)&st, 1 /* WNOHANG */, 0, 0, 0) == c) done = 1;
		else msleep(10);
	}
	if (!done) { dsys(SYS_kill, c, 9, 1, 0, 0, 0); msleep(200); out("FAIL "); out(name); out(": no end after 30 s\n"); return 1; }
	if ((st & 0x7f) != 0) { out("FAIL "); out(name); out(": the child died of signal "); num(st & 0x7f); out("\n"); return 1; }
	return ((st >> 8) & 0xff) != 0;
}

void cmain(void);
void
cmain(void)
{
	int fails = 0;

#if !defined(__x86_64__)
	out("skip kqid (x86-64 only)\n");
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
#else
	fails += in_child(round_many, "many");
	fails += in_child(round_race, "race");
	fails += in_child(round_poll, "poll");
	dsys(SYS_exit, fails, 0, 0, 0, 0, 0);
#endif
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
