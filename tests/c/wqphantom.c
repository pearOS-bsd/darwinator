/*
 * wqphantom: a thread of the workqueue pool reaches the entry of the pool (libpthread's start_wqthread) only for a request (here: REQTHREADS), and the first entry of a thread is
 * without WQ_FLAG_THREAD_REUSE (the raw Darwin calls of libpthread, no libSystem, no Apple file: it runs in CI; x86-64 only).
 *
 * libdispatch counts the requests of each global queue that have no thread yet (dgq_pending) and every plain entry takes one off.  darwinator made a spare thread when no parked
 * one was left and let it run to the entry with nothing behind it: the count of the default queue went below zero, later requests were never made, and a timer source on that
 * queue waited for ever (CFRunLoopRunInMode did not come back at its time-out, in every program).  XNU starts idle threads parked (workq_add_new_idle_thread).
 *
 * Rounds of 1 to 6 requests of random QoS, with and without the overcommit flag; the threads stay busy for a random time, so that the pool often has no parked thread left and
 * makes spares.  Each kind of request must get exactly as many entries as it asked for.  Prints "ok ..." and the exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_select	93
#define	SYS_bsdthread_register	366
#define	SYS_workq_open		367
#define	SYS_workq_kernreturn	368
#define	WQOPS_THREAD_RETURN	0x004
#define	WQOPS_QUEUE_REQTHREADS	0x020
#define	WQ_FLAG_THREAD_OVERCOMMIT 0x00010000
#define	WQ_FLAG_THREAD_REUSE	0x00020000
#define	WQ_FLAG_THREAD_KEVENT	0x00080000
#define	ROUNDS			600
#define	KINDS			6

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
void wq_entry(void);
__asm__(".globl wq_entry\nwq_entry:\n\tandq $-16, %rsp\n\tcall wq_main\n\tud2\n");
void thread_start(void);
__asm__(".globl thread_start\nthread_start:\n\tud2\n");

static const int tier[KINDS] = { 3, 5, 6, 3, 5, 6 };			/* the QoS of each kind of request; the second half is overcommit */
static volatile int got[KINDS], total, odd, firsts, badfirst;
static void *volatile seen[64];
static volatile unsigned rnd = 12345;

static unsigned random_(void) { unsigned r = __atomic_load_n(&rnd, 0) * 1103515245u + 12345u; __atomic_store_n(&rnd, r, 0); return r >> 16; }

__attribute__((used)) void
wq_main(void *pth, int kport, void *stack, void *list, int flags, int nkev)
{
	int i, k, known = 0;

	(void)kport; (void)stack; (void)list; (void)nkev;
	for (i = 0; i < 64; i++) {
		void *s = __atomic_load_n(&seen[i], 5);
		if (s == pth) { known = 1; break; }
		if (s == 0) {
			void *none = 0;
			if (__atomic_compare_exchange_n(&seen[i], &none, pth, 0, 5, 5)) break;
		}
	}
	if (known != ((flags & WQ_FLAG_THREAD_REUSE) != 0))		/* new thread with the flag, or a known one without */
		__atomic_add_fetch(&badfirst, 1, 5);
	if (!known)
		__atomic_add_fetch(&firsts, 1, 5);
	if ((flags & WQ_FLAG_THREAD_KEVENT) == 0) {			/* a plain entry: libdispatch counts it against a request */
		for (k = 0; k < KINDS; k++)
			if ((flags & 0xf) == tier[k] && ((flags & WQ_FLAG_THREAD_OVERCOMMIT) != 0) == (k >= 3))
				break;
		if (k < KINDS) __atomic_add_fetch(&got[k], 1, 5);
		else __atomic_add_fetch(&odd, 1, 5);
		__atomic_add_fetch(&total, 1, 5);
		i = random_() % 4;					/* busy: 0 to 3 ms */
		if (i) msleep(i);
	}
	for (;;)
		dsys(SYS_workq_kernreturn, WQOPS_THREAD_RETURN, 0, 0, 0, 0, 0);
}
#endif

void cmain(void);
void
cmain(void)
{
#if !defined(__x86_64__)
	out("skip wqphantom (x86-64 only)\n");
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
#else
	int asked[KINDS] = { 0 }, all = 0, r, k, w, fails = 0;

	dsys(SYS_bsdthread_register, (i64)thread_start, (i64)wq_entry, 0x1000, 0, 0, 0);
	dsys(SYS_workq_open, 0, 0, 0, 0, 0, 0);
	for (r = 0; r < ROUNDS; r++) {
		int n = 1 + (int)(random_() % 6);

		while (n--) {
			unsigned pri;

			k = (int)(random_() % KINDS);
			pri = (1u << (8 + tier[k] - 1)) | (k >= 3 ? 0x80000000u : 0);
			asked[k]++; all++;
			dsys(SYS_workq_kernreturn, WQOPS_QUEUE_REQTHREADS, 0, 1, pri, 0, 0);
		}
		for (w = 0; w < 2000 && __atomic_load_n(&total, 5) < all; w++)
			msleep(1);
		if (__atomic_load_n(&total, 5) < all) { out("FAIL round "); num(r); out(": a request got no thread\n"); fails++; break; }
	}
	msleep(500);							/* entries that nothing asked for have come by now */
	for (k = 0; k < KINDS; k++)
		if (got[k] != asked[k]) {
			out("FAIL kind "); num(k); out(": asked for "); num(asked[k]); out(" threads, entries "); num(got[k]); out("\n"); fails++;
		}
	if (odd) { out("FAIL "); num(odd); out(" entries of a QoS that nobody asked for\n"); fails++; }
	if (badfirst) { out("FAIL "); num(badfirst); out(" entries with a wrong WQ_FLAG_THREAD_REUSE\n"); fails++; }
	if (!fails) { out("ok   "); num(all); out(" requests, as many entries of each kind, "); num(firsts); out(" threads\n"); }
	dsys(SYS_exit, fails, 0, 0, 0, 0, 0);
#endif
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
