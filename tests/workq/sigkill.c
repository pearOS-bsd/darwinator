/* sigkill: a process whose threads of the workqueue pool are parked is ended by SIGKILL.  Its main thread has gone (libdispatch's dispatch_main() ends it with pthread_exit), so the
 * oldest thread that is left, which FreeBSD chooses for a signal sent from outside, is a parked thread of the pool.  A parked thread that took SIGKILL went round its loop for ever
 * (tsleep gave ERESTART at once, it never returned to user space where the signal ends the process): every Mach daemon that was killed that way stayed at 50 to 100 % CPU in
 * darwin_workq_kernreturn and could not be killed again.  Prints "sigkill: ok".
 *
 * Built on FreeBSD without any Apple header (clang -fblocks, ld64.lld), run by the real dyld:  sh build.sh OUTDIR ; OUTDIR/sigkill
 * If the fix is missing the test prints FAIL and the child stays at 100 % CPU until the next boot (nothing can end it). */
typedef unsigned long u64;
typedef void *dq;
extern dq dispatch_get_global_queue(long ident, unsigned long flags);
extern void *dispatch_group_create(void);
extern void dispatch_group_async(void *g, dq q, void (^blk)(void));
extern long dispatch_group_wait(void *g, u64 t);
extern u64 dispatch_time(u64 when, long delta);
extern long write(int fd, const void *buf, unsigned long n);
extern int fork(void);
extern int kill(int pid, int sig);
extern int waitpid(int pid, int *status, int options);
extern int usleep(unsigned usec);
extern void pthread_exit(void *value) __attribute__((noreturn));
extern void _exit(int status) __attribute__((noreturn));

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
static void outnum(long v) { char b[24]; int i = 23; b[i] = 0; if (v == 0) b[--i] = '0'; while (v > 0) { b[--i] = '0' + v % 10; v /= 10; } out(b + i); }

#define	ROUNDS	6

int
main(void)
{
	int r, fails = 0;

	for (r = 0; r < ROUNDS; r++) {
		int c = fork(), status = 0, done = 0, waited;

		if (c == 0) {
			dq g = dispatch_get_global_queue(0, 0);
			void *grp = dispatch_group_create();
			int i;

			for (i = 0; i < 8 + r; i++)
				dispatch_group_async(grp, g, ^{ usleep(1000); });
			dispatch_group_wait(grp, dispatch_time(0, 5000000000L));
			usleep(200000);				/* the threads park */
			pthread_exit(0);			/* the main thread goes, as in dispatch_main() */
		}
		if (c < 0) { out("FAIL fork\n"); return 1; }
		usleep(500000);
		if (r & 1) { kill(c, 17 /* SIGSTOP */); usleep(50000); }	/* odd rounds: the process is stopped first (its parked threads are suspended), then killed */
		kill(c, 9);
		for (waited = 0; waited < 5000 && !done; waited += 10) {	/* up to 5 s */
			if (waitpid(c, &status, 1 /* WNOHANG */) == c) done = 1;
			else usleep(10000);
		}
		if (!done) {
			out("FAIL round "); outnum(r); out(": the child is still there 5 s after SIGKILL (pid "); outnum(c); out("): a parked thread spins in the kernel\n");
			fails++;
		} else if ((status & 0x7f) != 9) {
			out("FAIL round "); outnum(r); out(": the child ended with status "); outnum(status); out(", not by SIGKILL\n");
			fails++;
		}
	}
	if (fails == 0) { out("sigkill: ok ("); outnum(ROUNDS); out(" processes ended by SIGKILL with parked threads)\n"); return 0; }
	return 1;
}
