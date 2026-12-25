/* earlytimer: a deadline in mach_absolute_time is never reported reached before the program's own clock reaches it.  The kernel measured deadlines with nanouptime while libSystem reads
 * the TSC through the comm page; after hours of uptime the two were 634 us apart, a timer fired early, and CoreFoundation's run loop, which sleeps for ever when the message of its timeout
 * timer comes before the deadline, never returned from CFRunLoopRunInMode.  Shows the fault only on a machine that has been up for some hours.
 * 1: mk_timer, 2: mach_wait_until.  Build: as mqfull.c (the stub has mk_timer_create, mk_timer_arm, mach_absolute_time, mach_wait_until). */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_msg(void *msg, u32 option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern u32 mk_timer_create(void);
extern int mk_timer_arm(u32 port, u64 expire_time);
extern u64 mach_absolute_time(void);
extern int mach_wait_until(u64 deadline);
extern long write(int fd, const void *buf, unsigned long n);

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }

int main(void)
{
	static u32 m[32];
	u32 t = mk_timer_create(), i, early1 = 0, early2 = 0;
	u64 d;

	if (!t) { out("FAIL setup: mk_timer_create\n"); return 1; }
	for (i = 0; i < 50; i++) {
		d = mach_absolute_time() + 5000000 + i * 13777;
		mk_timer_arm(t, d);
		if (mach_msg(m, 2 /* MACH_RCV_MSG */, 0, sizeof m, t, 0, 0) != 0) { out("FAIL setup: receive\n"); return 1; }
		early1 += mach_absolute_time() < d;
		d = mach_absolute_time() + 5000000 + i * 13777;
		mach_wait_until(d);
		early2 += mach_absolute_time() < d;
	}
	out(early1 ? "FAIL 1: mk_timer fired before its deadline\n" : "ok 1: mk_timer never early\n");
	out(early2 ? "FAIL 2: mach_wait_until returned before its deadline\n" : "ok 2: mach_wait_until never early\n");
	return early1 != 0 || early2 != 0;
}
