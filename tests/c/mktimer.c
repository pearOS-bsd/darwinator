/* mktimer: a timer port (mk_timer_create) holds at most ONE expiry message, as XNU's (mk_timer_expire sends the timer's one preallocated message, which can go out again only after the program
 * received it).  CFRunLoop arms its timer port on every pass; the kernel queued a message for every expiry, a run loop that arms more often than it receives (the Dock: three 60 Hz timers on a
 * main thread that waits for the compositor) had 880 messages queued after 10 s, and since a receive on a port set serves the oldest message first, every other source of the loop (the event
 * tap data of the Dock, the notifications) waited behind them: clicks came 5 to 13 s late (e2e s13: "dock: mouse up (state 0, tile (null))" without a press).
 * Round 1: a timer is armed 40 times in the past with a pause after each; one message is queued, not 40.
 * Round 2: after receiving it the timer can fire again (one more message).
 * Round 3: a timer and a plain port are members of a set; the timer fires 30 times, then a message is sent to the plain port: it is the second message the set serves (the timer's one first).
 * Build: as mqfull.c (the stub has mk_timer_create, mk_timer_arm, mach_absolute_time). */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_insert_member(u32 task, u32 name, u32 pset);
extern int mach_port_destroy(u32 task, u32 name);
extern int mach_msg(void *msg, u32 option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern u32 mk_timer_create(void);
extern int mk_timer_arm(u32 port, u64 expire_time);
extern u64 mach_absolute_time(void);
extern int usleep(unsigned int us);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

#define OPT_SEND	1u
#define OPT_RCV		2u
#define OPT_RCV_TIMEOUT	0x100u

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
struct msg { u32 bits, size, remote, local, voucher, id; u32 seq, pad[16]; };

static int recv_from(u32 name, struct msg *m, u32 ms) { return mach_msg(m, OPT_RCV | OPT_RCV_TIMEOUT, 0, sizeof *m, name, ms, 0); }
static int count(u32 name) { struct msg m; int n = 0; while (recv_from(name, &m, 20) == 0) n++; return n; }
static void send_to(u32 p, u32 seq)
{
	struct msg m; int i;

	for (i = 0; i < (int)(sizeof m / 4); i++) ((u32 *)&m)[i] = 0;
	m.bits = 19; m.size = 28; m.remote = p; m.id = 0x5453; m.seq = seq;
	mach_msg(&m, OPT_SEND, 28, 0, 0, 0, 0);
}

int main(void)
{
	u32 t = mk_timer_create(), a, set, i;
	int fails = 0, n;
	struct msg m;

	if (!t) { out("FAIL setup: mk_timer_create\n"); return 1; }
	for (i = 0; i < 40; i++) { mk_timer_arm(t, 1); usleep(3000); }
	n = count(t);
	if (n == 1) out("ok 1: 40 expiries queue one message\n"); else { out("FAIL 1: more or fewer than one message queued\n"); fails++; }
	mk_timer_arm(t, 1); usleep(20000);
	n = count(t);
	if (n == 1) out("ok 2: armed again after the receive, one more message\n"); else { out("FAIL 2: no message after a new arm\n"); fails++; }
	if (mach_port_allocate(mach_task_self_, 1, &a) || mach_port_insert_right(mach_task_self_, a, a, 20) || mach_port_allocate(mach_task_self_, 3, &set)
	    || mach_port_insert_member(mach_task_self_, t, set) || mach_port_insert_member(mach_task_self_, a, set)) { out("FAIL setup 3\n"); return fails + 1; }
	for (i = 0; i < 30; i++) { mk_timer_arm(t, 1); usleep(3000); }
	send_to(a, 77);
	if (recv_from(set, &m, 500) != 0 || m.size != 48) { out("FAIL 3: first message of the set is not the timer's\n"); fails++; }
	else if (recv_from(set, &m, 500) == 0 && m.id == 0x5453 && m.seq == 77) out("ok 3: the message of the plain port is served right after the one expiry message\n");
	else { out("FAIL 3: the plain port's message did not come second\n"); fails++; }
	return fails;
}
