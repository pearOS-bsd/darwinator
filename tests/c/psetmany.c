/* psetmany: one port is a member of several port sets (CFRunLoop puts the source of a CFMachPort in the set of every mode of kCFRunLoopCommonModes: the default mode, the event tracking
 * mode, the modal panel mode, the modes of AppKit and of the programs).  A port could be in 4 sets only (set + xset[3]): mach_port_insert_member into a fifth answered KERN_SUCCESS and did
 * nothing, so a message for that port was never seen by a thread that received on the fifth set.  The Dock's event tap (a CFMachPort in the common modes) got its events seconds late, when
 * the run loop happened to run in a mode whose set had the port (e2e s13: "dock: mouse up (state 0, tile (null))" without a press, 4 to 60 s late).
 * Round 1: a port is put into 8 sets; a message to it is received from each of the 8 sets (one at a time).
 * Round 2: a thread sleeps in a receive on the 8th set, the main thread sends: the sleeper wakes.
 * Build: as mqfull.c, with -L<dir of the tbd, tests/c/mqfull-tbd> (the stub has mach_port_insert_member). */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_insert_member(u32 task, u32 name, u32 pset);
extern int mach_port_destroy(u32 task, u32 name);
extern int mach_msg(void *msg, u32 option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern int pthread_create(void *thr, const void *attr, void *(*fn)(void *), void *arg);
extern int usleep(unsigned int us);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

#define OPT_SEND	1u
#define OPT_RCV		2u
#define OPT_RCV_TIMEOUT	0x100u
#define NSETS		8

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
static void num(u32 v) { char b[12]; int i = 11; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }
struct msg { u32 bits, size, remote, local, voucher, id; u32 seq, pad[8]; };

static u32 port, sets[NSETS];
static volatile int woke;

static int send_to(u32 p, u32 seq)
{
	struct msg m;
	int i;

	for (i = 0; i < (int)(sizeof m / 4); i++) ((u32 *)&m)[i] = 0;
	m.bits = 19; m.size = 28; m.remote = p; m.id = 0x5053; m.seq = seq;
	return mach_msg(&m, OPT_SEND, 28, 0, 0, 0, 0);
}

static int recv_set(u32 set, u32 *seq, u32 ms)
{
	struct msg m;
	int kr = mach_msg(&m, OPT_RCV | OPT_RCV_TIMEOUT, 0, sizeof m, set, ms, 0);

	if (kr == 0) *seq = m.seq;
	return kr;
}

static void *sleeper(void *arg)
{
	u32 seq;

	(void)arg;
	if (recv_set(sets[NSETS - 1], &seq, 3000) == 0 && seq == 99) woke = 1; else woke = -1;
	return 0;
}

int main(void)
{
	u32 i, seq;
	int fails = 0, bad = 0;
	u64 th[8];

	if (mach_port_allocate(mach_task_self_, 1, &port) || mach_port_insert_right(mach_task_self_, port, port, 20)) { out("FAIL setup\n"); return 1; }
	for (i = 0; i < NSETS; i++)
		if (mach_port_allocate(mach_task_self_, 3, &sets[i]) || mach_port_insert_member(mach_task_self_, port, sets[i])) { out("FAIL setup: set "); num(i); out("\n"); return 1; }
	for (i = 0; i < NSETS; i++) {
		send_to(port, 10 + i);
		if (recv_set(sets[i], &seq, 500) != 0 || seq != 10 + i) { out("FAIL 1: no message from set "); num(i); out("\n"); bad++; recv_set(sets[0], &seq, 100); }
	}
	if (bad) fails++; else out("ok 1: a message to a port in 8 sets is received from each of them\n");
	if (pthread_create(th, 0, sleeper, 0) != 0) { out("FAIL 2: thread\n"); return fails + 1; }
	usleep(300000);
	send_to(port, 99);
	for (i = 0; i < 40 && !woke; i++) usleep(50000);
	if (woke == 1) out("ok 2: a receiver asleep on the 8th set wakes for a message\n"); else { out("FAIL 2: the sleeper on the 8th set did not wake\n"); fails++; }
	return fails;
}
