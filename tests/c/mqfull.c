/* mqfull: a send to a port whose queue is full waits for room, as XNU's ipc_mqueue_send does.  The kernel used to drop the message and return MACH_SEND_NO_BUFFER, which
 * no caller expects: with a slow carender-stub the commits of Finder and Notification Center (CoreAnimation, message 0x9c42) and the SkyLight transactions (0x76dd) were thrown away
 * (the layers of new windows lost their positions, a dismissed gallery stayed on the screen, a dragged widget did not follow).
 * Rounds (each prints "ok ..." or "FAIL ..."; the exit status is the number of failures):
 *   1  MACH_SEND_TIMEOUT with timeout 0 to a full queue (64 messages) returns MACH_SEND_TIMED_OUT at once, a timeout of 100 ms returns it after waiting, nothing is lost or delivered twice
 *   2  a plain send to the full queue blocks until the receiver takes a message (a thread sends 80 messages, the main thread receives them 300 ms later: all 80 arrive in order)
 * Build (libSystem.tbd = tests/c/mqfull-tbd/libSystem.tbd, the stub of carender-stub plus pthread_create and usleep):
 *   cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c mqfull.c -o mqfull.o &&
 *   ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o mqfull mqfull.o -L<dir of the tbd, tests/c/mqfull-tbd> -lSystem  (ld64.lld: /usr/local/llvm21/bin on the build VM) */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_destroy(u32 task, u32 name);
extern int mach_msg(void *msg, u32 option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern int pthread_create(void *thr, const void *attr, void *(*fn)(void *), void *arg);
extern int usleep(unsigned int us);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

#define SEND_TIMED_OUT	0x10000004u
#define OPT_SEND	1u
#define OPT_RCV		2u
#define OPT_SEND_TIMEOUT 0x10u
#define OPT_RCV_TIMEOUT	0x100u
#define QLIMIT		64

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
static void num(u64 v) { char b[24]; int i = 23; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }

struct msg { u32 bits, size, remote, local, voucher, id; u32 seq, pad[8]; };	/* header + room for the trailer */

static u32 port;
static volatile int sent, blocked_done;

static int send_one(u32 seq, u32 opt, u32 timeout)
{
	struct msg m;
	int i;

	for (i = 0; i < (int)(sizeof m / 4); i++) ((u32 *)&m)[i] = 0;
	m.bits = 19; m.size = 28; m.remote = port; m.id = 0x4d51; m.seq = seq;		/* 19: MACH_MSG_TYPE_COPY_SEND */
	return mach_msg(&m, opt, 28, 0, 0, timeout, 0);
}

static int recv_one(u32 *seq, u32 timeout_ms)
{
	struct msg m;
	int kr = mach_msg(&m, OPT_RCV | OPT_RCV_TIMEOUT, 0, sizeof m, port, timeout_ms, 0);

	if (kr == 0) *seq = m.seq;
	return kr;
}

static void *sender(void *arg)
{
	u32 i;

	(void)arg;
	for (i = 0; i < 80; i++) { if (send_one(1000 + i, OPT_SEND, 0) != 0) break; sent++; }
	blocked_done = 1;
	return 0;
}

int main(void)
{
	int fails = 0, i, kr;
	u32 seq, tid[2];

	if (mach_port_allocate(mach_task_self_, 1, &port) != 0 || mach_port_insert_right(mach_task_self_, port, port, 20) != 0) { out("FAIL setup\n"); return 1; }

	/* round 1: fill the queue, then a send with a timeout fails with MACH_SEND_TIMED_OUT */
	for (i = 0; i < QLIMIT; i++) if ((kr = send_one(i, OPT_SEND, 0)) != 0) { out("FAIL round 1: send "); num(i); out(" kr "); num((u32)kr); out("\n"); fails++; break; }
	kr = send_one(QLIMIT, OPT_SEND | OPT_SEND_TIMEOUT, 0);
	if ((u32)kr == SEND_TIMED_OUT) out("ok 1a: a send with timeout 0 to a full queue returns MACH_SEND_TIMED_OUT\n"); else { out("FAIL 1a: kr "); num((u32)kr); out("\n"); fails++; }
	kr = send_one(QLIMIT, OPT_SEND | OPT_SEND_TIMEOUT, 100);
	if ((u32)kr == SEND_TIMED_OUT) out("ok 1b: a send with a timeout of 100 ms returns MACH_SEND_TIMED_OUT\n"); else { out("FAIL 1b: kr "); num((u32)kr); out("\n"); fails++; }
	for (i = 0; i < QLIMIT; i++) if (recv_one(&seq, 1000) != 0 || seq != (u32)i) { out("FAIL 1c: message "); num(i); out(" lost or out of order\n"); fails++; break; }
	if (i == QLIMIT) out("ok 1c: the 64 queued messages arrived in order, the refused ones are not there\n");
	if (recv_one(&seq, 50) == 0) { out("FAIL 1d: an extra message\n"); fails++; } else out("ok 1d: the queue is empty\n");

	/* round 2: a plain send blocks while the queue is full and goes on when the receiver takes messages */
	if (pthread_create(tid, 0, sender, 0) != 0) { out("FAIL round 2: no thread\n"); return fails + 1; }
	usleep(300000);
	if (blocked_done || sent != QLIMIT) { out("FAIL 2a: the sender did not stop at the limit: sent "); num(sent); out(" done "); num(blocked_done); out("\n"); fails++; } else out("ok 2a: the sender waits with 64 messages queued\n");
	for (i = 0; i < 80; i++) if (recv_one(&seq, 3000) != 0 || seq != 1000 + (u32)i) { out("FAIL 2b: message "); num(i); out(" lost or out of order\n"); fails++; break; }
	if (i == 80) out("ok 2b: all 80 messages arrived in order\n");
	usleep(100000);
	if (!blocked_done || sent != 80) { out("FAIL 2c: the sender did not finish\n"); fails++; } else out("ok 2c: the sender finished\n");
	mach_port_destroy(mach_task_self_, port);
	return fails;
}
