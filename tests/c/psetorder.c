/* psetorder: a receive on a port set serves the members in the order their messages arrived, as XNU does (the set's wait queue is a first-in first-out list of the ports that got a message).
 * The kernel used to take the first member in the order of the task's name table, so a port with a high name (CoreDrag's CFMessagePort, made late) waited behind every busy port with a lower name:
 * the second CoreDrag message (LeaveApplication, queued while the first, DropEnded, was handled) came 0.1 s after the session's drag info was freed, and its write into the freed block
 * made libmalloc abort at the next allocation of that size (DRAG-AND-DROP.md, round 3).
 * Round 1: ports A (low name) and B; sends B1 A1 B2 A2 B3; a receive on the set {A, B} returns them in that order (the old kernel: A1 A2 B1 B2 B3).
 * Round 2: the same after a message of A was received and sent again: the order is the order of the sends, not of the names.
 * Build: as mqfull.c, with -L<dir of the tbd, tests/c/mqfull-tbd> (the stub has mach_port_insert_member). */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_insert_member(u32 task, u32 name, u32 pset);
extern int mach_port_destroy(u32 task, u32 name);
extern int mach_msg(void *msg, u32 option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

#define OPT_SEND	1u
#define OPT_RCV		2u
#define OPT_RCV_TIMEOUT	0x100u

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
struct msg { u32 bits, size, remote, local, voucher, id; u32 seq, pad[8]; };

static int send_to(u32 port, u32 seq)
{
	struct msg m;
	int i;

	for (i = 0; i < (int)(sizeof m / 4); i++) ((u32 *)&m)[i] = 0;
	m.bits = 19; m.size = 28; m.remote = port; m.id = 0x5053; m.seq = seq;
	return mach_msg(&m, OPT_SEND, 28, 0, 0, 0, 0);
}

static int recv_set(u32 set, u32 *seq)
{
	struct msg m;
	int kr = mach_msg(&m, OPT_RCV | OPT_RCV_TIMEOUT, 0, sizeof m, set, 1000, 0);

	if (kr == 0) *seq = m.seq;
	return kr;
}

int main(void)
{
	u32 a, b, set, seq, i;
	static const u32 order[5] = { 21, 11, 22, 12, 23 };		/* 2x = to B, 1x = to A */
	int fails = 0;

	if (mach_port_allocate(mach_task_self_, 1, &a) || mach_port_allocate(mach_task_self_, 1, &b) || mach_port_allocate(mach_task_self_, 3, &set)
	    || mach_port_insert_right(mach_task_self_, a, a, 20) || mach_port_insert_right(mach_task_self_, b, b, 20)
	    || mach_port_insert_member(mach_task_self_, a, set) || mach_port_insert_member(mach_task_self_, b, set)) { out("FAIL setup\n"); return 1; }
	for (i = 0; i < 5; i++) send_to(order[i] >= 20 ? b : a, order[i]);
	for (i = 0; i < 5; i++) if (recv_set(set, &seq) != 0 || seq != order[i]) { out("FAIL 1: message "); out(i == 0 ? "0" : i == 1 ? "1" : i == 2 ? "2" : i == 3 ? "3" : "4"); out(" not in the order of the sends\n"); fails++; break; }
	if (i == 5) out("ok 1: a port set serves its members in the order the messages arrived\n");
	send_to(a, 11); send_to(b, 21); send_to(a, 12);
	if (recv_set(set, &seq) || seq != 11 || recv_set(set, &seq) || seq != 21 || recv_set(set, &seq) || seq != 12) { out("FAIL 2: order\n"); fails++; } else out("ok 2: the same again\n");
	mach_port_destroy(mach_task_self_, set);
	return fails;
}
