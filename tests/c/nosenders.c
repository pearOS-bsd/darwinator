/* nosenders: the no-more-senders notification (id 70), as XNU sends it.  (1) 100 requests at once all fire (the module had room for 32 and dropped the others without a word);
 * (2) a send right that travels in a queued message counts: no notification until the receiver gave it back; (3) a right in a message that is thrown away unread is gone.
 * The exit status is the number of failures.
 * Build (libSystem.tbd = d/darwin/carender-stub/libSystem.tbd, any tbd with the mach_* symbols will do):
 *   cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c nosenders.c -o nosenders.o &&
 *   ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o nosenders nosenders.o -L<dir of the tbd> -lSystem */
typedef unsigned int u32;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_deallocate(u32 task, u32 name);
extern int mach_port_mod_refs(u32 task, u32 name, u32 right, int delta);
extern int mach_port_request_notification(u32 task, u32 name, int id, u32 sync, u32 notify, u32 poly, u32 *previous);
extern int mach_msg(void *msg, int option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
static int fails;
static void check(const char *what, int ok) { out(ok ? "ok   " : "FAIL "); out(what); out("\n"); if (!ok) fails++; }

struct msg { u32 bits, size, remote, local, voucher, id, ndesc, name, pad; unsigned short pad2; unsigned char disp, type; u32 trailer[24]; };
static struct msg m;
static u32 notify;

static u32
port(void)
{
	u32 p = 0, prev = 0;

	mach_port_allocate(mach_task_self_, 1, &p);
	mach_port_request_notification(mach_task_self_, p, 70, 1, notify, 21 /* MAKE_SEND_ONCE */, &prev);
	return (p);
}

/* the notifications that are waiting (a receive that times out ends them) */
static int
notifications(void)
{
	int n = 0;

	while (mach_msg(&m, 2 | 0x100 /* MACH_RCV_TIMEOUT */, 0, sizeof m, notify, 50, 0) == 0)
		if (m.id == 70)
			n++;
	return (n);
}

static int
send_right(u32 to, u32 p)
{
	m.bits = 0x80000000u | 20 /* MAKE_SEND */; m.size = 40; m.remote = to; m.local = 0; m.voucher = 0; m.id = 1234;
	m.ndesc = 1; m.name = p; m.pad = 0; m.pad2 = 0; m.disp = 20 /* MAKE_SEND */; m.type = 0;
	return (mach_msg(&m, 1, 40, 0, 0, 0, 0));
}

int
main(void)
{
	u32 ports[100], p, q = 0;
	int i, n;

	mach_port_allocate(mach_task_self_, 1, &notify);
	for (i = 0; i < 100; i++) { ports[i] = port(); mach_port_insert_right(mach_task_self_, ports[i], ports[i], 20); }
	for (i = 0; i < 100; i++) mach_port_deallocate(mach_task_self_, ports[i]);
	check("100 requests give 100 notifications", notifications() == 100);

	mach_port_allocate(mach_task_self_, 1, &q);
	mach_port_insert_right(mach_task_self_, q, q, 20);
	p = port();
	check("a right is sent in a message", send_right(q, p) == 0);
	mach_port_insert_right(mach_task_self_, p, p, 20);	/* a second right, given back while the first is queued */
	mach_port_deallocate(mach_task_self_, p);
	check("no notification while a right is in a queued message", notifications() == 0);
	n = mach_msg(&m, 2 | 0x100, 0, sizeof m, q, 500, 0) == 0 && m.name == p;
	check("the right is received", n);
	check("no notification while the receiver holds it", notifications() == 0);
	mach_port_deallocate(mach_task_self_, p);
	check("a notification when the receiver gave it back", notifications() == 1);

	p = port();
	send_right(q, p);
	mach_port_mod_refs(mach_task_self_, q, 1, -1);		/* the queue dies with the message in it */
	mach_port_deallocate(mach_task_self_, q);		/* any call that looks at the requests */
	check("a notification when the message is thrown away", notifications() == 1);
	return (fails);
}
