/* portmany: a message may carry more than 64 port descriptors, as in XNU.  The kernel's table held 64 and a send of more failed with MACH_SEND_INVALID_DATA, the message was dropped
 * and the receiver never saw it.  CoreAnimation sends one memory entry for each image of a layer tree in one commit (message 0x9c45 of a window with a grid of 12 tiles or more, Font Book:
 * 65 ports): the window server never got the commit that makes the window, so the window had no picture (no render window).
 * Rounds (each prints "ok ..." or "FAIL ..."; the exit status is the number of failures):
 *   1  a message with 64 port descriptors (the old limit) arrives with 64 descriptors
 *   2  65, 200 and 1500 descriptors arrive complete: the count in the body and every descriptor (a name, type 0)
 *   3  more descriptors than a message may carry (8193) is refused with MACH_SEND_INVALID_DATA and nothing arrives
 * Build (libSystem.tbd = tests/c/mqfull-tbd/libSystem.tbd, the stub of carender-stub plus pthread_create and usleep):
 *   cc --target=x86_64-apple-macosx12.0 -O1 -ffreestanding -fno-builtin -fno-stack-protector -c portmany.c -o portmany.o &&
 *   ld64.lld -arch x86_64 -platform_version macos 12.0 12.0 -e _main -o portmany portmany.o -L<dir of the tbd, tests/c/mqfull-tbd> -lSystem  (ld64.lld: /usr/local/llvm21/bin on the build VM) */
typedef unsigned int u32;
typedef unsigned long u64;
extern int mach_port_allocate(u32 task, u32 right, u32 *name);
extern int mach_port_insert_right(u32 task, u32 name, u32 poly, u32 how);
extern int mach_port_destroy(u32 task, u32 name);
extern int mach_msg(void *msg, u32 option, u32 send_size, u32 rcv_size, u32 rcv_name, u32 timeout, u32 notify);
extern u32 mach_task_self_;
extern long write(int fd, const void *buf, unsigned long n);

#define OPT_SEND	1u
#define OPT_RCV		2u
#define OPT_RCV_TIMEOUT	0x100u
#define INVALID_DATA	0x1000000cu
#define MAXD		8193
#define BUFWORDS	(7 + 3 * MAXD + 64)

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; write(1, s, n); }
static void num(u64 v) { char b[24]; int i = 23; b[i] = 0; do { b[--i] = '0' + v % 10; v /= 10; } while (v); out(b + i); }

static u32 port;
static u32 buf[BUFWORDS];

/* header (6 words), the count, then n port descriptors of 12 bytes: name, pad, pad (16 bits) + disposition (8) + type (8) */
static int send_ports(u32 n)
{
	u32 i, size = 28 + 12 * n;

	for (i = 0; i < size / 4; i++) buf[i] = 0;
	buf[0] = 0x80000013u;			/* complex, remote COPY_SEND */
	buf[1] = size; buf[2] = port; buf[5] = 0x504d;
	buf[6] = n;
	for (i = 0; i < n; i++) { u32 *d = buf + 7 + 3 * i; d[0] = port; d[1] = 0; d[2] = (19u << 16) | (0u << 24); }	/* disposition 19: COPY_SEND; the type byte (the top one) 0: a port */
	return mach_msg(buf, OPT_SEND, size, 0, 0, 0, 0);
}

static int recv_ports(u32 want)
{
	u32 i, bad = 0;
	int kr = mach_msg(buf, OPT_RCV | OPT_RCV_TIMEOUT, 0, sizeof buf, port, 1000, 0);

	if (kr != 0) { out("  receive kr "); num((u32)kr); out("\n"); return -1; }
	if (buf[6] != want) { out("  count "); num(buf[6]); out(" want "); num(want); out("\n"); return -2; }
	for (i = 0; i < want; i++) { u32 *d = buf + 7 + 3 * i; if (d[0] == 0 || (d[2] >> 24) != 0) bad++; }	/* received: a name (a send right) and the type byte 0 */
	if (bad) { out("  bad descriptors "); num(bad); out("\n"); return -3; }
	return 0;
}

int main(void)
{
	int fails = 0, kr, k;
	static const u32 counts[] = { 64, 65, 200, 1500 };

	if (mach_port_allocate(mach_task_self_, 1, &port) != 0 || mach_port_insert_right(mach_task_self_, port, port, 20) != 0) { out("FAIL setup\n"); return 1; }

	for (k = 0; k < 4; k++) {
		kr = send_ports(counts[k]);
		if (kr != 0) { out("FAIL "); num(counts[k]); out(" port descriptors: send kr "); num((u32)kr); out("\n"); fails++; continue; }
		if (recv_ports(counts[k]) != 0) { out("FAIL "); num(counts[k]); out(" port descriptors: not received complete\n"); fails++; continue; }
		out("ok "); num(counts[k]); out(" port descriptors arrive complete\n");
	}

	kr = send_ports(MAXD);
	if ((u32)kr == INVALID_DATA) out("ok too many port descriptors: MACH_SEND_INVALID_DATA\n"); else { out("FAIL too many: kr "); num((u32)kr); out("\n"); fails++; }
	if (mach_msg(buf, OPT_RCV | OPT_RCV_TIMEOUT, 0, sizeof buf, port, 50, 0) == 0) { out("FAIL the refused message arrived\n"); fails++; } else out("ok nothing arrives after the refused send\n");
	mach_port_destroy(mach_task_self_, port);
	return fails;
}
