/* portreturn: MACH_NOTIFY_PORT_DESTROYED (69).  A task that asked for it gets the receive right back when its holder destroys it; send rights stay valid and the
 * queued messages stay on the port.  This is how launchd keeps a job's service port across a restart of the job.
 * Same output on a Mac:  clang portreturn.c -o portreturn && ./portreturn   (pearOS: freestanding, tests/build-c.sh) */
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/mach_port.h>
/* declared here for header trees whose mach_port.h is the kernel one */
extern kern_return_t mach_port_allocate(ipc_space_t, mach_port_right_t, mach_port_name_t *);
extern kern_return_t mach_port_insert_right(ipc_space_t, mach_port_name_t, mach_port_t, mach_msg_type_name_t);
extern kern_return_t mach_port_mod_refs(ipc_space_t, mach_port_name_t, mach_port_right_t, mach_port_delta_t);
extern kern_return_t mach_port_type(ipc_space_t, mach_port_name_t, mach_port_type_t *);
extern kern_return_t mach_port_request_notification(ipc_space_t, mach_port_name_t, mach_msg_id_t, mach_port_mscount_t, mach_port_t, mach_msg_type_name_t, mach_port_t *);
#include <stdio.h>
#include <string.h>
#else
/* freestanding (tests/build-c.sh), the Mach traps of Darwin: no libSystem, so CI runs it on any FreeBSD */
#include "dsys.h"

typedef unsigned int mach_port_t, mach_port_type_t;
typedef struct { unsigned int msgh_bits, msgh_size, msgh_remote_port, msgh_local_port, msgh_voucher_port; int msgh_id; } mach_msg_header_t;
typedef struct { unsigned int msgh_descriptor_count; } mach_msg_body_t;
typedef struct { unsigned int name, pad1; unsigned short pad2; unsigned char disposition, type; } mach_msg_port_descriptor_t;
#define	MACH_PORT_NULL			0
#define	MACH_PORT_RIGHT_RECEIVE		1
#define	MACH_MSG_TYPE_COPY_SEND		19
#define	MACH_MSG_TYPE_MAKE_SEND		20
#define	MACH_MSG_TYPE_MAKE_SEND_ONCE	21
#define	MACH_MSGH_BITS(r, l)		((r) | ((l) << 8))
#define	MACH_MSGH_BITS_COMPLEX		0x80000000u
#define	MACH_SEND_MSG			1
#define	MACH_RCV_MSG			2
#define	MACH_SEND_TIMEOUT		0x10
#define	MACH_RCV_TIMEOUT		0x100
#define	MACH_NOTIFY_PORT_DESTROYED	69
#define	MACH_PORT_TYPE_SEND		0x10000
#define	MACH_PORT_TYPE_RECEIVE		0x20000
#define	MACH_PORT_TYPE_DEAD_NAME	0x100000

__attribute__((used)) void *memset(void *d, int c, unsigned long n) { char *a = d; while (n--) *a++ = (char)c; return d; }

/* a Mach trap; mach_msg_trap has a seventh argument */
static i64 dmach(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g)
{
#if defined(__x86_64__)
	register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f;
	i64 ret = 0x1000000 | n;
	__asm__ volatile("push %7; push $0; syscall; add $16, %%rsp" : "+a"(ret), "+d"(c), "+D"(a), "+S"(b), "+r"(r10), "+r"(r8), "+r"(r9) : "r"(g) : "rcx", "r11", "memory", "cc");
	return ret;
#else
	register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f, x6 __asm__("x6") = g, x16 __asm__("x16") = -n;
	__asm__ volatile("svc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6) : "r"(x16) : "memory", "cc");
	return x0;
#endif
}
static mach_port_t mach_task_self(void) { return (mach_port_t)dmach(28, 0, 0, 0, 0, 0, 0, 0); }
static int mach_port_allocate(mach_port_t t, int right, mach_port_t *n) { return (int)dmach(16, t, right, (i64)n, 0, 0, 0, 0); }
static int mach_port_insert_right(mach_port_t t, mach_port_t n, mach_port_t p, int disp) { return (int)dmach(21, t, n, p, disp, 0, 0, 0); }
static int mach_port_mod_refs(mach_port_t t, mach_port_t n, int right, int delta) { return (int)dmach(19, t, n, right, delta, 0, 0, 0); }
static int mach_port_type(mach_port_t t, mach_port_t n, mach_port_type_t *ty) { return (int)dmach(76, t, n, (i64)ty, 0, 0, 0, 0); }
static int mach_port_request_notification(mach_port_t t, mach_port_t n, int id, int sync, mach_port_t notify, int disp, mach_port_t *prev) { return (int)dmach(77, t, n, id, sync, notify, disp, (i64)prev); }
static int mach_msg(mach_msg_header_t *h, int option, unsigned int ssize, unsigned int rsize, mach_port_t rname, unsigned int timeout, mach_port_t notify) { return (int)dmach(31, (i64)h, option, ssize, rsize, rname, timeout, notify); }

/* printf with %d and %x (%#x) only */
static void printf(const char *f, ...)
{
	__builtin_va_list ap;
	char o[256];
	int n = 0;

	__builtin_va_start(ap, f);
	for (; *f && n < 200; f++) {
		int alt = 0, base, v, k = 0;
		unsigned int u;
		char t[16];

		if (*f != '%') { o[n++] = *f; continue; }
		f++;
		if (*f == '#') { alt = 1; f++; }
		base = *f == 'x' ? 16 : 10;
		v = __builtin_va_arg(ap, int);
		u = (unsigned int)v;
		if (base == 10 && v < 0) { o[n++] = '-'; u = -u; }
		if (alt && u) { o[n++] = '0'; o[n++] = 'x'; }
		do { t[k++] = "0123456789abcdef"[u % base]; u /= base; } while (u);
		while (k) o[n++] = t[--k];
	}
	__builtin_va_end(ap);
	dsys(SYS_write, 1, (i64)o, n, 0, 0, 0);
}
#endif

static union { mach_msg_header_t h; char raw[256]; } m;

static int send_id(mach_port_t p, int id)
{
	memset(&m, 0, sizeof m);
	m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
	m.h.msgh_size = sizeof(m.h);
	m.h.msgh_remote_port = p;
	m.h.msgh_id = id;
	return mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(m.h), 0, MACH_PORT_NULL, 1000, MACH_PORT_NULL);
}

static int recv_on(mach_port_t p)
{
	memset(&m, 0, sizeof m);
	return mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, p, 1000, MACH_PORT_NULL);
}

static int run(void)
{
	mach_port_t service = MACH_PORT_NULL, notify = MACH_PORT_NULL, prev = MACH_PORT_NULL, got;
	mach_port_type_t ty = 0;
	mach_msg_port_descriptor_t *d;
	int kr, round;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &service);
	mach_port_insert_right(mach_task_self(), service, service, MACH_MSG_TYPE_MAKE_SEND);
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &notify);
	for (round = 1; round <= 2; round++) {		/* the request is one shot: ask again after every return */
		kr = mach_port_request_notification(mach_task_self(), service, MACH_NOTIFY_PORT_DESTROYED, 0, notify, MACH_MSG_TYPE_MAKE_SEND_ONCE, &prev);
		printf("portreturn %d: request %#x\n", round, kr);
		printf("portreturn %d: send before %#x\n", round, send_id(service, 1000 + round));
		mach_port_mod_refs(mach_task_self(), service, MACH_PORT_RIGHT_RECEIVE, -1);	/* the server goes away */
		ty = 0;
		mach_port_type(mach_task_self(), service, &ty);
		printf("portreturn %d: send right stays %d, dead name %d\n", round, (ty & MACH_PORT_TYPE_SEND) != 0, (ty & MACH_PORT_TYPE_DEAD_NAME) != 0);
		printf("portreturn %d: send while down %#x\n", round, send_id(service, 2000 + round));
		kr = recv_on(notify);
		d = (mach_msg_port_descriptor_t *)(m.raw + sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t));
		got = kr == 0 && m.h.msgh_id == 69 ? d->name : MACH_PORT_NULL;
		printf("portreturn %d: notification %#x id %d complex %d disposition %d same name %d\n", round, kr, m.h.msgh_id,
		    (m.h.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0, got ? d->disposition : 0, got == service);
		ty = 0;
		mach_port_type(mach_task_self(), service, &ty);
		printf("portreturn %d: receive right back %d\n", round, (ty & MACH_PORT_TYPE_RECEIVE) != 0);
		kr = recv_on(service);
		printf("portreturn %d: queued before %#x id %d\n", round, kr, kr ? 0 : m.h.msgh_id);
		kr = recv_on(service);
		printf("portreturn %d: queued while down %#x id %d\n", round, kr, kr ? 0 : m.h.msgh_id);
	}
	/* without a request the port dies */
	mach_port_mod_refs(mach_task_self(), service, MACH_PORT_RIGHT_RECEIVE, -1);
	ty = 0;
	mach_port_type(mach_task_self(), service, &ty);
	printf("portreturn: no request, dead name %d\n", (ty & MACH_PORT_TYPE_DEAD_NAME) != 0);
	return 0;
}

#ifdef __APPLE__
int main(void) { return run(); }
#else
__attribute__((force_align_arg_pointer)) void _start(void) { dsys(SYS_exit, run(), 0, 0, 0, 0, 0); }
#endif
