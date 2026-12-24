/* The namespace resolver upcall (src/nspace.c, XNU bsd/vfs/vfs_syscalls.c): this program registers itself as the resolver (vfs.nspace.resolver, host special
 * port 30), its children touch dataless objects and it checks the messages of the kernel and what the children get back.  run.sh makes
 * /private/tmp/nsp/{f,dir/child,other/} and marks f and dir with kern.darwinator.dataless.  Run as root.  Freestanding, no libSystem; the exit status is the
 * number of failures. */
#include "dsys.h"

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; dsys(SYS_write, 1, (i64)s, (i64)n, 0, 0, 0); }
static void num(i64 v)
{
	char b[24]; int i = 23, neg = v < 0; b[i] = 0; if (neg) v = -v;
	do { b[--i] = '0' + v % 10; v /= 10; } while (v);
	if (neg) b[--i] = '-';
	out(b + i);
}
static i64 dmach(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
#if defined(__x86_64__)
	register i64 r10 __asm__("r10") = d; register i64 r8 __asm__("r8") = e; register i64 r9 __asm__("r9") = f;
	i64 ret = 0x1000000 | n;
	__asm__ volatile("syscall" : "+a"(ret), "+d"(c), "+D"(a), "+S"(b), "+r"(r10), "+r"(r8), "+r"(r9) : : "rcx", "r11", "memory", "cc");
	return ret;
#else
	register i64 x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f, x16 __asm__("x16") = -n;
	__asm__ volatile("svc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5) : "r"(x16) : "memory", "cc");
	return x0;
#endif
}
static i64 dmach7(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g)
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
#define	S(n, a, b, c, d, e, f)	dsys(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))
#define	SYS_fork	2
#define	SYS_wait4	7
#define	SYS_kill	37
#define	SYS_rename	128
#define	SYS_sysctl	202
#define	SYS_sysctlbyname 274
#define	SYS_iopolicysys	322
#define	SYS_getdirentries64 344
#define	SYS_ulock_wait	515
static volatile unsigned sleepword = 1;
static void msleep_(int ms) { S(SYS_ulock_wait, 1, &sleepword, 1, ms * 1000, 0, 0); }

static int fails;
static void check(const char *name, int cond, i64 detail)
{
	if (cond) { out("ok   "); out(name); out("\n"); }
	else { out("FAIL "); out(name); out(" ("); num(detail); out(")\n"); fails++; }
}
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int ends(const char *s, const char *e) { int a = slen(s), b = slen(e), i; if (a < b) return 0; for (i = 0; i < b; i++) if (s[a - b + i] != e[i]) return 0; return 1; }

static i64 sysget(const char *name, int *v)
{
	u64 len = 4;
	return S(SYS_sysctlbyname, name, slen(name), v, &len, 0, 0);
}
static i64 sysset(const char *name, void *v, int size) { return S(SYS_sysctlbyname, name, slen(name), 0, 0, v, size); }
/* what libSystem's sysctlbyname does: ask name2oid {0,3} for the number, then sysctl with it */
static i64 sysoid(const char *name, int *v)
{
	int q[2] = { 0, 3 }, oid[4];
	u64 len = sizeof(oid), vlen = 4;
	i64 r = S(SYS_sysctl, q, 2, oid, &len, name, slen(name));
	return r != 0 ? r : S(SYS_sysctl, oid, len / 4, v, &vlen, 0, 0);
}
static void complete(unsigned id, int err) { unsigned a[2] = { id, (unsigned)err }; check("vfs.nspace.complete", sysset("vfs.nspace.complete", a, 8) == 0, id); }

#define	DIR_	"/private/tmp/nsp/"
enum { C_READ, C_READ_PREVENTED, C_LIST, C_LOOKUP, C_RENAME, C_WRITE };
/* a child that touches a dataless object and ends with the errno it got (0: it worked) */
static i64 child(int what)
{
	i64 pid = S(SYS_fork, 0, 0, 0, 0, 0, 0), r, fd;
	char b[512]; long base = 0;

	if (pid != 0) return pid;
	if (what == C_READ_PREVENTED) {
		int p[3] = { 1, 3, 1 };			/* thread scope, VFS_MATERIALIZE_DATALESS_FILES, off */
		S(SYS_iopolicysys, 2, p, 0, 0, 0, 0);
	}
	switch (what) {
	case C_READ: case C_READ_PREVENTED:
		fd = S(SYS_open, DIR_ "f", 0, 0, 0, 0, 0);
		r = fd < 0 ? fd : S(SYS_read, fd, b, 16, 0, 0, 0);
		break;
	case C_LIST:
		fd = S(SYS_open, DIR_ "dir", 0, 0, 0, 0, 0);
		r = fd < 0 ? fd : S(SYS_getdirentries64, fd, b, sizeof(b), &base, 0, 0);
		break;
	case C_LOOKUP: { struct dstat64 st; r = S(SYS_stat64, DIR_ "dir/child", &st, 0, 0, 0, 0); break; }
	case C_RENAME: r = S(SYS_rename, DIR_ "f", DIR_ "other/f", 0, 0, 0, 0); break;
	default:
		fd = S(SYS_open, DIR_ "f", 1, 0, 0, 0, 0);
		r = fd < 0 ? fd : S(SYS_write, fd, "x", 1, 0, 0, 0);
		break;
	}
	S(SYS_exit, r < 0 ? -r : 0, 0, 0, 0, 0, 0);
	return 0;
}
static int reap(i64 pid)
{
	int st = 0;
	S(SYS_wait4, pid, &st, 0, 0, 0, 0);
	return (st & 0x7f) ? 1000 + (st & 0x7f) : (st >> 8) & 0xff;
}

static unsigned port;
static union { unsigned u[8192]; char c[32768]; } msg;
static int receive(int timeout_ms)
{
	int i;
	for (i = 0; i < 8192; i++) msg.u[i] = 0xaaaaaaaa;
	return dmach7(31, (i64)&msg, 2 | 0x100 | 0x03000000 /* RCV, TIMEOUT, audit trailer */, 0, sizeof(msg), port, timeout_ms, 0) == 0;
}
/* every upcall: size, id, a zero audit token in the trailer (what filecoordinationd insists on) */
static void check_msg(unsigned id, unsigned size)
{
	int i, zero = 1;
	const unsigned *t = &msg.u[size / 4];
	check("upcall id", msg.u[5] == id, msg.u[5]);
	check("upcall size", msg.u[1] == size, msg.u[1]);
	for (i = 5; i < 13; i++) if (t[i] != 0) zero = 0;
	check("upcall from the kernel (zero audit token)", t[1] >= 0x20 && zero, t[1]);
}

int main_(void)
{
	unsigned task = (unsigned)dmach(28, 0, 0, 0, 0, 0, 0), host, rp, q[24];
	struct dstat64 st;
	int v = -1, k, one = 1, zero = 0;
	i64 c, fd;
	char b[16];

	S(SYS_stat64, DIR_ "f", &st, 0, 0, 0, 0);
	check("stat shows SF_DATALESS", (st.st_flags & 0x40000000u) != 0, st.st_flags);
	check("no resolver: read is ETIMEDOUT", (v = reap(child(C_READ))) == 60, v);
	check("materialization off: read is EDEADLK", (v = reap(child(C_READ_PREVENTED))) == 11, v);
	check("complete without being the resolver is EPERM", sysset("vfs.nspace.complete", q, 8) == -1, 0);
	v = -1;
	check("resolver is 0", sysget("vfs.nspace.resolver", &v) == 0 && v == 0, v);
	check("set resolver", sysset("vfs.nspace.resolver", &one, 4) == 0, 0);
	v = -1;
	check("resolver is 1", sysget("vfs.nspace.resolver", &v) == 0 && v == 1, v);
	v = -1;
	check("resolver is 1 by number (name2oid, as libSystem asks)", sysoid("vfs.nspace.resolver", &v) == 0 && v == 1, v);
	v = -1;
	check("the resolver does not materialize", sysget("vfs.nspace.prevent_materialization", &v) == 0 && v == 1, v);
	fd = S(SYS_open, DIR_ "f", 0, 0, 0, 0, 0);
	c = S(SYS_read, fd, b, 4, 0, 0, 0);
	check("the resolver's own read of a dataless file is EBADF", c == -9, c);

	/* the resolver's port, as launchd registers it: host_set_special_port(host, 30, port) */
	port = (unsigned)dmach(26, 0, 0, 0, 0, 0, 0);
	dmach(21, task, port, port, 20, 0, 0);
	host = (unsigned)dmach(29, 0, 0, 0, 0, 0, 0);
	rp = (unsigned)dmach(26, 0, 0, 0, 0, 0, 0);
	for (k = 0; k < 24; k++) q[k] = 0;
	q[0] = 0x80000000u | 19 | (21 << 8); q[1] = 52; q[2] = host; q[3] = rp; q[5] = 413; q[6] = 1; q[7] = port; q[9] = 19 << 16; q[12] = 30;
	c = dmach7(31, (i64)q, 3, 52, sizeof(q), rp, 3000, 0);
	check("host_set_special_port 30", c == 0 && q[5] == 513 && q[8] == 0, c ? c : q[8]);
	for (k = 0; k < 24; k++) q[k] = 0;
	q[0] = 19 | (21 << 8); q[1] = 40; q[2] = host; q[3] = rp; q[5] = 412; q[8] = 0xffffffffu; q[9] = 30;
	c = dmach7(31, (i64)q, 3, 40, sizeof(q), rp, 3000, 0);
	check("host_get_special_port 30", c == 0 && q[5] == 512 && q[6] == 1 && q[7] != 0, c ? c : q[7]);

	/* read: vfs_resolve_file_with_audit_token */
	c = child(C_READ);
	check("upcall for a read", receive(5000), 0);
	check_msg(867805, 56 + 8192 + 32);
	check("op READ | NSPACE_EVENT", msg.u[9] == 0x1001, msg.u[9]);
	check("offset and size", msg.u[10] == 0 && msg.u[12] == 16, msg.u[12]);
	check("path", ends(&msg.c[56], "/nsp/f"), 0);
	check("requester's pid in the audit token", msg.u[(56 + 8192) / 4 + 5] == (unsigned)c, msg.u[(56 + 8192) / 4 + 5]);
	complete(msg.u[8], 0);
	check("completed with 0: the read works", (v = reap(c)) == 0, v);
	c = child(C_READ);
	receive(5000);
	complete(msg.u[8], 5);
	check("completed with EIO: the read fails with it", (v = reap(c)) == 5, v);

	c = child(C_WRITE);
	check("upcall for a write", receive(5000) && msg.u[5] == 867805 && msg.u[9] == 0x1002, msg.u[9]);
	complete(msg.u[8], 28);
	check("write gets the resolver's error", (v = reap(c)) == 28, v);

	/* directories: vfs_resolve_dir_with_audit_token */
	c = child(C_LIST);
	check("upcall for a listing", receive(5000), 0);
	check_msg(867806, 40 + 2 * 8192 + 32);
	check("listing: no name, the directory's path", msg.c[40] == 0 && ends(&msg.c[40 + 8192], "/nsp/dir"), msg.c[40]);
	complete(msg.u[8], 0);
	check("listing works", (v = reap(c)) == 0, v);
	c = child(C_LOOKUP);
	check("upcall for a look-up", receive(5000) && msg.u[5] == 867806 && msg.u[9] == 0x5000, msg.u[9]);
	check("look-up: the name and the directory", ends(&msg.c[40], "child") && ends(&msg.c[40 + 8192], "/nsp/dir"), 0);
	complete(msg.u[8], 0);
	check("look-up works", (v = reap(c)) == 0, v);

	/* rename into another directory: vfs_resolve_reparent_with_audit_token */
	c = child(C_RENAME);
	check("upcall for a reparent", receive(5000), 0);
	check_msg(867807, 40 + 2 * 8192 + 32);
	check("reparent: source and destination directory", msg.u[9] == 0x1010 && ends(&msg.c[40], "/nsp/f") && ends(&msg.c[40 + 8192], "/nsp/other"), msg.u[9]);
	complete(msg.u[8], 89);
	check("rename gets the resolver's error", (v = reap(c)) == 89, v);

	/* a waiting process that is killed: nspace_resolve_cancel */
	c = child(C_READ);
	receive(5000);
	k = msg.u[8];
	msleep_(100);
	S(SYS_kill, c, 9, 0, 0, 0, 0);
	check("cancel after the requester is gone", receive(5000) && msg.u[5] == 867801 && msg.u[8] == (unsigned)k, msg.u[5]);
	reap(c);

	/* the resolver gives up: what waits gets ETIMEDOUT */
	c = child(C_READ);
	receive(5000);
	check("resolver off", sysset("vfs.nspace.resolver", &zero, 4) == 0, 0);
	check("waiting read gets ETIMEDOUT", (v = reap(c)) == 60, v);

	out("nspace: "); num(fails); out(" failure(s)\n");
	return fails;
}
void cmain(void) { S(SYS_exit, main_(), 0, 0, 0, 0, 0); }
#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
