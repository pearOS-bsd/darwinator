/* xnuanswers: five answers that differed from macOS 26.7.2.  ATTR_DIR_ENTRYCOUNT counts every entry (not only the subdirectories), ATTR_CMN_DATA_PROTECT_FLAGS gives the protection
 * class, task_info(TASK_DYLD_INFO) and proc_info(SET_DYLD_IMAGES) as XNU, a socket is delegated to another program only with root or the entitlement, and it
 * keeps its NECP attributes and tracker mark.
 * The same source runs on a Mac and on pearOS; the lines must be the same (the root part runs only as root):
 *   Mac:     clang -ffreestanding -fno-builtin -fno-stack-protector -e __start -o xnuanswers xnuanswers.c
 *   pearOS:  freestanding and static (tests/build-c.sh), and with dyld: ld64.lld with tests/c/mqfull-tbd (tests/run.sh).  A static program has no dyld: its lines say "static".
 * Freestanding (dsys.h); exit status = failures.  BSD-2-Clause, pearOS. */
#include "dsys.h"

typedef unsigned int u32;

static void out(const char *s) { unsigned long n = 0; while (s[n]) n++; dsys(SYS_write, 1, (i64)s, (i64)n, 0, 0, 0); }
static void num(i64 v)
{
	char b[24]; int i = 23, neg = v < 0; b[i] = 0; if (neg) v = -v;
	do { b[--i] = '0' + v % 10; v /= 10; } while (v);
	if (neg) b[--i] = '-';
	out(b + i);
}
static int fails;
static void check(const char *name, int ok, i64 detail)
{
	out(ok ? "ok " : "FAIL "); out(name);
	if (!ok) { out(" ("); num(detail); out(")"); fails++; }
	out("\n");
}
static void eq(const char *name, i64 got, i64 want) { check(name, got == want, got); }
#define	S(n, a, b, c, d, e, f)	dsys(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))
__attribute__((used)) void *memset(void *d, int c, u64 n) { char *a = d; while (n--) *a++ = (char)c; return d; }
__attribute__((used)) void *memcpy(void *d, const void *s, u64 n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }

/* a Mach trap; mach_msg_trap has a seventh argument */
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

/* ---- getattrlist ---- */

struct al { unsigned short count, pad; u32 cmn, vol, dir, file, fork; };
static u32 ab[16];
static i64 ga(const char *path, u32 cmn, u32 dir)
{
	struct al al = { 5, 0, cmn, 0, dir, 0, 0 };
	int i;

	for (i = 0; i < 16; i++) ab[i] = 0;
	return S(220 /* getattrlist */, path, &al, ab, sizeof(ab), 1 /* FSOPT_NOFOLLOW */, 0);
}

#define	D	"/private/tmp/xnuanswers"
static void touch(const char *p) { S(SYS_close, S(SYS_open, p, O_WRONLY | O_CREAT, 0644, 0, 0, 0), 0, 0, 0, 0, 0); }
static void attrs(void)
{
	static const char *const all[] = { D "/d/sub", D "/d/f1", D "/d/.hidden", D "/d/link", D "/d/fifo", D "/d/hard" };
	int i;
	i64 r;

	for (i = 0; i < 6; i++) S(SYS_unlink, all[i], 0, 0, 0, 0, 0);
	S(137 /* rmdir */, D "/d/sub", 0, 0, 0, 0, 0);
	S(136 /* mkdir */, "/private", 0755, 0, 0, 0, 0); S(136, "/private/tmp", 01777, 0, 0, 0, 0);	/* a Mac has them */
	S(136, D, 0755, 0, 0, 0, 0);
	S(136, D "/d", 0755, 0, 0, 0, 0);
	S(136, D "/empty", 0755, 0, 0, 0, 0);
	r = ga(D "/empty", 0, 2 /* ATTR_DIR_ENTRYCOUNT */);
	check("entry count of an empty directory is 0", r == 0 && ab[1] == 0, r ? r : ab[1]);
	touch(D "/d/f1"); touch(D "/d/.hidden");
	r = ga(D "/d", 0, 2);
	check("entry count of a directory with two files is 2", r == 0 && ab[1] == 2, r ? r : ab[1]);
	S(136, D "/d/sub", 0755, 0, 0, 0, 0);
	S(57 /* symlink */, "f1", D "/d/link", 0, 0, 0, 0);
	S(132 /* mkfifo */, D "/d/fifo", 0644, 0, 0, 0, 0);
	S(9 /* link */, D "/d/f1", D "/d/hard", 0, 0, 0, 0);
	r = ga(D "/d", 0, 2);
	check("files, directory, links and FIFO are all counted", r == 0 && ab[1] == 6, r ? r : ab[1]);

	r = ga(D "/d/f1", 0x40000000 /* ATTR_CMN_DATA_PROTECT_FLAGS */, 0);
	check("protection class of a file is 3", r == 0 && ab[0] == 8 && ab[1] == 3, r ? r : ab[1]);
	r = ga(D "/d", 0x40000000, 0);
	check("protection class of a directory is 3", r == 0 && ab[1] == 3, r ? r : ab[1]);
	r = ga(D "/d/link", 0x40000000, 0);
	check("protection class of a symbolic link is 3", r == 0 && ab[1] == 3, r ? r : ab[1]);
	r = ga(D "/d/f1", 0xc0000000, 0);	/* | ATTR_CMN_RETURNED_ATTRS */
	check("protection class is in the returned set", r == 0 && ab[0] == 28 && ab[1] == 0xc0000000 && ab[6] == 3, r ? r : ab[1]);
	r = ga("/dev/null", 0x40000000, 0);
	check("devfs has no protection class: EINVAL", r == -22, r);
	r = ga("/dev/null", 0xc0000000, 0);
	check("devfs has no protection class: not in the returned set", r == 0 && ab[1] == 0x80000000 && ab[6] == 0, r ? r : ab[1]);

	for (i = 0; i < 6; i++) S(SYS_unlink, all[i], 0, 0, 0, 0, 0);
	S(137, D "/d/sub", 0, 0, 0, 0, 0); S(137, D "/d", 0, 0, 0, 0, 0); S(137, D "/empty", 0, 0, 0, 0, 0); S(137, D, 0, 0, 0, 0, 0);
}

/* ---- task_info(TASK_DYLD_INFO), proc_info(SET_DYLD_IMAGES) ---- */

static u32 words[8];		/* address (2 words), size (2), format */
#ifdef __APPLE__
/* a program with dyld asks through libSystem (macOS 26 kills a program that sends to its task port with the old mach_msg trap) */
extern int task_info(u32, int, u32 *, u32 *);
extern u32 mach_task_self_;
static u32 flavor = 17 /* TASK_DYLD_INFO */;
static i64 dyld_info(u32 *count) { return task_info(mach_task_self_, flavor, words, count); }
#else
static struct { u32 h[6]; u32 w[32]; } msg;
static u32 flavor = 17 /* TASK_DYLD_INFO */;
/* task_info (MIG 3405) by hand: the kern_return_t; *count in and out */
static i64 dyld_info(u32 *count)
{
	u32 self = (u32)dmach7(28 /* task_self_trap */, 0, 0, 0, 0, 0, 0, 0), rp = (u32)dmach7(26 /* mach_reply_port */, 0, 0, 0, 0, 0, 0, 0);
	i64 r;
	int i;

	for (i = 0; i < 32; i++) msg.w[i] = 0;
	msg.h[0] = 19 | (21 << 8); msg.h[1] = 40; msg.h[2] = self; msg.h[3] = rp; msg.h[4] = 0; msg.h[5] = 3405;
	msg.w[1] = 1;			/* NDR: little endian */
	msg.w[2] = flavor; msg.w[3] = *count;
	r = dmach7(31 /* mach_msg_trap */, (i64)&msg, 3, 40, sizeof(msg), rp, 0, 0);
	if (r != 0)
		return r;
	if (msg.w[2] != 0)		/* RetCode */
		return msg.w[2];
	*count = msg.w[3];
	for (i = 0; i < 8 && i < (int)*count; i++) words[i] = msg.w[4 + i];
	return 0;
}
#endif

static u64 aii, aiisize;
static void dyldinfo(void)
{
	u32 n, c, fmt;
	i64 r;
	int ok = 1;

	for (c = 0; c < 4; c++) { n = c; ok &= dyld_info(&n) == 4 /* KERN_INVALID_ARGUMENT */; }
	check("a count below 4 is refused", ok, 0);
	n = 4; r = dyld_info(&n);
	check("count 4: address and size, no format", r == 0 && n == 4, r ? r : n);
	n = 8; r = dyld_info(&n);
	aii = words[0] | (u64)words[1] << 32; aiisize = words[2] | (u64)words[3] << 32; fmt = words[4];
	check("TASK_DYLD_INFO has 5 words, format 1", r == 0 && n == 5 && fmt == 1, r ? r : fmt);
	if (aii == 0) {
		out("static: no dyld_all_image_infos\n");
		return;
	}
	const volatile u32 *v = (const volatile u32 *)aii;
	check("dyld_all_image_infos is mapped (version 15 or later, size 300 or more)", v[0] >= 15 && v[0] < 100 && aiisize >= 300, v[0]);
	/* a dyld that moved into the shared cache has told the kernel (only when the dyld on disk is the one of the cache) */
	if (aii >= 0x7ff800000000ULL) {
		r = S(336, 15 /* SET_DYLD_IMAGES */, S(SYS_getpid, 0, 0, 0, 0, 0, 0), 0, 0, aii, aiisize);
		check("the address is final once dyld is in the cache: EINVAL", r == -22, r);
	} else
		out("dyld is not in the cache\n");
	r = S(336, 15, 1, 0, 0, aii, aiisize);
	check("SET_DYLD_IMAGES of another process: EINVAL", r == -22, r);
}

/* ---- what CoreSymbolication asks before it reads a task (swift-inspect) ---- */
static void inspect(void)
{
	u32 self = (u32)dmach7(28 /* task_self_trap */, 0, 0, 0, 0, 0, 0, 0), set = 0, n = 1;
	i64 r;

	flavor = 28;		/* TASK_FLAGS_INFO */
	words[0] = 0;
	r = dyld_info(&n);
	flavor = 17;
	check("TASK_FLAGS_INFO: a 64 bit task with 64 bit data", r == 0 && n == 1 && words[0] == 3, r ? r : words[0]);
	r = dmach7(16 /* mach_port_allocate */, self, 3 /* MACH_PORT_RIGHT_PORT_SET */, (i64)&set, 0, 0, 0, 0);
	check("a port set", r == 0 && set != 0, r);
	eq("mod_refs of the set's own right frees it", dmach7(19 /* mach_port_mod_refs */, self, set, 3, -1, 0, 0, 0), 0);
	eq("and its name is gone: KERN_INVALID_NAME", dmach7(19, self, set, 3, -1, 0, 0, 0), 15);
}

/* ---- delegation of a socket ---- */

static i64 so(int name, const void *v, u32 len)
{
	i64 s = S(97 /* socket */, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0, 0, 0), r;

	r = S(105 /* setsockopt */, s, 0xffff, name, v, len, 0);
	S(SYS_close, s, 0, 0, 0, 0, 0);
	return r;
}

static void delegate_user(void)
{
	int me = (int)S(SYS_getpid, 0, 0, 0, 0, 0, 0), zero = 0, one = 1, none = 99999, got = 0;
	u32 gl = 4;
	unsigned char u[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }, z[16] = { 0 }, own[56] = { 0 };
	i64 r;

	eq("SO_DELEGATED to pid 0: EINVAL", so(0x1107, &zero, 4), -22);
	eq("SO_DELEGATED to the program itself", so(0x1107, &me, 4), 0);
	eq("SO_DELEGATED to another program: EACCES", so(0x1107, &one, 4), -13);
	eq("SO_DELEGATED to no program: EACCES", so(0x1107, &none, 4), -13);
	eq("SO_DELEGATED of two bytes: EINVAL", so(0x1107, &me, 2), -22);
	eq("SO_DELEGATED_UUID of another program: EACCES", so(0x1108, u, 16), -13);
	eq("SO_DELEGATED_UUID zero: EINVAL", so(0x1108, z, 16), -22);
	eq("SO_DELEGATED_UUID short: EINVAL", so(0x1108, u, 8), -22);
	S(336, 2 /* PIDINFO */, me, 17 /* PROC_PIDUNIQIDENTIFIERINFO */, 0, own, sizeof(own));
	if (aii != 0)		/* the freestanding static build has no LC_UUID */
		eq("SO_DELEGATED_UUID of the program's own LC_UUID", so(0x1108, own, 16), 0);
	i64 s = S(97, 2, 1, 0, 0, 0, 0);
	r = S(118 /* getsockopt */, s, 0xffff, 0x1107, &got, &gl, 0);
	check("getsockopt SO_DELEGATED: ENOPROTOOPT", r == -42, r);
	S(SYS_close, s, 0, 0, 0, 0, 0);
}

static void delegate(void)
{
	int one = 1, none = 99999, status = 0;
	unsigned char u[16] = { 9, 9, 9 };
	i64 k;

	if (S(SYS_getuid, 0, 0, 0, 0, 0, 0) != 0) {
		delegate_user();
		return;
	}
	eq("root: SO_DELEGATED to another program", so(0x1107, &one, 4), 0);
	eq("root: SO_DELEGATED to no program: ESRCH", so(0x1107, &none, 4), -3);
	eq("root: SO_DELEGATED_UUID of another program", so(0x1108, u, 16), 0);
	i64 me = S(SYS_getpid, 0, 0, 0, 0, 0, 0);

	k = S(2 /* fork */, 0, 0, 0, 0, 0, 0);	/* XNU gives the child's pid to both: the child is who has another pid */
	if (S(SYS_getpid, 0, 0, 0, 0, 0, 0) != me) {
		S(23 /* setuid */, 65534 /* nobody */, 0, 0, 0, 0, 0);
		fails = 0;
		delegate_user();
		S(SYS_exit, fails, 0, 0, 0, 0, 0);
	}
	S(7 /* wait4 */, k, &status, 0, 0, 0, 0);
	fails += (status >> 8) & 0xff;
}

/* ---- the NECP attributes of a socket ---- */

static unsigned char np[64];
static i64 nset(i64 s, const char *tlv, u32 len) { return S(105 /* setsockopt */, s, 0xffff, 0x1109, tlv, len, 0); }
static void nget(const char *name, i64 s, const char *want, u32 wantlen, u32 room)
{
	u32 len = room, i;
	i64 r;

	for (i = 0; i < sizeof(np); i++) np[i] = 0x55;
	r = S(118 /* getsockopt */, s, 0xffff, 0x1109, np, &len, 0);
	check(name, r == 0 && len == wantlen, r ? r : (i64)len);
	for (i = 0; want != 0 && i < wantlen; i++)
		if (np[i] != (unsigned char)want[i]) {
			check(name, 0, i);
			break;
		}
}

static void necpattr(void)
{
	i64 s = S(97 /* socket */, 2 /* AF_INET */, 1, 0, 0, 0, 0), r;
	int one = 1, got = 7;
	u32 gl = 4;

	nget("no NECP attributes: the length stays", s, 0, 64, 64);
	/* domain "ab" and account "c", with their NULs as libsystem_networkextension writes them */
	eq("set domain and account", nset(s, "\007\003\0\0\0ab\0\010\002\0\0\0c\0", 15), 0);
	nget("get: no NULs", s, "\007\002\0\0\0ab\010\001\0\0\0c", 13, 64);
	nget("get into 4 bytes: cut", s, "\007\002\0\0", 4, 4);
	eq("set the context alone", nset(s, "\015\002\0\0\0x\0", 7), 0);
	nget("the others stay; context before account", s, "\007\002\0\0\0ab\015\001\0\0\0x\010\001\0\0\0c", 19, 64);
	eq("set a domain only", nset(s, "\007\002\0\0\0d\0", 7), 0);
	nget("the rest is cleared", s, "\007\001\0\0\0d", 6, 64);
	eq("set an empty domain", nset(s, "\007\001\0\0\0\0", 6), 0);
	nget("an empty string is kept", s, "\007\0\0\0\0", 5, 64);
	eq("set a domain again", nset(s, "\007\002\0\0\0d\0", 7), 0);
	eq("set nothing", nset(s, "", 0), 0);
	nget("still there", s, 0, 6, 64);
	r = S(118, s, 0xffff, 0x1126, &got, &gl, 0);
	check("tracker mark is 0", r == 0 && got == 0 && gl == 4, r ? r : got);
	eq("set the tracker mark", S(105, s, 0xffff, 0x1126, &one, 4, 0), 0);
	r = S(118, s, 0xffff, 0x1126, &got, &gl, 0);
	check("tracker mark is 1", r == 0 && got == 1, r ? r : got);
	eq("tracker mark of two bytes: EINVAL", S(105, s, 0xffff, 0x1126, &one, 2, 0), -22);
	S(SYS_close, s, 0, 0, 0, 0, 0);
	eq("NECP attributes of no descriptor: EBADF", nset(1000, "\007\002\0\0\0d\0", 7), -9);
	eq("tracker mark of no descriptor: EBADF", S(105, 1000, 0xffff, 0x1126, &one, 4, 0), -9);
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	attrs();
	dyldinfo();
	inspect();
	delegate();
	necpattr();
	S(SYS_exit, fails, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
