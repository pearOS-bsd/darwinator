/*
 * sysctlfcntl: the sysctls that programs read about the machine and the fcntl commands on files, with the types, sizes and errors of
 * macOS 26.7.2.  One source for both systems:
 *   on a Mac:        clang -o sysctlfcntl tests/c/sysctlfcntl.c && ./sysctlfcntl
 *   on darwinator:   sh tests/build-c.sh sysctlfcntl "" tests/c/sysctlfcntl.c && ./sysctlfcntl      (no libSystem)
 * It exits with the number of failures.
 */
typedef unsigned long long u64_;
typedef long long i64_;

#ifdef __APPLE__
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
static i64_ R(i64_ r) { return r == -1 ? -(i64_)errno : r; }
static i64_ sc_byname(const char *n, void *old, u64_ *len, void *new, u64_ newlen)
{ size_t l = len ? (size_t)*len : 0; int r = sysctlbyname(n, old, len ? &l : 0, new, (size_t)newlen); i64_ v = R(r); if (len) *len = l; return v; }
static i64_ sc_sysctl(int *mib, int n, void *old, u64_ *len)
{ size_t l = (size_t)*len; int r = sysctl(mib, (unsigned)n, old, &l, 0, 0); i64_ v = R(r); *len = l; return v; }
#define	sc_fcntl(fd, cmd, arg)	R(fcntl(fd, cmd, (void *)(arg)))
static i64_ sc_open(const char *p, int f) { return R(open(p, f, 0644)); }
#define	sc_close	close
#define	sc_write(a, b, c)	R(write(a, b, c))
#define	sc_pread(a, b, c, d)	R(pread(a, b, c, d))
#define	sc_unlink	unlink
#define	sc_socket()	socket(1, 1, 0)
#define	sc_getuid	getuid
static i64_ sc_size(int fd) { struct stat s; return fstat(fd, &s) == 0 ? s.st_size : -1; }
static void finish(int n) { _exit(n); }
#else
#include "dsys.h"
static i64_ sc_byname(const char *n, void *old, u64_ *len, void *new, u64_ newlen)
{ u64_ l = 0; while (n[l]) l++; return dsys(274, (i64)n, (i64)l, (i64)old, (i64)len, (i64)new, (i64)newlen); }
static i64_ sc_sysctl(int *mib, int n, void *old, u64_ *len) { return dsys(202, (i64)mib, n, (i64)old, (i64)len, 0, 0); }
#define	sc_fcntl(fd, cmd, arg)	dsys(92, fd, cmd, (i64)(arg), 0, 0, 0)
#define	sc_open(p, f)	dsys(SYS_open, (i64)(p), f, 0644, 0, 0, 0)
#define	sc_close(fd)	dsys(SYS_close, fd, 0, 0, 0, 0, 0)
#define	sc_write(a, b, c)	dsys(SYS_write, a, (i64)(b), c, 0, 0, 0)
#define	sc_pread(a, b, c, d)	dsys(153, a, (i64)(b), c, d, 0, 0)
#define	sc_unlink(p)	dsys(SYS_unlink, (i64)(p), 0, 0, 0, 0, 0)
#define	sc_socket()	dsys(97, 1, 1, 0, 0, 0, 0)
#define	sc_getuid()	dsys(SYS_getuid, 0, 0, 0, 0, 0, 0)
static i64_ sc_size(int fd) { struct dstat64 s; return dsys(339 /* fstat64 */, fd, (i64)&s, 0, 0, 0, 0) == 0 ? s.st_size : -1; }
static void finish(int n) { dsys(SYS_exit, n, 0, 0, 0, 0, 0); }
#endif

#define	E_PERM		1
#define	E_NOENT		2
#define	E_BADF		9
#define	E_NOMEM		12
#define	E_ACCES		13
#define	E_INVAL		22
#define	E_NOTTY		25
#define	E_NOSPC		28
#define	E_RANGE		34
#define	E_NOTSUP	45

static int failures;

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int same(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static int has(const char *s, const char *w)
{ for (; *s; s++) { int i = 0; while (w[i] && s[i] == w[i]) i++; if (!w[i]) return 1; } return 0; }

static void out(const char *s) { sc_write(1, s, slen(s)); }

static void
num(i64_ v)
{
	char b[24];
	int i = sizeof(b), neg = v < 0;
	u64_ u = neg ? -(u64_)v : (u64_)v;

	b[--i] = 0;
	do b[--i] = '0' + u % 10; while ((u /= 10) != 0);
	if (neg) b[--i] = '-';
	out(b + i);
}

static void
check(const char *what, const char *name, int ok, i64_ got)
{
	out(ok ? "ok   " : "FAIL ");
	out(what);
	out(name);
	if (!ok) {
		out(" (got ");
		num(got);
		out(")");
		failures++;
	}
	out("\n");
}

static union { char c[1024]; int i[256]; u64_ q[128]; } u;

static i64_
get(const char *name, u64_ *len)
{
	int i;

	for (i = 0; i < 1024; i++)
		((volatile char *)u.c)[i] = 0;
	*len = sizeof(u);
	return sc_byname(name, u.c, len, 0, 0);
}

static void
ints(const char *name, i64_ min)
{
	u64_ len;
	i64_ r = get(name, &len);

	check("int ", name, r == 0 && len == 4 && u.i[0] >= min, r ? r : len != 4 ? (i64_)len : u.i[0]);
}

static void
quads(const char *name, u64_ min)
{
	u64_ len;
	i64_ r = get(name, &len);

	check("64 bit ", name, r == 0 && len == 8 && u.q[0] >= min, r ? r : len != 8 ? (i64_)len : (i64_)u.q[0]);
}

static void
strs(const char *name, const char *want)
{
	u64_ len;
	i64_ r = get(name, &len);

	check("string ", name, r == 0 && len == (u64_)slen(u.c) + 1 && (want == 0 || same(u.c, want)), r ? r : (i64_)len);
}

static void
blob(const char *name, u64_ size)
{
	u64_ len;
	i64_ r = get(name, &len);

	check("size of ", name, r == 0 && len == size, r ? r : (i64_)len);
}

static void
shortbuf(const char *name, u64_ room, i64_ want, u64_ wantlen)
{
	u64_ len = room;
	i64_ r = sc_byname(name, u.c, &len, 0, 0);

	check("short buffer ", name, r == want && len == wantlen, r != want ? r : (i64_)len);
}

static void
numeric(const char *what, int a, int b, u64_ size)
{
	int mib[2];
	u64_ len = sizeof(u);
	i64_ r;

	mib[0] = a; mib[1] = b;
	r = sc_sysctl(mib, 2, u.c, &len);
	check("numeric ", what, r == 0 && (size == 0 || len == size), r ? r : (i64_)len);
}

#ifdef __x86_64__
static const struct { const char *name; int type; const char *fmt; } formats[] = { { "hw.cputype", 2, "I" }, { "hw.memsize", 4, "Q" },
    { "hw.machine", 3, "A" }, { "machdep.cpu.brand_string", 3, "A" }, { "machdep.cpu.feature_bits", 4, "IU" }, { "vm.loadavg", 5, "S,loadavg" },
    { "vm.swapusage", 5, "S,xsw_usage" }, { "kern.boottime", 5, "S,timeval" }, { "kern.clockrate", 5, "S,clockinfo" },
    { "kern.uuid", 3, "A" }, { "hw.cacheconfig", 5, "Q" } };

static void
sysctls(void)
{
	static const char *const pos[] = { "hw.ncpu", "hw.activecpu", "hw.physicalcpu", "hw.physicalcpu_max", "hw.logicalcpu", "hw.logicalcpu_max",
	    "hw.packages", "hw.nperflevels", "hw.perflevel0.physicalcpu", "hw.perflevel0.logicalcpu", "hw.perflevel0.l1dcachesize",
	    "hw.perflevel0.l2cachesize", "hw.perflevel0.cpusperl2", "hw.cputype", "hw.cpusubtype", "hw.cpu64bit_capable",
	    "kern.maxvnodes", "kern.maxproc", "kern.maxfiles", "kern.maxfilesperproc", "kern.maxprocperuid", "kern.ngroups", "kern.job_control",
	    "kern.saved_ids", "kern.posix1version", "kern.argmax", "kern.stack_size", "sysctl.proc_native", "vm.pagesize", "vm.vm_page_free_target",
	    "vm.page_free_count", "machdep.cpu.thread_count", "machdep.cpu.core_count", "machdep.cpu.logical_per_package",
	    "machdep.cpu.cores_per_package", "machdep.cpu.family", "machdep.cpu.signature", "machdep.cpu.max_basic",
	    "machdep.cpu.cache.linesize", "machdep.cpu.cache.size", "machdep.cpu.address_bits.physical", "machdep.cpu.address_bits.virtual" };
	static const char *const any[] = { "kern.securelevel", "kern.hostid", "kern.netboot", "kern.safeboot", "kern.singleuser", "kern.secure_kernel",
	    "kern.hv_support", "kern.hv_vmm_present", "kern.willshutdown", "kern.memorystatus_level", "vm.memory_pressure", "vm.page_speculative_count",
	    "vm.page_free_wanted", "vm.page_reusable_count", "hw.cpufamily", "hw.cpusubfamily", "hw.engineering_sample", "hw.serialdebugmode",
	    "hw.features.allows_security_research", "hw.optional.avx2_0", "hw.optional.avx512vbmi", "machdep.cpu.model", "machdep.cpu.extmodel",
	    "machdep.cpu.extfamily", "machdep.cpu.stepping", "machdep.cpu.brand", "machdep.cpu.microcode_version", "machdep.cpu.processor_flag",
	    "machdep.cpu.mwait.linesize_min", "machdep.cpu.mwait.extensions", "machdep.cpu.thermal.sensor",
	    "machdep.cpu.thermal.invariant_APIC_timer", "machdep.cpu.thermal.energy_policy", "machdep.cpu.arch_perf.version",
	    "machdep.cpu.arch_perf.events", "machdep.cpu.tsc_ccc.numerator", "machdep.cpu.leaf7_feature_bits_edx", "machdep.cpu.max_ext" };
	unsigned i;
	u64_ len;
	i64_ r;
	int v = 1;

	for (i = 0; i < sizeof(pos) / sizeof(pos[0]); i++)
		ints(pos[i], 1);
	for (i = 0; i < sizeof(any) / sizeof(any[0]); i++) {
		r = get(any[i], &len);
		check("int ", any[i], r == 0 && len == 4, r ? r : (i64_)len);
	}
	quads("hw.memsize", 1 << 26);
	quads("hw.memsize_usable", 1 << 26);
	quads("hw.pagesize", 4096);
	quads("hw.pagesize32", 4096);
	quads("hw.cpufrequency", 100000000);
	quads("hw.cpufrequency_max", 100000000);
	quads("hw.cpufrequency_min", 100000000);
	quads("hw.busfrequency", 1000000);
	quads("hw.tbfrequency", 1000000000);
	quads("hw.cachelinesize", 32);
	quads("hw.l1icachesize", 4096);
	quads("hw.l1dcachesize", 4096);
	quads("hw.l2cachesize", 65536);
	quads("machdep.tsc.frequency", 100000000);
	quads("machdep.cpu.feature_bits", 1);
	quads("machdep.cpu.extfeature_bits", 1);
	quads("machdep.cpu.leaf7_feature_bits", 0);
	quads("kern.usrstack64", 1 << 20);
	quads("vm.page_purgeable_count", 0);
	strs("hw.machine", "x86_64");
	strs("hw.model", 0);
	strs("hw.product", 0);
	strs("hw.target", 0);
	strs("hw.targettype", "Mac");
	strs("hw.perflevel0.name", "Standard");
	strs("hw.jetsam_properties_product_type", "Mac");
	strs("machdep.cpu.vendor", 0);
	strs("machdep.cpu.brand_string", 0);
	strs("machdep.cpu.features", 0);
	check("", "machdep.cpu.features names SSE2", has(u.c, "SSE2"), 0);
	strs("machdep.cpu.extfeatures", 0);
	check("", "machdep.cpu.extfeatures names EM64T", has(u.c, "EM64T"), 0);
	strs("machdep.cpu.leaf7_features", 0);
	strs("kern.osrelease", "25.6.0");
	strs("kern.nisdomainname", "");
	strs("kern.bootargs", 0);
	strs("kern.osreleasetype", "User");
	strs("kern.osproductversioncompat", "");
	strs("kern.uuid", 0);
	check("", "kern.uuid has the form of a UUID", slen(u.c) == 36 && u.c[8] == '-' && u.c[23] == '-', slen(u.c));
	strs("kern.kernelcacheuuid", 0);
	blob("vm.loadavg", 24);
	check("", "vm.loadavg scale 2048", u.q[2] == 2048, (i64_)u.q[2]);
	blob("vm.swapusage", 32);
	blob("kern.boottime", 16);
	blob("kern.sleeptime", 16);
	blob("kern.waketime", 16);
	blob("kern.clockrate", 20);
	blob("hw.cacheconfig", 80);
	blob("hw.cachesize", 80);
	blob("machdep.cpu.xsave.extended_state", 16);

	r = get("hw.none", &len);
	check("", "unknown name is ENOENT", r == -E_NOENT, r);
	r = get("user.cs_path", &len);
	check("", "user.cs_path has no name in the kernel", r == -E_NOENT, r);
	r = sc_byname("hw.ncpu", 0, 0, &v, sizeof(v));
	check("", "writing hw.ncpu is EPERM", r == -E_PERM, r);

	get("hw.memsize", &len);
	if (u.q[0] > 0x7fffffff)	/* a value that fits an int is given as one */
		shortbuf("hw.memsize", 4, -E_RANGE, 4);
	shortbuf("kern.usrstack64", 4, -E_RANGE, 4);
	shortbuf("hw.pagesize", 4, 0, 4);
	shortbuf("hw.cpufrequency", 4, -E_NOMEM, 0);
	shortbuf("hw.l2cachesize", 4, -E_NOMEM, 0);
	shortbuf("hw.ncpu", 2, -E_NOMEM, 0);
	shortbuf("hw.ncpu", 8, 0, 4);
	shortbuf("kern.ostype", 3, -E_NOMEM, 0);
	shortbuf("kern.uuid", 10, -E_NOMEM, 0);
	shortbuf("machdep.cpu.brand_string", 5, -E_NOMEM, 0);
	shortbuf("vm.loadavg", 8, -E_NOMEM, 0);

	for (i = 0; i < sizeof(formats) / sizeof(formats[0]); i++) {	/* what sysctl(8) asks before it prints a value: {0,4,oid}, kind and format */
		int q[14], cnt = 0;

#ifdef __APPLE__
		size_t l = 12;

		if (sysctlnametomib(formats[i].name, q + 2, &l) == 0)
			cnt = (int)l;
#else
		int nm[2] = { 0, 3 };
		u64_ n = 12 * sizeof(int);

		if (dsys(202, (i64)nm, 2, (i64)(q + 2), (i64)&n, (i64)formats[i].name, slen(formats[i].name)) == 0)
			cnt = (int)(n / sizeof(int));
#endif
		q[0] = 0; q[1] = 4;
		len = sizeof(u);
		r = sc_sysctl(q, cnt + 2, u.c, &len);
		check("kind and format of ", formats[i].name, r == 0 && (u.i[0] & 0xf) == formats[i].type && same(u.c + 4, formats[i].fmt),
		    r ? r : u.i[0]);
	}

	numeric("HW_MACHINE", 6, 1, 7);
	numeric("HW_MODEL", 6, 2, 0);
	numeric("HW_PHYSMEM", 6, 5, 4);
	numeric("HW_USERMEM", 6, 6, 4);
	numeric("HW_PAGESIZE is an int", 6, 7, 4);
	numeric("HW_EPOCH", 6, 10, 4);
	numeric("HW_VECTORUNIT", 6, 13, 4);
	numeric("HW_BUS_FREQ", 6, 14, 4);
	numeric("HW_CPU_FREQ", 6, 15, 4);
	numeric("HW_CACHELINE", 6, 16, 4);
	numeric("HW_L1ICACHESIZE", 6, 17, 4);
	numeric("HW_L1DCACHESIZE", 6, 18, 4);
	numeric("HW_L2SETTINGS", 6, 19, 4);
	numeric("HW_L2CACHESIZE", 6, 20, 4);
	numeric("HW_TB_FREQ", 6, 23, 4);
	numeric("HW_MEMSIZE", 6, 24, 8);
	numeric("HW_AVAILCPU", 6, 25, 4);
	numeric("HW_PRODUCT", 6, 27, 0);
	numeric("KERN_OSREV", 1, 3, 4);
	numeric("KERN_CLOCKRATE", 1, 12, 20);
	numeric("KERN_NGROUPS", 1, 18, 4);
	numeric("KERN_USRSTACK64", 1, 59, 8);
	numeric("VM_LOADAVG", 2, 2, 24);
	numeric("VM_SWAPUSAGE", 2, 5, 32);
}

#else
/* the names of an Apple silicon Mac are others: only what both have */
static void
sysctls(void)
{
	u64_ len;
	i64_ r;

	ints("hw.ncpu", 1);
	ints("hw.physicalcpu", 1);
	ints("hw.cputype", 1);
	quads("hw.memsize", 1 << 26);
	quads("hw.pagesize", 4096);
	strs("hw.machine", "arm64");
	strs("kern.osrelease", "25.6.0");
	strs("kern.uuid", 0);
	blob("vm.loadavg", 24);
	numeric("HW_PAGESIZE is an int", 6, 7, 4);
	numeric("VM_LOADAVG", 2, 2, 24);
	r = get("hw.none", &len);
	check("", "unknown name is ENOENT", r == -E_NOENT, r);
	shortbuf("hw.pagesize", 4, 0, 4);
	shortbuf("kern.uuid", 10, -E_NOMEM, 0);
}
#endif

struct fstore_ { unsigned flags; int posmode; i64_ offset, length, bytesalloc; };
struct punch_ { unsigned flags, reserved; i64_ offset, length; };
struct radvisory_ { i64_ offset; int count; };
struct __attribute__((packed, aligned(4))) log2phys_ { unsigned flags; i64_ contigbytes, devoffset; };

static char data[8192];

static void
prealloc(int fd, unsigned flags, int mode, i64_ off, i64_ length, i64_ want, i64_ bytes)
{
	struct fstore_ f = { flags, mode, off, length, -7 };
	i64_ r = sc_fcntl(fd, 42, &f);

	check("F_PREALLOCATE ", want ? "error" : "answer", r == want && f.bytesalloc == bytes, r != want ? r : f.bytesalloc);
}

static void
punch(int fd, unsigned flags, i64_ off, i64_ length, i64_ want)
{
	struct punch_ p = { flags, 0, off, length };
	i64_ r = sc_fcntl(fd, 99, &p);

	check("F_PUNCHHOLE ", want ? "error" : "answer", r == want, r);
}

static void
fc(const char *what, i64_ r, i64_ want)
{
	check("fcntl ", what, r == want, r);
}

static void
fcntls(void)
{
	const char *path = "/var/tmp/sysctlfcntl.tmp";
	struct radvisory_ ra = { 0, 4096 };
	struct log2phys_ l = { 0, 0, 0 };
	i64_ size = 100000, r;
	int fd, ro, s, i;

	for (i = 0; i < 8192; i++)
		((volatile char *)data)[i] = 'x';
	sc_unlink(path);
	fd = sc_open(path, 2 | 0x200);		/* O_RDWR | O_CREAT */
	for (i = 0; i < 8; i++)
		sc_write(fd, data, sizeof(data));
	ro = sc_open(path, 0);
	s = sc_socket();
	check("", "a file and a socket to work on", fd >= 0 && ro >= 0 && s >= 0, fd);

	prealloc(fd, 2, 3, 0, 1000000, 0, 1000000);	/* F_ALLOCATECONTIG, F_PEOFPOSMODE */
	prealloc(fd, 4, 3, 0, 100, 0, 100);		/* F_ALLOCATEALL */
	check("", "F_PREALLOCATE leaves the size of the file", sc_size(fd) == 65536, sc_size(fd));
	prealloc(fd, 0, 3, 5, 100, -E_INVAL, -7);
	prealloc(fd, 0, 4, 0, 100, -E_INVAL, -7);
	prealloc(fd, 0, 0, 0, 100, -E_INVAL, -7);
	prealloc(fd, 0, 3, 0, 0, 0, 0);
	prealloc(fd, 0, 3, 0, -1, -E_INVAL, 0);
	prealloc(fd, 4, 3, 0, 1LL << 50, -E_NOSPC, 0);
	prealloc(ro, 0, 3, 0, 100, -E_BADF, -7);
	prealloc(s, 0, 3, 0, 100, -E_BADF, -7);

	punch(fd, 0, 0, 4096, 0);
	r = sc_pread(fd, data, 8192, 0);
	check("", "the hole reads as zeros, the rest is there", r == 8192 && data[0] == 0 && data[4095] == 0 && data[4096] == 'x', r);
	check("", "F_PUNCHHOLE leaves the size of the file", sc_size(fd) == 65536, sc_size(fd));
	punch(fd, 0, 1, 4096, -E_INVAL);
	punch(fd, 0, 4096, 1, -E_INVAL);
	punch(fd, 0, -4096, 4096, -E_INVAL);
	punch(fd, 1, 0, 4096, -E_PERM);
	punch(fd, 0, 0, 0, 0);
	punch(fd, 0, 61440, 65536, 0);
	punch(ro, 0, 0, 4096, -E_PERM);

	fc("F_FULLFSYNC", sc_fcntl(fd, 51, 0), 0);
	fc("F_BARRIERFSYNC", sc_fcntl(fd, 85, 0), 0);
	fc("F_BARRIERFSYNC of a file open for reading", sc_fcntl(ro, 85, 0), 0);
	fc("F_BARRIERFSYNC of a socket is EBADF", sc_fcntl(s, 85, 0), -E_BADF);
	fc("F_FULLFSYNC of a socket is EBADF", sc_fcntl(s, 51, 0), -E_BADF);
	fc("F_FLUSH_DATA", sc_fcntl(fd, 40, 0), 0);
	fc("F_SETSIZE (root only)", sc_fcntl(fd, 43, &size), sc_getuid() == 0 ? 0 : -E_ACCES);
	fc("F_RDADVISE", sc_fcntl(fd, 44, &ra), 0);
	ra.offset = -1;
	fc("F_RDADVISE with a negative offset", sc_fcntl(fd, 44, &ra), -E_INVAL);
	fc("F_RDADVISE of a socket", sc_fcntl(s, 44, &ra), -E_BADF);
	fc("F_RDAHEAD", sc_fcntl(fd, 45, 0), 0);
	fc("F_RDAHEAD of a socket", sc_fcntl(s, 45, 0), -E_BADF);
	fc("F_NOCACHE", sc_fcntl(fd, 48, 1), 0);
	fc("F_NOCACHE of a socket", sc_fcntl(s, 48, 1), -E_BADF);
	fc("F_SINGLE_WRITER", sc_fcntl(fd, 76, 1), 0);
	r = sc_fcntl(ro, 49, &l);		/* at the start of the file */
	check("fcntl ", "F_LOG2PHYS (ENOTSUP where the file system cannot say)", r == 0 || r == -E_NOTSUP, r);	/* the block was punched: a hole is -1 */
	l.contigbytes = 4096; l.devoffset = 8192;
	r = sc_fcntl(fd, 65, &l);
	check("fcntl ", "F_LOG2PHYS_EXT", r == 0 ? l.contigbytes > 0 && l.contigbytes <= 4096 : r == -E_NOTSUP, r);
	fc("F_GETPROTECTIONCLASS is class C", sc_fcntl(fd, 63, 0), 3);
	fc("F_SETPROTECTIONCLASS", sc_fcntl(fd, 64, 4), 0);
	fc("F_SETPROTECTIONCLASS of no class", sc_fcntl(fd, 64, 99), -E_INVAL);
	fc("F_GETPROTECTIONCLASS of a socket", sc_fcntl(s, 63, 0), -E_BADF);
	fc("F_SETNOSIGPIPE of a socket", sc_fcntl(s, 73, 1), 0);
	fc("F_GETNOSIGPIPE of a socket", sc_fcntl(s, 74, 0), 1);
	fc("an unknown command on a file is ENOTTY", sc_fcntl(fd, 200, 0), -E_NOTTY);
	fc("an unknown command on a socket is EBADF", sc_fcntl(s, 200, 0), -E_BADF);
	sc_close(fd);
	sc_close(ro);
	sc_close(s);
	sc_unlink(path);
}

#ifdef __APPLE__
int
main(void)
#else
void cmain(void)
#endif
{
	sysctls();
	fcntls();
	out(failures ? "FAIL " : "ok   ");
	num(failures);
	out(" failures\n");
	finish(failures);
#ifdef __APPLE__
	return 0;
#endif
}

#ifndef __APPLE__
#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
#endif
