/*
 * fsevents-dump: opens /dev/fsevents, clones it, does a fixed list of file operations in a directory and prints the records that the
 * kernel sends for them, one canonical line per record.  The output is the same on a Mac and on pearOS (device and inode numbers are
 * shown as labels in order of appearance, the directory as $D, the process id as self/other, the time as ">0"):
 *   Mac:      clang -o fsevents-dump fsevents-dump.c        and, as root:   ./fsevents-dump /private/tmp/fskd
 *   pearOS:   the same binary runs under darwinator (Apple's libSystem), or the freestanding build of tests/c/fsevents.c (CI).
 *   fsevents-dump [-x] [-c] [-r] [-l] [-k] [-m] [-b N] [-q DEPTH] DIR
 * -x FSEVENTS_WANT_EXTENDED_INFO, -c FSEVENTS_WANT_COMPACT_EVENTS, -r the raw bytes of each record (hex), -k hard links without the events that the Mac repeats for every name (link in the same and in another directory, unlink of a name and of the last name), -l hard links (sibling
 * events: only the Mac), -m calls that only the Mac has (clonefile, exchangedata), -b N N files in a row without reading (then the
 * queue of depth -q overflows and FSE_EVENTS_DROPPED comes).
 * BSD-2-Clause, pearOS.
 */
#ifdef FSE_FREESTANDING
/* no libSystem: Darwin system calls by number (tests/c/dsys.h) and a small printf */
#include "../c/dsys.h"
typedef signed char int8_t; typedef unsigned char uint8_t; typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t; typedef long int64_t; typedef unsigned long uint64_t; typedef long ssize_t; typedef unsigned long size_t;
typedef unsigned int mode_t; typedef int pid_t; typedef unsigned int uid_t;
#define NULL ((void *)0)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_EXCL 0x800
#define EAGAIN 35
#define POLLIN 1
struct timeval { long tv_sec; int tv_usec; int pad; };
struct pollfd { int fd; short events, revents; };
__attribute__((used)) void *memcpy(void *d, const void *s, u64 n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
__attribute__((used)) void *memset(void *d, int c, u64 n) { char *a = d; while (n--) *a++ = (char)c; return d; }
static int errno;
static i64 rv(i64 r) { if (r < 0) { errno = (int)-r; return -1; } return r; }
static size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int strncmp(const char *a, const char *b, size_t n) { while (n && *a && *a == *b) { a++; b++; n--; } return n ? (unsigned char)*a - (unsigned char)*b : 0; }
static char *strstr(const char *h, const char *n) { size_t l = strlen(n), i; for (; *h; h++) { for (i = 0; i < l && h[i] == n[i]; i++) ; if (i == l) return (char *)h; } return NULL; }
static int streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int atoi(const char *s) { int v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0'); return v; }
static int open(const char *p, int f, mode_t m) { return (int)rv(dsys(5, (i64)p, f, m, 0, 0, 0)); }
static int close(int fd) { return (int)rv(dsys(6, fd, 0, 0, 0, 0, 0)); }
static ssize_t read(int fd, void *b, size_t n) { return rv(dsys(3, fd, (i64)b, (i64)n, 0, 0, 0)); }
static ssize_t write(int fd, const void *b, size_t n) { return rv(dsys(4, fd, (i64)b, (i64)n, 0, 0, 0)); }
static ssize_t pwrite(int fd, const void *b, size_t n, long o) { return rv(dsys(154, fd, (i64)b, (i64)n, o, 0, 0)); }
static int mkdir(const char *p, mode_t m) { return (int)rv(dsys(136, (i64)p, m, 0, 0, 0, 0)); }
static int rmdir(const char *p) { return (int)rv(dsys(137, (i64)p, 0, 0, 0, 0, 0)); }
static int unlink(const char *p) { return (int)rv(dsys(10, (i64)p, 0, 0, 0, 0, 0)); }
static int rename(const char *a, const char *b) { return (int)rv(dsys(128, (i64)a, (i64)b, 0, 0, 0, 0)); }
static int chmod(const char *p, mode_t m) { return (int)rv(dsys(15, (i64)p, m, 0, 0, 0, 0)); }
static int fchmod(int fd, mode_t m) { return (int)rv(dsys(124, fd, m, 0, 0, 0, 0)); }
static int chown(const char *p, uid_t u, uid_t g) { return (int)rv(dsys(16, (i64)p, u, g, 0, 0, 0)); }
static int symlink(const char *a, const char *b) { return (int)rv(dsys(57, (i64)a, (i64)b, 0, 0, 0, 0)); }
static int link(const char *a, const char *b) { return (int)rv(dsys(9, (i64)a, (i64)b, 0, 0, 0, 0)); }
static int truncate(const char *p, long n) { return (int)rv(dsys(200, (i64)p, n, 0, 0, 0, 0)); }
static int ftruncate(int fd, long n) { return (int)rv(dsys(201, fd, n, 0, 0, 0, 0)); }
static int utimes(const char *p, const struct timeval *t) { return (int)rv(dsys(138, (i64)p, (i64)t, 0, 0, 0, 0)); }
static int futimes(int fd, const struct timeval *t) { return (int)rv(dsys(139, fd, (i64)t, 0, 0, 0, 0)); }
static int chflags(const char *p, unsigned f) { return (int)rv(dsys(34, (i64)p, f, 0, 0, 0, 0)); }
static int setxattr(const char *p, const char *n, const void *v, size_t s, unsigned pos, int o) { return (int)rv(dsys(236, (i64)p, (i64)n, (i64)v, (i64)s, pos, o)); }
static int removexattr(const char *p, const char *n, int o) { return (int)rv(dsys(238, (i64)p, (i64)n, o, 0, 0, 0)); }
static int getpid(void) { return (int)dsys(20, 0, 0, 0, 0, 0, 0); }
static uid_t getuid(void) { return (uid_t)dsys(24, 0, 0, 0, 0, 0, 0); }
static uid_t getgid(void) { return (uid_t)dsys(47, 0, 0, 0, 0, 0, 0); }
static int poll(struct pollfd *p, unsigned n, int ms) { return (int)rv(dsys(230, (i64)p, n, ms, 0, 0, 0)); }
static int gettimeofday(struct timeval *t, void *z) { return (int)rv(dsys(116, (i64)t, 0, 0, 0, 0, 0)); }
static void usleep(unsigned us) { poll(NULL, 0, (int)(us / 1000)); }
static int ioctl(int fd, unsigned long c, void *a) { return (int)rv(dsys(54, fd, (i64)c, (i64)a, 0, 0, 0)); }
#define _IOC(io, g, n, l) ((unsigned long)(io) | (((unsigned long)(l) & 0x1fff) << 16) | ((unsigned long)(g) << 8) | (n))
#define _IOW(g, n, t) _IOC(0x80000000u, g, n, sizeof(t))
#define _IOR(g, n, t) _IOC(0x40000000u, g, n, sizeof(t))
#define _IO(g, n) _IOC(0x20000000u, g, n, 0)

static void put(const char *s, size_t n) { write(1, s, n); }
static void putu(uint64_t v, unsigned base, int alt, int upper_unused)
{
	char b[32]; int i = 31; b[i] = 0;
	(void)upper_unused;
	do { b[--i] = "0123456789abcdef"[v % base]; v /= base; } while (v);
	if (alt && base == 8) b[--i] = '0';
	put(b + i, 31 - i);
}
/* %s %d %u %ld %lu %o %#o %x %02x %c %.*s %zd and %% */
static void printf(const char *f, ...)
{
	__builtin_va_list ap; __builtin_va_start(ap, f);
	for (; *f; f++) {
		int alt = 0, prec = -1, lng = 0, zpad = 0, width = 0;
		if (*f != '%') { put(f, 1); continue; }
		f++;
		if (*f == '%') { put("%", 1); continue; }
		if (*f == '#') { alt = 1; f++; }
		if (*f == '0') { zpad = 1; f++; }
		while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
		if (*f == '.') { f++; if (*f == '*') { prec = __builtin_va_arg(ap, int); f++; } }
		while (*f == 'l' || *f == 'z') { lng = 1; f++; }
		switch (*f) {
		case 's': { const char *s = __builtin_va_arg(ap, const char *); size_t n = prec >= 0 ? (size_t)prec : strlen(s); put(s, n); break; }
		case 'c': { char c = (char)__builtin_va_arg(ap, int); put(&c, 1); break; }
		case 'd': { int64_t v = lng ? __builtin_va_arg(ap, int64_t) : __builtin_va_arg(ap, int); if (v < 0) { put("-", 1); v = -v; } putu((uint64_t)v, 10, 0, 0); break; }
		case 'u': putu(lng ? __builtin_va_arg(ap, uint64_t) : __builtin_va_arg(ap, unsigned), 10, 0, 0); break;
		case 'o': putu(lng ? __builtin_va_arg(ap, uint64_t) : __builtin_va_arg(ap, unsigned), 8, alt, 0); break;
		case 'x': { unsigned v = __builtin_va_arg(ap, unsigned); if (zpad && width == 2 && v < 16) put("0", 1); putu(v, 16, 0, 0); break; }
		}
	}
	__builtin_va_end(ap);
}
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>
#include <sys/time.h>
#include <sys/clonefile.h>
#define streq(a, b) (strcmp((a), (b)) == 0)
#endif

#define	FSE_MAX_EVENTS	16
#define	FSE_ARG_STRING	2
#define	FSE_ARG_INT64	5
#define	FSE_ARG_INO	7
#define	FSE_ARG_UID	8
#define	FSE_ARG_DEV	9
#define	FSE_ARG_MODE	10
#define	FSE_ARG_GID	11
#define	FSE_ARG_FINFO	12
#define	FSE_ARG_DONE	0xb33f

typedef struct { int8_t *event_list; int32_t num_events; int32_t event_queue_depth; int32_t *fd; } clone_args;
#define	FSEVENTS_CLONE			_IOW('s', 1, clone_args)
#define	FSEVENTS_WANT_COMPACT_EVENTS	_IO('s', 101)
#define	FSEVENTS_WANT_EXTENDED_INFO	_IO('s', 102)
#define	FSEVENTS_GET_CURRENT_ID		_IOR('s', 103, uint64_t)

static const char *tnames[] = { "CREATE_FILE", "DELETE", "STAT_CHANGED", "RENAME", "CONTENT_MODIFIED", "EXCHANGE", "FINDER_INFO_CHANGED",
    "CREATE_DIR", "CHOWN", "XATTR_MODIFIED", "XATTR_REMOVED", "DOCID_CREATED", "DOCID_CHANGED", "UNMOUNT_PENDING", "CLONE", "ACTIVITY" };

static char dir[1024];
static int cfd, self, rawdump, quiet, newobj;
static uint64_t devs[64], inos[256];
static int ndevs, ninos;

/* the label of a number: the order of first appearance.  A number that a file system hands out again (an inode of a deleted file) gets a new label when a new object is
 * made (fresh): APFS never reuses its ids, so the labels of the two systems stay the same */
static int lab(uint64_t *t, int *n, uint64_t v, int max, int fresh) { int i; for (i = 0; i < *n; i++) if (t[i] == v) { if (!fresh) return i + 1; t[i] = ~0UL; } if (*n < max) t[(*n)++] = v; return *n; }

#define out(...) do { if (!quiet) printf(__VA_ARGS__); } while (0)

static void dump(const unsigned char *b, int n)
{
	int off = 0;
	while (off + 8 <= n) {
		int32_t type, pid; int start = off, rec; quiet = 0;
		memcpy(&type, b + off, 4); memcpy(&pid, b + off + 4, 4); off += 8;
		if ((type & 0xfff) == 999) { out("  EVENTS_DROPPED pid=%d\n", pid); }
		else if (pid != self) {	/* the system makes events of its own: only the ones of this process are shown */
			quiet = 1;
		} else {
			int bt = type & 0xfff, fl = (type >> 12) & 0xf;
			newobj = bt == 0 || bt == 7;
			out("  %s%s pid=%s", bt >= 0 && bt < 16 ? tnames[bt] : "?", fl ? (fl == 1 ? "+combined" : fl == 2 ? "+dropped" : "+flags") : "", "self");
		}
		for (;;) {
			uint16_t at, len;
			if (off + 2 > n) { out(" <short>"); break; }
			memcpy(&at, b + off, 2); off += 2;
			if (at == FSE_ARG_DONE) break;
			if (off + 2 > n) { out(" <short>"); break; }
			memcpy(&len, b + off, 2); off += 2;
			if (off + len > n) { out(" <short>"); break; }
			switch (at) {
			case FSE_ARG_STRING: {
				const char *s = (const char *)b + off; size_t dl = strlen(dir); const char *q = strstr(s, dir);
				if (q) out(" path[%u]=%.*s$D%s", len, (int)(q - s), s, q + dl); else out(" path[%u]=%s", len, s);
				break; }
			case FSE_ARG_DEV: { uint32_t v; memcpy(&v, b + off, 4); out(" dev%d(%u)", lab(devs, &ndevs, v, 64, 0), len); break; }
			case FSE_ARG_INO: { uint64_t v; memcpy(&v, b + off, 8); out(" ino%d(%u)", lab(inos, &ninos, v, 256, newobj), len); newobj = 0; break; }
			case FSE_ARG_MODE: { uint32_t v; memcpy(&v, b + off, 4); out(" mode=%#o(%u)", v, len); break; }
			case FSE_ARG_UID: { uint32_t v; memcpy(&v, b + off, 4); out(" uid=%u(%u)", v, len); break; }
			case FSE_ARG_GID: { uint32_t v; memcpy(&v, b + off, 4); out(" gid/docid=%u(%u)", v, len); break; }
			case FSE_ARG_INT64: { uint64_t v; memcpy(&v, b + off, 8); out(v ? " time>0(%u)" : " time=0(%u)", len); break; }
			case FSE_ARG_FINFO: { uint32_t dv, md, ud, dc; uint64_t ino; memcpy(&ino, b + off, 8); memcpy(&dv, b + off + 8, 4); memcpy(&md, b + off + 12, 4); memcpy(&ud, b + off + 16, 4); memcpy(&dc, b + off + 20, 4);
				out(" finfo(%u)[dev%d ino%d mode=%#o uid=%u doc=%u]", len, lab(devs, &ndevs, dv, 64, 0), lab(inos, &ninos, ino, 256, newobj), md, ud, dc); break; }
			default: out(" arg%u(%u)", at, len);
			}
			off += len;
		}
		rec = off - start;
		out(" bytes=%d\n", rec);
		if (rawdump) { int q; out("    raw:"); for (q = start; q < off; q++) out("%02x", b[q]); out("\n"); }
	}
	if (off != n) { quiet = 0; out("  <trailing %d bytes>\n", n - off); }
	quiet = 0;
}

static void drain(const char *label)
{
	unsigned char buf[65536];
	struct pollfd p; struct timeval t0, t1;
	p.fd = cfd; p.events = POLLIN; p.revents = 0;
	quiet = 0; out("%s\n", label);
	gettimeofday(&t0, NULL);
	for (;;) {
		long ms;
		gettimeofday(&t1, NULL);
		ms = 250 - ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000);
		if (ms <= 0) break;
		if (poll(&p, 1, (int)ms) > 0) {
			ssize_t n = read(cfd, buf, sizeof(buf));
			if (n > 0) { dump(buf, (int)n); continue; }
			if (n < 0 && errno != EAGAIN) { out("  read error %d\n", errno); return; }
		}
	}
}

/* "burstN" */
static const char *bname(int i) { static char b[16] = "burst"; int l = 5, v = i; char t[8]; int tl = 0; if (v == 0) t[tl++] = '0'; while (v) { t[tl++] = '0' + v % 10; v /= 10; } while (tl) b[l++] = t[--tl]; b[l] = 0; return b; }

static char *P(const char *n) { static char b[4][1100]; static int i; size_t k = 0, j; i = (i + 1) & 3; for (j = 0; dir[j]; j++) b[i][k++] = dir[j]; b[i][k++] = '/'; for (j = 0; n[j]; j++) b[i][k++] = n[j]; b[i][k] = 0; return b[i]; }

int main(int argc, char **argv)
{
	int8_t list[FSE_MAX_EVENTS]; clone_args ca; int fd, i, ext = 0, comp = 0, depth = 4096, fdc = -1, f, macops = 0, burst = 0, hl = 0, hk = 0;
	struct timeval tv[2] = { { 1000000, 0 }, { 1000000, 0 } };
	char *d = NULL; size_t k;
	for (i = 1; i < argc; i++) {
		if (streq(argv[i], "-r")) rawdump = 1; else if (streq(argv[i], "-x")) ext = 1; else if (streq(argv[i], "-c")) comp = 1;
		else if (streq(argv[i], "-m")) macops = 1; else if (streq(argv[i], "-l")) hl = 1; else if (streq(argv[i], "-k")) hk = 1;
		else if (streq(argv[i], "-b") && i + 1 < argc) burst = atoi(argv[++i]);
		else if (streq(argv[i], "-q") && i + 1 < argc) depth = atoi(argv[++i]); else d = argv[i];
	}
	if (!d) { out("usage: fsevents-dump [-x] [-c] [-r] [-l] [-k] [-m] [-b N] [-q depth] DIR\n"); return 2; }
	for (k = 0; d[k] && k < sizeof(dir) - 1; k++) dir[k] = d[k];
	dir[k] = 0;
	self = getpid();
	mkdir(dir, 0755);
	fd = open("/dev/fsevents", O_RDONLY, 0);
	if (fd < 0) { out("open /dev/fsevents failed %d\n", errno); return 1; }
	for (i = 0; i < FSE_MAX_EVENTS; i++) list[i] = 1;
	ca.event_list = list; ca.num_events = FSE_MAX_EVENTS; ca.event_queue_depth = depth; ca.fd = &fdc;
	if (ioctl(fd, FSEVENTS_CLONE, &ca) < 0) { out("FSEVENTS_CLONE failed %d\n", errno); return 1; }
	cfd = fdc;
	if (ext && ioctl(cfd, FSEVENTS_WANT_EXTENDED_INFO, NULL) < 0) out("WANT_EXTENDED_INFO failed %d\n", errno);
	if (comp && ioctl(cfd, FSEVENTS_WANT_COMPACT_EVENTS, NULL) < 0) out("WANT_COMPACT_EVENTS failed %d\n", errno);
	{ uint64_t id = 0; out("get_current_id: %s\n", ioctl(cfd, FSEVENTS_GET_CURRENT_ID, &id) == 0 ? "ok" : "error"); }
	drain("settle");
	{ char small[100]; ssize_t r = read(cfd, small, sizeof(small)); out("read of 100 bytes: %ld errno %d\n", (long)r, r < 0 ? errno : 0); }

	f = open(P("a"), O_CREAT | O_WRONLY, 0644); drain("open O_CREAT a");
	write(f, "hello", 5); drain("write a (before close)");
	close(f); drain("close a (after write)");
	f = open(P("a"), O_RDONLY, 0); close(f); drain("open+close a read only");
	chmod(P("a"), 0600); drain("chmod a 0600");
	chmod(P("a"), 0600); drain("chmod a 0600 again (coalesced?)");
	chown(P("a"), getuid(), getgid()); drain("chown a");
	rename(P("a"), P("b")); drain("rename a b (b new)");
	f = open(P("c"), O_CREAT | O_WRONLY, 0644); close(f); drain("create c");
	rename(P("b"), P("c")); drain("rename b c (c exists)");
	mkdir(P("d"), 0755); drain("mkdir d");
	symlink("c", P("d/s")); drain("symlink d/s");
	setxattr(P("c"), "user.test", "v", 1, 0, 0); drain("setxattr c");
	removexattr(P("c"), "user.test", 0); drain("removexattr c");
	truncate(P("c"), 0); drain("truncate c 0");
	utimes(P("c"), tv); drain("utimes c");
	f = open(P("c"), O_WRONLY | 0x400, 0); close(f); drain("open O_TRUNC c + close");
	f = open(P("c"), O_WRONLY, 0); ftruncate(f, 10); drain("ftruncate c"); fchmod(f, 0640); drain("fchmod c");
	futimes(f, tv); drain("futimes c"); pwrite(f, "x", 1, 0); close(f); drain("pwrite + close c");
	chflags(P("c"), 0); drain("chflags c 0");
	mkdir(P("e"), 0755); mkdir(P("e/f"), 0755); drain("mkdir e e/f");
	rename(P("e"), P("g")); drain("rename dir e g");
	unlink(P("d/s")); drain("unlink d/s (symlink)");
	unlink(P("c")); drain("unlink c");
	rmdir(P("g/f")); rmdir(P("g")); drain("rmdir g/f g");
	rmdir(P("d")); drain("rmdir d");
	f = open(P("x"), O_CREAT | O_EXCL | O_WRONLY, 0600); close(f); drain("create x O_EXCL");
	f = open(P("x"), O_CREAT | O_WRONLY, 0600); close(f); drain("open O_CREAT x existing");
	unlink(P("x")); drain("unlink x");
	/* equal events in a row are one (coalescing); a symbolic link in the path is resolved; chmod through a link changes the target */
	f = open(P("z"), O_CREAT | O_WRONLY, 0644); close(f); drain("create z");
	utimes(P("z"), tv); utimes(P("z"), tv); utimes(P("z"), tv); drain("utimes z x3 in a row (one event)");
	chmod(P("z"), 0600); chmod(P("z"), 0600); drain("chmod z x2 in a row (two events)");
	mkdir(P("real"), 0755); symlink("real", P("lnk")); drain("mkdir real, symlink lnk");
	f = open(P("lnk/f"), O_CREAT | O_WRONLY | 0x400, 0644); close(f); drain("open lnk/f O_CREAT|O_TRUNC (path through a link)");
	chmod(P("lnk"), 0700); drain("chmod lnk (through the link: the directory real)");
	rename(P("lnk/f"), P("real/f2")); drain("rename lnk/f real/f2");
	unlink(P("lnk/f2")); unlink(P("lnk")); rmdir(P("real")); unlink(P("z")); drain("unlink lnk/f2, lnk, rmdir real, unlink z");
	if (hl) {	/* hard links: the Mac sends the event for every name of the file, pearOS only for the one that was used */
		f = open(P("h1"), O_CREAT | O_WRONLY, 0644); close(f); mkdir(P("hd"), 0755); drain("create h1, mkdir hd");
		link(P("h1"), P("hd/h2")); drain("link h1 hd/h2");
		setxattr(P("h1"), "user.test", "v", 1, 0, 0); drain("setxattr h1 (has two names)");
		unlink(P("hd/h2")); drain("unlink hd/h2");
		unlink(P("h1")); rmdir(P("hd")); drain("unlink h1, rmdir hd");
	}
	if (hk) {
		f = open(P("k1"), O_CREAT | O_WRONLY, 0644); close(f); mkdir(P("kd"), 0755); drain("create k1, mkdir kd");
		link(P("k1"), P("k2")); drain("link k1 k2 (same directory)");
		link(P("k1"), P("kd/k3")); drain("link k1 kd/k3 (another directory)");
		unlink(P("k2")); drain("unlink k2 (a name of three)");
		unlink(P("kd/k3")); drain("unlink kd/k3 (a name of two)");
		unlink(P("k1")); drain("unlink k1 (the last name of a file that had three)");
		rmdir(P("kd")); drain("rmdir kd");
	}
#ifndef FSE_FREESTANDING
	if (macops) {
		f = open(P("m1"), O_CREAT | O_WRONLY, 0644); close(f); drain("create m1");
		clonefile(P("m1"), P("m3"), 0); drain("clonefile m1 m3");
		unlink(P("m1")); unlink(P("m3")); drain("unlink m1 m3");
	}
#endif
	if (burst) {
		for (i = 0; i < burst; i++) { f = open(P(bname(i)), O_CREAT | O_WRONLY, 0644); close(f); }
		usleep(100000);
		drain("burst");
		for (i = 0; i < burst; i++) unlink(P(bname(i)));
	}
	out("done\n");
	return 0;
}
