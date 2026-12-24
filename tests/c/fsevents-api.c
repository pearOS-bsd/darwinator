/*
 * fsevents-api: the parts of /dev/fsevents that a list of file operations does not show: the event list of a watcher, the device filter,
 * two watchers at a time, the current id, poll, the limits, the answers to wrong requests, the queue that overflows.  A freestanding
 * Mach-O program with the Darwin convention (no libSystem); prints "ok NAME" or "FAIL NAME (detail)", the exit status is the number of
 * failures.  Run as root.  What xnu answers is in bsd/vfs/vfs_fsevents.c (fseventsioctl, fseventsf_ioctl, fmod_watch).
 */
#include "dsys.h"

__attribute__((used)) void *memcpy(void *d, const void *s, u64 n) { char *a = d; const char *b = s; while (n--) *a++ = *b++; return d; }
__attribute__((used)) void *memset(void *d, int c, u64 n) { char *a = d; while (n--) *a++ = (char)c; return d; }

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static void num(i64 v)
{
	char b[24]; int i = 23; int neg = v < 0; u64 u = neg ? -(u64)v : (u64)v;
	b[i] = 0;
	do { b[--i] = '0' + u % 10; u /= 10; } while (u);
	if (neg) b[--i] = '-';
	out(b + i);
}
static int fails;
static void check(const char *name, int cond, i64 detail)
{
	if (cond) { out("ok   "); out(name); out("\n"); }
	else { out("FAIL "); out(name); out(" ("); num(detail); out(")\n"); fails++; }
}

#define	S(n, a, b, c, d, e, f)	dsys(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))
#define	SYS_mkdir	136
#define	SYS_rmdir	137
#define	SYS_chmod	15
#define	SYS_rename	128
#define	SYS_ioctl	54
#define	SYS_poll	230
#define	SYS_fstat64	339
#define	SYS_fsync	95
#define	SYS_fork	2
#define	SYS_wait4	7
#define	ENOTTY		25
#define	EINVAL		22
#define	ENOSPC		28
#define	FSE_MAX		16
#define	DONE		0xb33f
#define	CLONE		0x80187301UL
#define	DEVFILTER	0x800c7364UL
#define	EXTENDED	0x20007366UL
#define	CURRENT_ID	0x40087367UL

struct clone_args { signed char *list; int nev; int depth; int *fd; };
struct pollfd { int fd; short events, revents; };
struct dkev { u64 ident; short filter; unsigned short flags; unsigned fflags; i64 data; u64 udata; };	/* Darwin's struct kevent: 32 bytes */
struct dtv { i64 sec; int usec; int pad; };

static const char *D = "/private/tmp/fska";

static void path(char *b, const char *n)
{
	u64 i = 0, j = 0;
	while (D[i]) { b[i] = D[i]; i++; }
	b[i++] = '/';
	while (n[j]) b[i++] = n[j++];
	b[i] = 0;
}

/* a clone: every type reported except those named in IGNORE (a bit mask of types) */
static int clone_with(unsigned ignore, int depth, int nev)
{
	signed char list[FSE_MAX]; struct clone_args ca; int fd = S(SYS_open, "/dev/fsevents", 0, 0, 0, 0, 0), cfd = -1, i;
	for (i = 0; i < FSE_MAX; i++) list[i] = (ignore >> i) & 1 ? 0 : 1;
	ca.list = list; ca.nev = nev; ca.depth = depth; ca.fd = &cfd;
	if (fd < 0 || S(SYS_ioctl, fd, CLONE, &ca, 0, 0, 0) < 0) return -1;
	S(SYS_close, fd, 0, 0, 0, 0, 0);
	return cfd;
}

/* read what is there (poll first: reading an empty queue blocks) into BUF; returns the length, 0 when nothing came within MS */
static int get(int cfd, unsigned char *buf, int len, int ms)
{
	struct pollfd p = { cfd, 1, 0 };
	i64 r = S(SYS_poll, &p, 1, ms, 0, 0, 0);
	if (r <= 0) return 0;
	r = S(SYS_read, cfd, buf, len, 0, 0, 0);
	return r < 0 ? (int)r : (int)r;
}

/* the types of the records in BUF as a bit mask (999 -> bit 31) */
static unsigned types(const unsigned char *b, int n)
{
	unsigned m = 0; int off = 0;
	while (off + 8 <= n) {
		int t = *(const int *)(b + off); off += 8;
		m |= t == 999 ? 1u << 31 : 1u << (t & 0xfff);
		for (;;) {
			unsigned short at, l;
			if (off + 2 > n) return m;
			at = *(const unsigned short *)(b + off); off += 2;
			if (at == DONE) break;
			l = *(const unsigned short *)(b + off); off += 2 + l;
		}
	}
	return m;
}

static unsigned char buf[65536];

int cmain(void)
{
	char a[64], b[64], c[64];
	i64 r; int w1, w2, n, f, i; unsigned m;
	signed char list[FSE_MAX]; struct clone_args ca; int fd, cfd = -1;
	unsigned long long id;

	path(a, "a"); path(b, "b"); path(c, "c");
	S(SYS_mkdir, "/private/tmp", 0755, 0, 0, 0, 0);
	S(SYS_rmdir, D, 0, 0, 0, 0, 0);
	S(SYS_unlink, a, 0, 0, 0, 0, 0); S(SYS_unlink, b, 0, 0, 0, 0, 0);
	S(SYS_mkdir, D, 0755, 0, 0, 0, 0);

	/* wrong requests */
	fd = S(SYS_open, "/dev/fsevents", 0, 0, 0, 0, 0);
	check("open /dev/fsevents", fd >= 0, fd);
	for (i = 0; i < FSE_MAX; i++) list[i] = 1;
	ca.list = list; ca.fd = &cfd; ca.depth = 0;
	ca.nev = 0;	r = S(SYS_ioctl, fd, CLONE, &ca, 0, 0, 0); check("clone with 0 events: EINVAL", r == -EINVAL, r);
	ca.nev = 4097;	r = S(SYS_ioctl, fd, CLONE, &ca, 0, 0, 0); check("clone with 4097 events: EINVAL", r == -EINVAL, r);
	{ int other = S(SYS_open, "/dev/zero", 0, 0, 0, 0, 0); ca.nev = 16; r = S(SYS_ioctl, other, CLONE, &ca, 0, 0, 0); check("clone on another file: ENOTTY", r == -ENOTTY, r); S(SYS_close, other, 0, 0, 0, 0, 0); }

	/* the event list: CREATE_FILE (0) ignored, CHOWN (8) reported */
	w1 = clone_with(1u << 0, 0, FSE_MAX);
	check("clone", w1 >= 0, w1);
	f = S(SYS_open, a, O_CREAT | O_WRONLY, 0644, 0, 0, 0); S(SYS_close, f, 0, 0, 0, 0, 0);
	S(SYS_chmod, a, 0600, 0, 0, 0, 0);
	n = get(w1, buf, sizeof(buf), 300); m = types(buf, n);
	check("event list: CREATE_FILE is not sent", !(m & 1), m);
	check("event list: CHOWN (chmod) is sent", (m & (1u << 8)) != 0, m);

	/* the current id is the time of the last event */
	id = 0; r = S(SYS_ioctl, w1, CURRENT_ID, &id, 0, 0, 0);
	check("FSEVENTS_GET_CURRENT_ID gives a time", r == 0 && id != 0, (i64)id);

	/* two watchers see the same events */
	w2 = clone_with(0, 0, FSE_MAX);
	S(SYS_chmod, a, 0640, 0, 0, 0, 0);
	n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("watcher 1 sees the chmod", (m & (1u << 8)) != 0, m);
	n = get(w2, buf, sizeof(buf), 300); m = types(buf, n); check("watcher 2 sees the chmod too", (m & (1u << 8)) != 0, m);

	/* poll: nothing waits, then something does */
	{ struct pollfd p = { w2, 1, 0 }; r = S(SYS_poll, &p, 1, 20, 0, 0, 0); check("poll: no event, no POLLIN", r == 0, r);
	  S(SYS_rename, a, b, 0, 0, 0, 0); r = S(SYS_poll, &p, 1, 500, 0, 0, 0); check("poll: POLLIN after a rename", r == 1 && (p.revents & 1), r); }
	n = get(w2, buf, sizeof(buf), 100); m = types(buf, n); check("rename is sent", (m & (1u << 3)) != 0, m);
	get(w1, buf, sizeof(buf), 100);

	/* the extended info flag is accepted, an unknown ioctl is not */
	r = S(SYS_ioctl, w2, EXTENDED, 0, 0, 0, 0); check("WANT_EXTENDED_INFO", r == 0, r);
	r = S(SYS_ioctl, w2, 0x20007399UL, 0, 0, 0, 0); check("unknown ioctl: EINVAL", r == -EINVAL, r);

	/* the device filter: the device of the directory is left out: no event; a filter of 0 devices takes it back */
	{ struct dstat64 st; unsigned devs[1]; struct { unsigned num; unsigned long long ptr; } __attribute__((packed, aligned(4))) fa;
	  S(SYS_stat64, D, &st, 0, 0, 0, 0); devs[0] = (unsigned)st.st_dev; fa.num = 1; fa.ptr = (unsigned long long)devs;
	  r = S(SYS_ioctl, w1, DEVFILTER, &fa, 0, 0, 0); check("FSEVENTS_DEVICE_FILTER", r == 0, r);
	  S(SYS_chmod, b, 0600, 0, 0, 0, 0);
	  n = get(w1, buf, sizeof(buf), 200); check("device filter: no event from the device", n == 0, n);
	  n = get(w2, buf, sizeof(buf), 200); m = types(buf, n); check("device filter: the other watcher still gets it", (m & (1u << 8)) != 0, m);
	  fa.num = 0; r = S(SYS_ioctl, w1, DEVFILTER, &fa, 0, 0, 0); check("device filter cleared", r == 0, r);
	  S(SYS_chmod, b, 0640, 0, 0, 0, 0);
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("device filter cleared: the events come again", (m & (1u << 8)) != 0, m); }

	/* kqueue: EVFILT_READ on the watcher, with the number of waiting events as data */
	w1 = clone_with(0, 0, FSE_MAX);
	{ i64 kq = S(362, 0, 0, 0, 0, 0, 0); struct dkev c = { (u64)w1, -1, 0x1, 0, 0, 0x77 }, e[2]; struct dtv t0 = { 0, 0, 0 }, t1 = { 1, 0, 0 };
	  check("kqueue", kq >= 0, kq);
	  r = S(363, kq, &c, 1, 0, 0, 0); check("kevent EV_ADD EVFILT_READ on the watcher", r == 0, r);
	  r = S(363, kq, 0, 0, e, 1, &t0); check("  nothing yet", r == 0, r);
	  S(SYS_chmod, b, 0600, 0, 0, 0, 0);
	  r = S(363, kq, 0, 0, e, 1, &t1); check("  readable, with a count", r == 1 && e[0].filter == -1 && e[0].ident == (u64)w1 && e[0].data >= 1 && e[0].udata == 0x77, r);
	  get(w1, buf, sizeof(buf), 100);
	  S(SYS_close, kq, 0, 0, 0, 0, 0); }
	S(SYS_close, w1, 0, 0, 0, 0, 0);

	/* the other spellings of the calls send the same events: *at forms (AT_FDCWD is -2), mkfifo, link */
	w1 = clone_with(0, 0, FSE_MAX);
	{ char d1[64], d2[64], d3[64]; int dir; path(d1, "q1"); path(d2, "q2"); path(d3, "q3");
	  dir = S(SYS_open, D, 0, 0, 0, 0, 0);
	  S(132, d1, 0644, 0, 0, 0, 0);							/* mkfifo */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("mkfifo: CREATE_FILE", m == 1u << 0, m);
	  S(474, "q1", dir, "q2", 0, 0, 0);						/* symlinkat(target, fd, name) */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("symlinkat: CREATE_FILE", m == 1u << 0, m);
	  S(471, dir, "q1", dir, "q3", 0, 0);						/* linkat */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("linkat: CREATE_FILE", (m & 1) != 0, m);
	  S(467, dir, "q1", 0600, 0, 0, 0);						/* fchmodat */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("fchmodat: CHOWN", (m & (1u << 8)) != 0, m);
	  S(465, dir, "q3", dir, "q4", 0, 0);						/* renameat */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("renameat: RENAME", m == 1u << 3, m);
	  S(472, dir, "q4", 0, 0, 0, 0);							/* unlinkat */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("unlinkat: DELETE", m == 1u << 1, m);
	  S(475, dir, "q5", 0755, 0, 0, 0);						/* mkdirat */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("mkdirat: CREATE_DIR", m == 1u << 7, m);
	  S(472, dir, "q5", 0x80, 0, 0, 0);						/* unlinkat AT_REMOVEDIR */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("unlinkat AT_REMOVEDIR: DELETE", m == 1u << 1, m);
	  f = S(463, dir, "q6", O_CREAT | O_WRONLY, 0644, 0, 0);			/* openat */
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("openat O_CREAT: CREATE_FILE", m == 1u << 0, m);
	  S(201, f, 5, 0, 0, 0, 0);							/* ftruncate */
	  S(SYS_close, f, 0, 0, 0, 0, 0);
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("ftruncate + close: STAT_CHANGED, CONTENT_MODIFIED", m == ((1u << 2) | (1u << 4)), m);
	  S(SYS_unlink, d1, 0, 0, 0, 0, 0); S(SYS_unlink, d2, 0, 0, 0, 0, 0); S(SYS_unlink, d3, 0, 0, 0, 0, 0); path(d1, "q6"); S(SYS_unlink, d1, 0, 0, 0, 0, 0);
	  S(SYS_close, dir, 0, 0, 0, 0, 0); get(w1, buf, sizeof(buf), 300); }
	/* hard links: link() in one directory changes the directory too; the last name of such a file goes with its path only */
	{ char l1[64], l2[64]; int off, args = 0;
	  path(l1, "l1"); path(l2, "l2");
	  f = S(SYS_open, l1, O_CREAT | O_WRONLY, 0644, 0, 0, 0); S(SYS_close, f, 0, 0, 0, 0, 0); get(w1, buf, sizeof(buf), 300);
	  S(9, l1, l2, 0, 0, 0, 0);
	  n = get(w1, buf, sizeof(buf), 300); m = types(buf, n); check("link: CREATE_FILE and STAT_CHANGED of the directory", m == ((1u << 0) | (1u << 2)), m);
	  S(SYS_unlink, l1, 0, 0, 0, 0, 0); get(w1, buf, sizeof(buf), 300);
	  S(SYS_unlink, l2, 0, 0, 0, 0, 0);
	  n = get(w1, buf, sizeof(buf), 300);
	  for (off = 8; off + 2 <= n;) {
		unsigned short at = *(const unsigned short *)(buf + off), l;
		off += 2;
		if (at == DONE) break;
		l = *(const unsigned short *)(buf + off); off += 2 + l;
		args |= 1 << (at & 15);
	  }
	  check("the last name of a linked file: path and time only", n > 8 && *(const int *)buf == 1 && args == ((1 << 2) | (1 << 5)), args); }
	S(SYS_close, w1, 0, 0, 0, 0, 0);

	/* a file that a process wrote and never closed: its end sends FSE_CONTENT_MODIFIED with the pid of that process */
	w1 = clone_with(0, 0, FSE_MAX);
	r = S(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (r == 0) { int g = S(SYS_open, c, O_CREAT | O_WRONLY, 0644, 0, 0, 0); S(SYS_write, g, "x", 1, 0, 0, 0); S(SYS_exit, 0, 0, 0, 0, 0, 0); }
	{ int st = 0; S(SYS_wait4, r, &st, 0, 0, 0, 0); }
	n = get(w1, buf, sizeof(buf), 500); m = types(buf, n);
	check("exit of a process closes its written file: CONTENT_MODIFIED", (m & (1u << 4)) != 0, m);
	{ int pid_ok = 0, off = 0; while (off + 8 <= n) { int t = *(int *)(buf + off), p = *(int *)(buf + off + 4); if (t == 4 && p == r) pid_ok = 1; off += 8; for (;;) { unsigned short at, l; at = *(unsigned short *)(buf + off); off += 2; if (at == DONE) break; l = *(unsigned short *)(buf + off); off += 2 + l; } }
	  check("  with the pid of the child", pid_ok, r); }
	S(SYS_close, w1, 0, 0, 0, 0, 0); S(SYS_unlink, c, 0, 0, 0, 0, 0);

	/* a watcher that does not read: the queue (depth 8) overflows and the next read starts with FSE_EVENTS_DROPPED */
	S(SYS_close, w1, 0, 0, 0, 0, 0); S(SYS_close, w2, 0, 0, 0, 0, 0);
	w1 = clone_with(0, 8, FSE_MAX);
	for (i = 0; i < 30; i++) { S(SYS_chmod, b, (i & 1) ? 0600 : 0640, 0, 0, 0, 0); }
	n = get(w1, buf, sizeof(buf), 300); m = types(buf, n);
	check("full queue: FSE_EVENTS_DROPPED comes first", n >= 10 && *(int *)buf == 999, n);

	/* at most 8 watchers at a time (other programs may hold some: the ninth clone, at the latest, is refused with ENOSPC) */
	{ int ws[10], k, ok = 0, fdz, lasterr = 0; signed char l2[FSE_MAX]; struct clone_args c2; int cf = -1;
	  for (k = 0; k < FSE_MAX; k++) l2[k] = 1;
	  for (k = 0; k < 10; k++) {
		fdz = S(SYS_open, "/dev/fsevents", 0, 0, 0, 0, 0); c2.list = l2; c2.nev = FSE_MAX; c2.depth = 0; c2.fd = &cf;
		lasterr = (int)S(SYS_ioctl, fdz, CLONE, &c2, 0, 0, 0); S(SYS_close, fdz, 0, 0, 0, 0, 0);
		if (lasterr < 0) break;
		ws[ok++] = cf;
	  }
	  check("at most 8 watchers: the clone that does not fit gets ENOSPC", ok <= 8 && lasterr == -ENOSPC, ok * 1000 + -lasterr);
	  for (k = 0; k < ok; k++) S(SYS_close, ws[k], 0, 0, 0, 0, 0); }

	/* a read with too small a buffer */
	w1 = clone_with(0, 0, FSE_MAX);
	{ unsigned char sm[100]; r = S(SYS_read, w1, sm, sizeof(sm), 0, 0, 0); check("read of 100 bytes: EINVAL", r == -EINVAL, r); }
	S(SYS_close, w1, 0, 0, 0, 0, 0);

	S(SYS_unlink, b, 0, 0, 0, 0, 0); S(SYS_unlink, a, 0, 0, 0, 0, 0); S(SYS_rmdir, D, 0, 0, 0, 0, 0);
	out(fails ? "FAILED: " : "all passed: "); num(fails); out(" failure(s)\n");
	S(SYS_exit, fails > 100 ? 100 : fails, 0, 0, 0, 0, 0);
	/* a volume of its own (tests/run.sh mounts a UFS memory disk there): the path is not moved under /System/Volumes/Data, as for /Volumes/NAME on a Mac */
	if (S(SYS_open, "/private/tmp/fsvol/.mounted", 0, 0, 0, 0, 0) >= 0) {
		const char *want = "/private/tmp/fsvol/f";
		w1 = clone_with(0, 0, FSE_MAX);
		f = S(SYS_open, want, 0x0201 /* O_CREAT | O_WRONLY */, 0644, 0, 0, 0);
		S(SYS_close, f, 0, 0, 0, 0, 0);
		n = get(w1, buf, sizeof(buf), 2000);
		for (i = 0; n > 12 && want[i] != 0 && buf[12 + i] == want[i]; i++)	/* int32 type, int32 pid, u16 STRING, u16 length, the path */
			;
		check("a file of another volume is named by its own path", n > 12 && want[i] == 0, n);
		S(SYS_close, w1, 0, 0, 0, 0, 0);
		S(SYS_unlink, want, 0, 0, 0, 0, 0);
	}
	return fails;
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
