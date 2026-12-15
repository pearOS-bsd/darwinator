/* System Integrity Protection as a Mac program sees it (run by rootless/tests/run.sh with the policy loaded and /tmp/rootless-test a link
 * to a volume marked by mkrootless): st_flags of stat64 / lstat64 / fstat64 say SF_RESTRICTED (0x80000, "ls -O": restricted) and
 * SF_NOUNLINK (0x100000, sunlnk), com.apple.rootless is readable by everybody, listed, and cannot be set or removed.  Exit status = failures. */
#include "dsys.h"

#define	ROOT	"/tmp/rootless-test"
#define	SF_RESTRICTED	0x00080000
#define	SF_NOUNLINK	0x00100000
#define	EPERM_		1

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int eq(const char *a, const char *b, int n) { for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0; return 1; }
static void say(const char *s) { dsys(SYS_write, 1, (i64)s, strlen_(s), 0, 0, 0); }
static int failed;
static void check(int ok, const char *what) { say(ok ? "ok " : "FAIL "); say(what); say("\n"); if (!ok) failed++; }

static unsigned flags_of(int nr, const char *path)
{
	unsigned long long st[32];

	for (int i = 0; i < 32; i++) st[i] = 0;
	if (dsys(nr, (i64)path, (i64)st, 0, 0, 0, 0) != 0)
		return 0xffffffff;
	return *(unsigned *)((char *)st + 116);		/* struct stat64: st_flags */
}

int run(void)
{
	char buf[256];
	i64 r;
	int fd;
	unsigned f;
	const char *name = "com.apple.rootless";

	check(flags_of(338, ROOT "/usr/bin/daemon") & SF_RESTRICTED, "stat64: a protected file is restricted");
	check(flags_of(340, ROOT "/usr/bin/daemon") & SF_RESTRICTED, "lstat64: a protected file is restricted");
	check(flags_of(338, ROOT "/private") & SF_NOUNLINK, "stat64: a parent of a protected path (/private) is sunlnk");
	check(!(flags_of(340, ROOT "/usr/bin/alias") & SF_NOUNLINK) && (flags_of(340, ROOT "/usr/bin/alias") & SF_RESTRICTED),
	    "lstat64: a protected symbolic link is restricted itself");
	f = flags_of(338, ROOT "/usr/local");
	check(f != 0xffffffff && !(f & SF_RESTRICTED), "an exception is not restricted");
	f = flags_of(338, ROOT "/tmp");
	check(f != 0xffffffff && !(f & (SF_RESTRICTED | SF_NOUNLINK)), "a file outside is not restricted");

	fd = (int)dsys(SYS_open, (i64)(ROOT "/private/dyld/cache"), O_RDONLY, 0, 0, 0, 0);
	{
		unsigned long long st[32];
		r = dsys(339, fd, (i64)st, 0, 0, 0, 0);
		check(fd >= 0 && r == 0 && (*(unsigned *)((char *)st + 116) & SF_RESTRICTED), "fstat64: restricted");
	}
	for (int i = 0; i < 256; i++) buf[i] = 0;
	r = dsys(235, fd, (i64)name, (i64)buf, sizeof buf, 0, 0);	/* fgetxattr */
	check(r == 4 && eq(buf, "dyld", 4), "fgetxattr com.apple.rootless is the label (dyld)");
	dsys(SYS_close, fd, 0, 0, 0, 0, 0);

	for (int i = 0; i < 256; i++) buf[i] = 0;
	r = dsys(234, (i64)(ROOT "/private/dyld/cache"), (i64)name, (i64)buf, sizeof buf, 0, 0);
	check(r == 4 && eq(buf, "dyld", 4), "getxattr com.apple.rootless is readable (also for a user)");
	r = dsys(234, (i64)(ROOT "/private/dyld/cache"), (i64)name, 0, 0, 0, 0);
	check(r == 4, "getxattr asks the size");
	r = dsys(234, (i64)(ROOT "/usr/local"), (i64)name, (i64)buf, sizeof buf, 0, 0);
	check(r < 0, "getxattr of an unmarked directory: no such attribute");

	r = dsys(240, (i64)(ROOT "/private/dyld/cache"), (i64)buf, sizeof buf, 0, 0, 0);
	{
		int found = 0;
		for (int i = 0; r > 0 && i < r; i += strlen_(buf + i) + 1)
			if (eq(buf + i, name, 19)) found = 1;
		check(found, "listxattr lists com.apple.rootless");
	}

	r = dsys(236, (i64)(ROOT "/usr/local"), (i64)name, (i64)"x", 1, 0, 0);
	check(r == -EPERM_, "setxattr com.apple.rootless is refused (even for root)");
	r = dsys(238, (i64)(ROOT "/usr/bin/daemon"), (i64)name, 0, 0, 0, 0);
	check(r == -EPERM_, "removexattr com.apple.rootless is refused");
	r = dsys(236, (i64)(ROOT "/usr/local"), (i64)"com.example.mine", (i64)"x", 1, 0, 0);
	check(r == 0 || dsys(SYS_getuid, 0, 0, 0, 0, 0, 0) != 0, "other attributes are not touched");
	return failed;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	dsys(SYS_exit, run(), 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
