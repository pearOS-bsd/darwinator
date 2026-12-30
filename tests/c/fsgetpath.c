/* fsgetpath (427) of ids whose file was renamed, moved or removed: it answers the new path or ENOENT, at once.  These are the steps of a file reference URL that
 * follows its file (CoreFoundation's), where a path walk in the kernel was once seen not to return.  tests/run.sh runs it under a time limit.  Exit status = failures. */
#include "dsys.h"

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int seq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static void say(const char *s) { dsys(SYS_write, 1, (i64)s, strlen_(s), 0, 0, 0); }
static int failed;
static void check(int ok, const char *what) { say(ok ? "ok " : "FAIL "); say(what); say("\n"); if (!ok) failed++; }

static char path[1024];
static unsigned fsid[2];
static int is(u64 ino, const char *want)	/* want NULL: ENOENT */
{
	i64 r = dsys(427, (i64)path, sizeof(path), (i64)fsid, ino, 0, 0);
	return want == 0 ? r == -2 : r == strlen_(want) + 1 && seq(path, want);
}
static u64 ino(const char *p) { struct dstat64 s; if (dsys(SYS_stat64, (i64)p, (i64)&s, 0, 0, 0, 0) != 0) return 0; fsid[0] = s.st_dev; return s.st_ino; }
#define D "/private/tmp/fsgp"
#define MKDIR(p) dsys(136, (i64)(p), 0755, 0, 0, 0, 0)
#define RENAME(a, b) dsys(128, (i64)(a), (i64)(b), 0, 0, 0, 0)
#define RMDIR(p) dsys(137, (i64)(p), 0, 0, 0, 0, 0)

int run(void)
{
	MKDIR(D); MKDIR(D "/x"); MKDIR(D "/x/y");
	dsys(SYS_close, dsys(SYS_open, (i64)D "/x/a", O_CREAT | O_WRONLY, 0644, 0, 0, 0), 0, 0, 0, 0, 0);
	u64 d = ino(D), x = ino(D "/x"), y = ino(D "/x/y"), a = ino(D "/x/a");

	check(d && x && y && a && is(a, D "/x/a") && is(y, D "/x/y"), "ids of a file and of directories");
	RENAME(D "/x/a", D "/x/b");
	check(is(a, D "/x/b"), "a renamed file");
	RENAME(D, D "2");
	check(is(d, D "2") && is(x, D "2/x") && is(y, D "2/x/y") && is(a, D "2/x/b"), "a renamed directory and what is in it");
	RENAME(D "2/x", D "3");
	check(is(x, D "3") && is(y, D "3/y") && is(d, D "2"), "a moved directory");
	dsys(SYS_unlink, (i64)D "3/b", 0, 0, 0, 0, 0);
	check(is(a, 0), "a removed file is ENOENT");
	i64 fd = dsys(SYS_open, (i64)D "3/y", O_RDONLY, 0, 0, 0, 0);
	RMDIR(D "3/y");
	check(is(y, 0), "a removed directory that is still open is ENOENT");
	dsys(SYS_close, fd, 0, 0, 0, 0, 0);
	/* a file of another file system, never asked about with getattrlist: found while it is open (dyld does this with the shared cache) */
	i64 dev = dsys(SYS_open, (i64)"/dev/zero", O_RDONLY, 0, 0, 0, 0);
	u64 z = ino("/dev/zero");
	check(dev >= 0 && z && is(z, "/dev/zero"), "an open file of another file system");
	dsys(SYS_close, dev, 0, 0, 0, 0, 0);
	check(is(z, 0), "and not once it is closed");
	RMDIR(D "3"); RMDIR(D "2");
	check(is(y, 0) && is(x, 0) && is(d, 0), "removed directories are ENOENT");
	return failed;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	dsys(SYS_exit, run(), 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
