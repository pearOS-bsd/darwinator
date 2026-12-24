/* fsctl (242) HFSIOC_GET_MOUNT_TIME / HFSIOC_GET_LAST_MTIME on the root volume (UFS in the test system): a mount time not in the future, a last-written time not after the mount; on a Mac (26.7.2) both answer
 * for the data volume with the boot time and the last write of the previous session.  Any other request is ENOTSUP.  Exit status = failures. */
#include "dsys.h"

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void say(const char *s) { dsys(SYS_write, 1, (i64)s, strlen_(s), 0, 0, 0); }
static int failed;
static void check(int ok, const char *what) { say(ok ? "ok " : "FAIL "); say(what); say("\n"); if (!ok) failed++; }

int run(void)
{
	unsigned mounted = 0, written = 0, other = 0;
	i64 tv[2] = { 0, 0 };

	dsys(116 /* gettimeofday */, (i64)tv, 0, 0, 0, 0, 0);
	check(dsys(242, (i64)"/", 0x40046812, (i64)&mounted, 0, 0, 0) == 0 && mounted > 0 && (i64)mounted <= tv[0] + 1, "HFSIOC_GET_MOUNT_TIME");
	check(dsys(242, (i64)"/", 0x40046813, (i64)&written, 0, 0, 0) == 0 && written > 0 && (i64)written <= tv[0] + 1, "HFSIOC_GET_LAST_MTIME");
	check(dsys(242, (i64)"/", 0x40046814, (i64)&other, 0, 0, 0) == -45, "another request is ENOTSUP");
	check(dsys(242, (i64)"/no/such/path", 0x40046812, (i64)&other, 0, 0, 0) == -2, "ENOENT for a path that is not there");
	/* another UFS volume, unmounted and mounted again by tests/run.sh: its last write is the one of the previous mount */
	if (dsys(SYS_open, (i64)"/private/tmp/vtvol/written", 0, 0, 0, 0, 0) >= 0) {
		mounted = written = 0;
		check(dsys(242, (i64)"/private/tmp/vtvol", 0x40046812, (i64)&mounted, 0, 0, 0) == 0 && mounted > 0 &&
		    dsys(242, (i64)"/private/tmp/vtvol", 0x40046813, (i64)&written, 0, 0, 0) == 0 && written > 0 && written <= mounted && mounted - written < 120,
		    "both times of a volume mounted again");
	}
	/* a nullfs mount of "/" (as pearOS mounts its data volume) answers as the root does */
	if (dsys(SYS_open, (i64)"/private/tmp/vtnull/etc/fstab", 0, 0, 0, 0, 0) >= 0) {
		unsigned m2 = 0, w2 = 0;
		mounted = written = 0;
		dsys(242, (i64)"/", 0x40046812, (i64)&mounted, 0, 0, 0);
		dsys(242, (i64)"/", 0x40046813, (i64)&written, 0, 0, 0);
		check(dsys(242, (i64)"/private/tmp/vtnull", 0x40046812, (i64)&m2, 0, 0, 0) == 0 && m2 == mounted &&
		    dsys(242, (i64)"/private/tmp/vtnull", 0x40046813, (i64)&w2, 0, 0, 0) == 0 && w2 == written, "a nullfs mount of / answers as /");
	}
	return failed;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	dsys(SYS_exit, run(), 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
