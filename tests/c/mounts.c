/*
 * mounts: what a Darwin program sees of the mounts.  /mnt/dwm/vis is a tmpfs mounted at a place of the user's: a Mac shows it in getfsstat, statfs on it
 * names it, its files have the device that is its fsid and its root is file id 2 (measured on macOS 26.7.2 with mount_tmpfs).  /mnt/dwm/hid is a nullfs mount, the
 * construction of the live image that a Mac does not have: not in getfsstat, its statfs answers the data volume.  The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_statfs64	345
#define	SYS_getfsstat64	347

struct dstatfs { unsigned bsize; int iosize; u64 blocks, bfree, bavail, files, ffree; int fsid[2]; unsigned owner, type, flags, sub; char fstype[16], on[1024], from[1024]; unsigned res[8]; };

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }
static int same(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int ends(const char *a, const char *b) { u64 x = slen(a), y = slen(b); return x >= y && same(a + x - y, b); }
static int bad;
static void check(const char *what, int ok)
{
	if (!ok) bad++;
	out(ok ? "ok   " : "FAIL "); out(what); out("\n");
}

static struct dstatfs fs[64], one;

void cmain(void)
{
	const char *vis = "/mnt/dwm/vis", *hid = "/mnt/dwm/hid";
	struct dstat64 st;
	i64 n, i;
	int seen = -1, hidden = 0;

	n = dsys(SYS_getfsstat64, (i64)fs, sizeof(fs), 2, 0, 0, 0);
	for (i = 0; i < n; i++) {
		if (ends(fs[i].on, vis)) seen = (int)i;
		if (ends(fs[i].on, hid)) hidden = 1;
	}
	check("getfsstat lists the tmpfs", seen >= 0 && same(fs[seen].fstype, "tmpfs"));
	check("getfsstat does not list the nullfs", !hidden);
	check("statfs of the tmpfs names it", dsys(SYS_statfs64, (i64)vis, (i64)&one, 0, 0, 0, 0) == 0 && same(one.fstype, "tmpfs") && ends(one.on, vis));
	check("stat: the root of the tmpfs is file id 2 on the device of its fsid", dsys(SYS_stat64, (i64)vis, (i64)&st, 0, 0, 0, 0) == 0 && st.st_ino == 2 && seen >= 0 && st.st_dev == fs[seen].fsid[0] && st.st_dev == one.fsid[0]);
	check("statfs of the nullfs answers a volume of the container", dsys(SYS_statfs64, (i64)hid, (i64)&one, 0, 0, 0, 0) == 0 && same(one.fstype, "apfs"));
	/* macOS 26: stat("/dev").st_dev == statfs("/dev").f_fsid.val[0] */
	check("stat: /dev is on the device of its fsid", dsys(SYS_statfs64, (i64)"/dev", (i64)&one, 0, 0, 0, 0) == 0 && dsys(SYS_stat64, (i64)"/dev", (i64)&st, 0, 0, 0, 0) == 0 && st.st_dev == one.fsid[0]);
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cmain\n");
#endif
