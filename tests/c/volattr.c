/* getattrlist of volume attributes: the record is packed in XNU's order (getvolattrlist in vfs_attrlist.c), which is not the order of the bits: SPACEUSED follows
 * SPACEAVAIL, QUOTA_SIZE and RESERVED_SIZE come before FSTYPENAME.  TimeMachine reads it so and crashed (in every program that asked) on the old order.
 * Exit status = failures. */
#include "dsys.h"

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int seq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static void say(const char *s) { dsys(SYS_write, 1, (i64)s, strlen_(s), 0, 0, 0); }
static int failed;
static void check(int ok, const char *what) { say(ok ? "ok " : "FAIL "); say(what); say("\n"); if (!ok) failed++; }

static unsigned char b[1024];
static unsigned u32_(int at) { return b[at] | b[at + 1] << 8 | (unsigned)b[at + 2] << 16 | (unsigned)b[at + 3] << 24; }
static u64 u64_(int at) { return u32_(at) | (u64)u32_(at + 4) << 32; }
/* the string of the attrreference at `at` */
static const char *ref(int at) { unsigned off = u32_(at), len = u32_(at + 4); return (off < 900 && at + off + len <= sizeof(b) && len > 0 && b[at + off + len - 1] == 0) ? (const char *)b + at + off : ""; }

int run(void)
{
	/* RETURNED_ATTRS | FSID; INFO | SIZE | SPACEFREE | SPACEAVAIL | SPACEUSED | MOUNTPOINT | NAME | QUOTA | RESERVED | FSTYPENAME */
	struct { unsigned short count, pad; unsigned cmn, vol, dir, file, fork; } al = { 5, 0, 0x80000004, 0xb090301c, 0, 0, 0 };

	check(dsys(220 /* getattrlist */, (i64)"/", (i64)&al, (i64)b, sizeof(b), 0, 0) == 0 && u32_(8) == al.vol, "getattrlist of volume attributes");
	check(u64_(32) > 0 && u64_(56) == u64_(32) - u64_(40), "SPACEUSED follows SPACEAVAIL");
	check(seq(ref(64), "/"), "MOUNTPOINT follows SPACEUSED");
	check(strlen_(ref(72)) > 0, "NAME follows MOUNTPOINT");
	check(u64_(80) == 0 && u64_(88) == 0, "QUOTA_SIZE and RESERVED_SIZE follow NAME");
	check(seq(ref(96), "apfs"), "FSTYPENAME is after them");
	return failed;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	dsys(SYS_exit, run(), 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
