/* csrctl (483), what csr_check and csr_get_active_config of libSystem call.  Without the System Integrity Protection policy: config 0x6f (as after "csrutil disable"), a check of
 * the file system flag passes, a check of "Apple internal" is refused with EPERM.  With the policy loaded and everything enabled: config 0 and both refused.  Exit status = failures. */
#include "dsys.h"

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void say(const char *s) { dsys(SYS_write, 1, (i64)s, strlen_(s), 0, 0, 0); }
static int failed;
static void check(int ok, const char *what) { say(ok ? "ok " : "FAIL "); say(what); say("\n"); if (!ok) failed++; }

int run(void)
{
	unsigned cfg = 0xffffffff, fs = 0x2, internal = 0x10;
	i64 r = dsys(483, 1, (i64)&cfg, sizeof cfg, 0, 0, 0);

	check(r == 0 && (cfg == 0x6f || cfg == 0), "csr_get_active_config");
	check(dsys(483, 0, (i64)&fs, sizeof fs, 0, 0, 0) == (cfg == 0 ? -1 : 0), "csr_check(CSR_ALLOW_UNRESTRICTED_FS)");
	check(dsys(483, 0, (i64)&internal, sizeof internal, 0, 0, 0) == -1, "csr_check(CSR_ALLOW_APPLE_INTERNAL) is EPERM");
	check(dsys(483, 0, (i64)&fs, 2, 0, 0, 0) == -22, "wrong size is EINVAL");
	check(dsys(483, 7, (i64)&fs, sizeof fs, 0, 0, 0) < 0, "unknown operation fails");
	return failed;
}

__attribute__((force_align_arg_pointer)) void _start(void)
{
	dsys(SYS_exit, run(), 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
