/* What dyld hears from AMFI (__mac_syscall("AMFI", 90, {input flags, &output flags})): prints "amfi 0x<flags>".  Run by rootless/tests/run.sh
 * from a protected path (restricted: only the @-path bit, 0x1) and from an unprotected one (0x3df, kern.darwinator.amfi_dyld_flags). */
#include "dsys.h"

static int strlen_(const char *s) { int n = 0; while (s[n]) n++; return n; }

__attribute__((force_align_arg_pointer)) void _start(void)
{
	unsigned long long a[2] = { 0, 0 }, out = 0;
	char line[32] = "amfi 0x";
	int n = 7;

	a[1] = (unsigned long long)&out;
	dsys(381, (i64)"AMFI", 90, (i64)a, 0, 0, 0);
	for (int sh = 12; sh >= 0; sh -= 4) {
		int d = (out >> sh) & 0xf;
		if (d == 0 && sh > 0 && n == 7) continue;
		line[n++] = d < 10 ? '0' + d : 'a' + d - 10;
	}
	line[n++] = '\n';
	dsys(SYS_write, 1, (i64)line, n, 0, 0, 0);
	dsys(SYS_exit, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
