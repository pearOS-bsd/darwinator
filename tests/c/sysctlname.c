/* sysctlname: sysctlbyname and sysctlnametomib answer for names a Mac program asks.  (darwinator once answered EPERM to the name-to-number step, so every sysctlbyname of a Mac program
 * failed.)  On a Mac the values differ with the machine; every line must say 0:  clang sysctlname.c -o sysctlname && ./sysctlname */
#include <errno.h>
#include <stdio.h>
#include <string.h>

extern int sysctlbyname(const char *, void *, unsigned long *, void *, unsigned long);
extern int sysctlnametomib(const char *, int *, unsigned long *);
extern int sysctl(int *, unsigned, void *, unsigned long *, void *, unsigned long);

int main(void)
{
	static const char *names[] = { "kern.ostype", "kern.osrelease", "kern.osversion", "kern.osproductversion", "hw.ncpu", "hw.memsize", "hw.cachelinesize", "kern.osvariant_status" };
	int bad = 0;

	for (int i = 0; i < 8; i++) {
		char v[64] = "", w[64] = "";
		unsigned long n = sizeof v, m = sizeof w, ml = 8;
		int mib[8];
		int r = sysctlbyname(names[i], v, &n, 0, 0), e = r ? errno : 0;
		int r2 = sysctlnametomib(names[i], mib, &ml);
		int r3 = r2 ? -1 : sysctl(mib, (unsigned)ml, w, &m, 0, 0);

		if (r || r3 || n != m || memcmp(v, w, n) != 0) bad++;
		printf("%s: %d (errno %d), by number %d, %lu bytes\n", names[i], r, e, r3, n);
	}
	printf("sysctlname: %d wrong\n", bad);
	return bad != 0;
}
