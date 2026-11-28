/* usecount: IOSurface use counts across processes and the seed.  parent: create a global surface, IsInUse 0, Increment -> 1, run a child that looks the
 * surface up and reports IsInUse (1), Decrement -> 0, child again (0), lock/unlock moves the seed.  Build on a Mac: clang usecount.c -framework IOSurface -framework CoreFoundation -o usecount */
#include <IOSurface/IOSurface.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <stdlib.h>
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
static void put(CFMutableDictionaryRef d, CFStringRef k, int v) { CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &v); CFDictionarySetValue(d, k, n); CFRelease(n); }
static int child(const char *self, IOSurfaceID id)
{
	char a[32]; snprintf(a, sizeof a, "%u", id); char *av[] = { (char *)self, a, NULL }; pid_t p; int st = 0;
	if (posix_spawn(&p, self, NULL, NULL, av, environ) != 0) return -1;
	waitpid(p, &st, 0); return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
int main(int argc, char **argv)
{
	if (argc > 1) { IOSurfaceRef s = IOSurfaceLookup((IOSurfaceID)atoi(argv[1])); if (!s) return 9; int u = IOSurfaceIsInUse(s); CFRelease(s); return u; }
	CFMutableDictionaryRef p = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	put(p, kIOSurfaceWidth, 32); put(p, kIOSurfaceHeight, 32); put(p, kIOSurfaceBytesPerElement, 4);
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	CFDictionarySetValue(p, kIOSurfaceIsGlobal, kCFBooleanTrue);
	IOSurfaceRef s = IOSurfaceCreate(p); if (!s) { printf("usecount: no surface\n"); return 1; }
	IOSurfaceID id = IOSurfaceGetID(s); int fail = 0;
	int a = IOSurfaceIsInUse(s); IOSurfaceIncrementUseCount(s); int b = IOSurfaceIsInUse(s); int c1 = child(argv[0], id);
	IOSurfaceDecrementUseCount(s); int c = IOSurfaceIsInUse(s); int c2 = child(argv[0], id);
	uint32_t s0 = IOSurfaceGetSeed(s); IOSurfaceLock(s, 0, NULL); IOSurfaceUnlock(s, 0, NULL); uint32_t s1 = IOSurfaceGetSeed(s);
	IOSurfaceLock(s, kIOSurfaceLockReadOnly, NULL); IOSurfaceUnlock(s, kIOSurfaceLockReadOnly, NULL); uint32_t s2 = IOSurfaceGetSeed(s);
	printf("usecount: in use %d -> inc %d (other process %d) -> dec %d (other process %d); seed %u -> write lock %u -> read lock %u\n", a, b, c1, c, c2, s0, s1, s2);
	fail = a != 0 || b != 1 || c1 != 1 || c != 0 || c2 != 0 || s1 == s0 || s2 != s1;
	printf("usecount: %s\n", fail ? "FAIL" : "PASS");
	return fail;
}
