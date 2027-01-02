/* The methods of RootDomainUserClient and IOHIDParamUserClient that programs call through IOKit.  The same binary
 * runs on macOS and on darwinator:
 *   cc -O1 -o iokit_pm iokit_pm.c -framework IOKit -framework CoreFoundation && ./iokit_pm
 * Nothing here sleeps, restarts or changes a setting.  The output is compared with the Mac's by diff. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/hidsystem/IOHIDLib.h>
#include <IOKit/hidsystem/IOHIDParameter.h>
#include <IOKit/hidsystem/IOHIDShared.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <stdio.h>
#include <string.h>

static void
sc(io_connect_t c, const char *what, uint32_t sel, const uint64_t *in, uint32_t nin, uint32_t nout)
{
	uint64_t out[4] = { 0xeeee, 0xeeee, 0xeeee, 0xeeee };
	uint32_t n = nout, i;
	kern_return_t kr = IOConnectCallScalarMethod(c, sel, in, nin, out, &n);

	printf("%-34s %#x", what, kr);
	if (kr == 0)
		for (i = 0; i < n && i < 4; i++)
			printf(" %#llx", out[i]);
	printf("\n");
}

static void
st(io_connect_t c, const char *what, uint32_t sel, size_t nin, size_t nout)
{
	static char in[256], out[256];
	size_t n = nout;
	kern_return_t kr;

	memset(in, 0, sizeof(in));
	kr = IOConnectCallStructMethod(c, sel, nin ? in : NULL, nin, nout ? out : NULL, nout ? &n : NULL);
	printf("%-34s %#x\n", what, kr);
}

static void
power_cb(void *ref, io_service_t s, natural_t type, void *arg)
{
	(void)ref; (void)s; (void)type; (void)arg;
}

static void
rootdomain(void)
{
	io_service_t obj = IOServiceGetMatchingService(0, IOServiceMatching("IOPMrootDomain"));
	io_connect_t c = 0, fb;
	io_object_t note = 0;
	IONotificationPortRef port = NULL;
	uint64_t in[3] = { 0, 0, 0 };
	unsigned long level;
	char what[64];
	int i;

	printf("rootdomain service %s, open %#x\n", obj ? "found" : "none", IOServiceOpen(obj, mach_task_self(), 0, &c));
	for (i = 0; i <= 8; i++) {
		in[0] = i;
		snprintf(what, sizeof(what), "getAggressiveness %d", i);
		sc(c, what, 1, in, 1, 1);
	}
	in[0] = 99;
	sc(c, "getAggressiveness 99", 1, in, 1, 1);
	sc(c, "getAggressiveness no input", 1, in, 0, 1);
	sc(c, "setAggressiveness 99", 0, in, 2, 1);
	in[0] = 0x1234567;
	sc(c, "allowPowerChange unknown id", 3, in, 1, 0);
	sc(c, "cancelPowerChange unknown id", 4, in, 1, 0);
	sc(c, "allowPowerChange no input", 3, in, 0, 0);
	sc(c, "shutdownSystem (gone)", 5, in, 0, 0);
	sc(c, "restartSystem (gone)", 6, in, 0, 0);
	sc(c, "userAssertionLevels", 9, in, 1, 0);
	sc(c, "activityTickle", 10, in, 0, 0);
	sc(c, "getSystemSleepType", 11, in, 0, 2);
	sc(c, "requestIdleSleepRevert", 17, in, 0, 1);
	sc(c, "assertionLogThreshold", 20, in, 1, 0);
	sc(c, "selector 21", 21, in, 0, 0);
	sc(c, "selector 9999", 9999, in, 0, 0);
	st(c, "getAssertionLog no buffer", 19, 0, 0);
	IOServiceClose(c);

	level = 77;
	fb = IOPMFindPowerManagement(0);
	printf("IOPMFindPowerManagement %s\n", fb ? "ok" : "0");
	printf("IOPMGetAggressiveness sleep %#x\n", IOPMGetAggressiveness(fb, 3 /* kPMMinutesToSleep */, &level));
	printf("IOAllowPowerChange %#x\n", IOAllowPowerChange(fb, 5));
	printf("IOPMSleepEnabled %d\n", IOPMSleepEnabled());
	IOServiceClose(fb);
	fb = IORegisterForSystemPower(NULL, &port, power_cb, &note);
	printf("IORegisterForSystemPower %s, port %s, notifier %s\n", fb ? "ok" : "0", port ? "yes" : "no", note ? "yes" : "no");
	if (fb) {
		printf("IODeregisterForSystemPower %#x\n", IODeregisterForSystemPower(&note));
		printf("IOServiceClose %#x\n", IOServiceClose(fb));
		IONotificationPortDestroy(port);
	}
}

static void
hidparam(void)
{
	io_service_t obj = IOServiceGetMatchingService(0, IOServiceMatching("IOHIDSystem"));
	io_connect_t c = 0, s = 0;
	uint64_t in[3] = { 0, 0, 0 };
	char what[64];
	static const char *keys[] = { "HIDKeyRepeat", "HIDInitialKeyRepeat", "HIDClickTime", "HIDMouseAcceleration",
	    "HIDScrollAcceleration" };
	bool b = true;
	UInt32 v = 7;
	int i;

	printf("hidsystem service %s, server open %#x", obj ? "found" : "none", IOServiceOpen(obj, mach_task_self(), kIOHIDServerConnectType, &s));
	printf(", event system open %#x", IOServiceOpen(obj, mach_task_self(), 3, &s));
	printf(", type 2 open %#x", IOServiceOpen(obj, mach_task_self(), 2, &s));
	printf(", param open %#x\n", IOServiceOpen(obj, mach_task_self(), kIOHIDParamConnectType, &c));
	for (i = 0; i <= 5; i++) {
		in[0] = i;
		snprintf(what, sizeof(what), "getStateForSelector %d", i);
		sc(c, what, 5, in, 1, 1);
	}
	sc(c, "getStateForSelector no input", 5, in, 0, 1);
	sc(c, "getStateForSelector no output", 5, in, 1, 0);
	in[0] = 99; in[1] = 0;
	sc(c, "setStateForSelector 99", 6, in, 2, 0);
	sc(c, "userHidActivityState", 10, in, 0, 1);
	sc(c, "selector 0 (createShmem)", 0, in, 1, 0);
	sc(c, "selector 1", 1, in, 1, 0);
	sc(c, "selector 12", 12, in, 1, 0);
	st(c, "postEvent short", 3, 8, 0);
	st(c, "setMouseLocation no input", 4, 0, 0);
	sc(c, "unregisterVirtualDisplay 0", 8, in, 1, 0);
	printf("IOHIDGetModifierLockState caps %#x", IOHIDGetModifierLockState(c, kIOHIDCapsLockState, &b));
	printf(" %d\n", b);
	printf("IOHIDGetStateForSelector idle %#x\n", IOHIDGetStateForSelector(c, kIOHIDActivityUserIdle, &v));
	b = true;
	printf("IOHIDGetActivityState %#x", IOHIDGetActivityState(c, &b));
	printf(" %d\n", b);
	for (i = 0; i < 5; i++) {
		CFStringRef k = CFStringCreateWithCString(NULL, keys[i], kCFStringEncodingUTF8);
		uint64_t val = 0;
		IOByteCount len = 0;
		kern_return_t kr = IOHIDGetParameter(c, k, sizeof(val), &val, &len);

		printf("IOHIDGetParameter %-24s %#x len %llu %s\n", keys[i], kr, (unsigned long long)len, val ? "set" : "0");
		CFRelease(k);
	}
	printf("IOServiceClose %#x\n", IOServiceClose(c));
}

int
main(void)
{
	rootdomain();
	hidparam();
	return 0;
}
