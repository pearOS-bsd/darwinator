/*
 * The IOKit client calls a Mac program makes, with Apple's IOKit.framework: matching, paths, properties, and the notifications of arrival, removal and
 * interest.  Build on a Mac: clang -o iokit_notify iokit_notify.c -framework IOKit -framework CoreFoundation.  Run: iokit_notify [class] [seconds].
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <stdio.h>
#include <stdlib.h>

static IONotificationPortRef port;

static void
show(const char *what, io_service_t s)
{
	io_name_t name, cls;
	io_string_t path = "";
	uint64_t id = 0;
	CFTypeRef bsd = IORegistryEntryCreateCFProperty(s, CFSTR("BSD Name"), NULL, 0);
	char b[64] = "-";

	IORegistryEntryGetName(s, name);
	IOObjectGetClass(s, cls);
	IORegistryEntryGetPath(s, kIOServicePlane, path);
	IORegistryEntryGetRegistryEntryID(s, &id);
	if (bsd != NULL && CFGetTypeID(bsd) == CFStringGetTypeID())
		CFStringGetCString(bsd, b, sizeof(b), kCFStringEncodingUTF8);
	printf("%s name=%s class=%s bsd=%s id=%#llx path=%s\n", what, name, cls, b, id, path);
	if (bsd != NULL)
		CFRelease(bsd);
}

static void
interest(void *ref, io_service_t s, natural_t type, void *arg)
{
	(void)arg;
	printf("interest %#x on %s\n", type, (const char *)ref);
}

static void
arrived(void *ref, io_iterator_t it)
{
	io_service_t s;

	while ((s = IOIteratorNext(it)) != 0) {
		io_object_t note;
		io_name_t name;

		show(ref, s);
		IORegistryEntryGetName(s, name);
		if (((const char *)ref)[0] != '-')	/* watch it: a removal sends kIOMessageServiceIsTerminated (0xe0000010) */
			printf("add interest %#x\n", IOServiceAddInterestNotification(port, s, kIOGeneralInterest, interest, strdup(name), &note));
		IOObjectRelease(s);
	}
}

int
main(int argc, char **argv)
{
	const char *cls = argc > 1 ? argv[1] : "IOUSBHostDevice";
	io_iterator_t in = 0, out = 0;
	io_service_t root;
	CFMutableDictionaryRef props = NULL;

	setvbuf(stdout, NULL, _IOLBF, 0);
	port = IONotificationPortCreate(kIOMainPortDefault);
	IONotificationPortSetDispatchQueue(port, dispatch_get_main_queue());
	printf("publish %#x\n", IOServiceAddMatchingNotification(port, kIOFirstMatchNotification, IOServiceMatching(cls), arrived, "+", &in));
	printf("terminate %#x\n", IOServiceAddMatchingNotification(port, kIOTerminatedNotification, IOServiceMatching(cls), arrived, "-", &out));
	arrived("+", in);
	arrived("-", out);
	root = IORegistryEntryFromPath(kIOMainPortDefault, "IOPower:/IOPowerConnection/IOPMrootDomain");
	printf("root domain %s", root ? "found" : "missing");
	if (root != 0 && IORegistryEntryCreateCFProperties(root, &props, NULL, 0) == 0)
		printf(", %ld properties", CFDictionaryGetCount(props));
	printf("\n");
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(argc > 2 ? atoi(argv[2]) : 20) * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ puts("done"); exit(0); });
	dispatch_main();
}
