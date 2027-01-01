/* What IOKit answers when there is no user client, or no such method.  The same program runs on macOS and on darwinator:
 *   cc -O1 -o iokit_uc iokit_uc.c -framework IOKit -framework CoreFoundation && ./iokit_uc [class ...]
 * It prints the IOReturn of each call; no call changes anything (the selectors do not exist). */
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>
#include <stdio.h>

static void
probe(const char *cls, uint32_t type)
{
	io_service_t s = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching(cls));
	io_connect_t c = IO_OBJECT_NULL;
	mach_port_t port = MACH_PORT_NULL;
	mach_vm_address_t addr = 0;
	mach_vm_size_t size = 0;
	uint64_t in = 0, out = 0, ref[8] = { 0 };
	uint32_t n = 1;
	char ob[16];
	size_t obn = sizeof(ob);
	kern_return_t kr;

	if (s == IO_OBJECT_NULL) {
		printf("%s: no service\n", cls);
		return;
	}
	kr = IOServiceOpen(s, mach_task_self(), type, &c);
	printf("%s type %u: open %#x %s\n", cls, type, kr, c ? "connection" : "no connection");
	IOObjectRelease(s);
	if (kr != KERN_SUCCESS || c == IO_OBJECT_NULL)
		return;
	printf("  method 9999: %#x\n", IOConnectCallMethod(c, 9999, &in, 1, NULL, 0, &out, &n, ob, &obn));
	printf("  struct method 9999: %#x\n", IOConnectCallStructMethod(c, 9999, NULL, 0, ob, &obn));
	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
	printf("  async method 9999: %#x\n", IOConnectCallAsyncMethod(c, 9999, port, ref, 1, &in, 1, NULL, 0, NULL, NULL, NULL, NULL));
	printf("  trap 9999: %#x\n", IOConnectTrap0(c, 9999));
	kr = IOConnectMapMemory64(c, 9999, mach_task_self(), &addr, &size, kIOMapAnywhere);
	printf("  map memory 9999: %#x\n", kr);
	printf("  unmap memory 9999: %#x\n", IOConnectUnmapMemory64(c, 9999, mach_task_self(), 0));
	printf("  notification port 9999: %#x\n", IOConnectSetNotificationPort(c, 9999, port, 0));
	printf("  add client (itself): %#x\n", IOConnectAddClient(c, c));
	printf("  close: %#x\n", IOServiceClose(c));
}

int
main(int argc, char **argv)
{
	static const char *def[] = { "IOPlatformExpertDevice", "IOResources", "IONetworkStack", "IOMedia", "IOBlockStorageDevice", "IOEthernetInterface",
	    "IOEthernetController", "IOPowerConnection", "IORootParent", "IOPMrootDomain", "IOSurfaceRoot", "IOHIDSystem", "AppleKeyStore", "IOAccelerator" };
	uint32_t type;
	int i;

	if (argc > 1)
		for (i = 1; i < argc; i++)
			probe(argv[i], 0);
	else
		for (i = 0; i < (int)(sizeof(def) / sizeof(def[0])); i++)
			for (type = 0; type < 2; type++)
				probe(def[i], type);
	return 0;
}
