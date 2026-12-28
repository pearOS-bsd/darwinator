/*
 * IORegisterForSystemPower: prints the sleep and wake messages and answers them with IOAllowPowerChange, as a Mac program does.
 *	sleepwake [-s] [-d] [seconds]		-s: ask for sleep with IOPMSleepSystem after 2 s; -d: never answer (the system must go to sleep after 30 s)
 * The declarations are written out so that it also links without the Mac's SDK (tests/mac/build-sleepwake.sh).
 */
typedef unsigned int io_object_t;
typedef void *IONotificationPortRef;
typedef void (*IOServiceInterestCallback)(void *, io_object_t, unsigned int, void *);
io_object_t IORegisterForSystemPower(void *, IONotificationPortRef *, IOServiceInterestCallback, io_object_t *);
int IOAllowPowerChange(io_object_t, long);
int IOPMSleepSystem(io_object_t);
void *IONotificationPortGetRunLoopSource(IONotificationPortRef);
void *CFRunLoopGetCurrent(void);
void CFRunLoopAddSource(void *, void *, const void *);
int CFRunLoopRunInMode(const void *, double, unsigned char);
extern const void *kCFRunLoopDefaultMode;
int printf(const char *, ...);
int fflush(void *);
int atoi(const char *);
int strcmp(const char *, const char *);

static io_object_t root;
static int deaf;

static void
power(void *ref, io_object_t service, unsigned int type, void *arg)
{
	const char *n = type == 0xe0000270u ? "CanSystemSleep" : type == 0xe0000280u ? "SystemWillSleep" : type == 0xe0000290u ? "SystemWillNotSleep" :
	    type == 0xe0000320u ? "SystemWillPowerOn" : type == 0xe0000300u ? "SystemHasPoweredOn" : "other";

	(void)ref; (void)service;
	printf("message %s %#x\n", n, type);
	if ((type == 0xe0000270u || type == 0xe0000280u) && !deaf)
		printf("allow: %#x\n", IOAllowPowerChange(root, (long)arg));
	fflush(0);
}

int
main(int argc, char **argv)
{
	IONotificationPortRef port = 0;
	io_object_t notifier = 0;
	int i, ask = 0, secs = 60;

	for (i = 1; i < argc; i++)
		if (strcmp(argv[i], "-s") == 0) ask = 1;
		else if (strcmp(argv[i], "-d") == 0) deaf = 1;
		else secs = atoi(argv[i]);
	root = IORegisterForSystemPower(0, &port, power, &notifier);
	printf("registered: %s\n", root != 0 && notifier != 0 ? "yes" : "no");
	fflush(0);
	if (root == 0)
		return (1);
	CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port), kCFRunLoopDefaultMode);
	if (ask) {
		(void)CFRunLoopRunInMode(kCFRunLoopDefaultMode, 2, 0);
		printf("IOPMSleepSystem: %#x\n", IOPMSleepSystem(root));
		fflush(0);
	}
	(void)CFRunLoopRunInMode(kCFRunLoopDefaultMode, secs, 0);
	return (0);
}
