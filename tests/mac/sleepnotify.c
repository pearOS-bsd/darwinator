/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * System sleep notifications (IORegisterForSystemPower).  cc -O1 -o sleepnotify sleepnotify.c -framework IOKit -framework CoreFoundation
 * Without an argument it only registers (safe on any machine).  "sleepnotify sleep" (as root) also puts the machine to sleep with
 * IOPMSleepSystem, prints the messages, answers them and ends after kIOMessageSystemHasPoweredOn: something has to wake the machine
 * (a VM: the monitor's system_wakeup).
 */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static io_connect_t root;
static char got[128];
static time_t asked;

static void
power(void *refcon, io_service_t service, natural_t type, void *arg)
{
	const char *n = type == kIOMessageSystemWillSleep ? "WillSleep" : type == kIOMessageSystemWillPowerOn ? "WillPowerOn" :
	    type == kIOMessageSystemHasPoweredOn ? "HasPoweredOn" : type == kIOMessageCanSystemSleep ? "CanSleep" : "other";

	printf("info   message %#x %s after %ld s\n", type, n, (long)(time(NULL) - asked));
	strlcat(got, n, sizeof(got));
	strlcat(got, " ", sizeof(got));
	if (type == kIOMessageSystemWillSleep || type == kIOMessageCanSystemSleep) {
		sleep(2);		/* the machine waits for the answer */
		IOAllowPowerChange(root, (long)arg);
	}
	if (type == kIOMessageSystemHasPoweredOn)
		CFRunLoopStop(CFRunLoopGetCurrent());
}

static void
go(CFRunLoopTimerRef t, void *info)
{
	asked = time(NULL);
	printf("info   IOPMSleepSystem: %#x\n", IOPMSleepSystem(root));
}

int
main(int argc, char **argv)
{
	IONotificationPortRef port;
	io_object_t notifier;

	setvbuf(stdout, NULL, _IOLBF, 0);
	root = IORegisterForSystemPower(NULL, &port, power, &notifier);
	printf("%s IORegisterForSystemPower\n", root != 0 ? "ok  " : "FAIL");
	if (root == 0)
		return (1);
	if (argc < 2 || strcmp(argv[1], "sleep") != 0)
		return (0);
	alarm(90);
	CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port), kCFRunLoopDefaultMode);
	CFRunLoopAddTimer(CFRunLoopGetCurrent(), CFRunLoopTimerCreate(NULL, CFAbsoluteTimeGetCurrent() + 1, 0, 0, 0, go, NULL), kCFRunLoopDefaultMode);
	CFRunLoopRun();
	int ok = strcmp(got, "WillSleep WillPowerOn HasPoweredOn ") == 0;
	printf("%s messages: %s\n", ok ? "ok  " : "FAIL", got);
	return (!ok);
}
