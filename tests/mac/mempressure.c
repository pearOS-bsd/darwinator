/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Memory pressure as programs hear of it: libdispatch's memory pressure source and EVFILT_MEMORYSTATUS / EVFILT_VM, driven by
 * kern.memorypressure_manual_trigger.  As root, the same source on a Mac and on pearOS:  cc -O1 -o mempressure mempressure.c && sudo ./mempressure
 */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/sysctl.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef EVFILT_MEMORYSTATUS
#define	EVFILT_MEMORYSTATUS	(-14)		/* XNU bsd/sys/event_private.h */
#endif

static int fails;
#define	CHECK(c, ...)	do { int c_ = (c), e_ = errno; if (!c_) { fails++; printf("FAIL "); } else printf("ok   "); printf(__VA_ARGS__); printf(" (errno %d)\n", e_); } while (0)

static volatile unsigned long seen;

static int
trigger(int level)
{
	int v = 2 << 16 | level;		/* trigger all, NOTE_MEMORYSTATUS_PRESSURE_* */

	return (sysctlbyname("kern.memorypressure_manual_trigger", NULL, NULL, &v, sizeof(v)));
}

static unsigned
wait_event(int kq)
{
	struct timespec ts = { 10, 0 };
	struct kevent ev;

	return (kevent(kq, NULL, 0, &ev, 1, &ts) == 1 && ev.filter == EVFILT_MEMORYSTATUS ? ev.fflags : 0);
}

int
main(void)
{
	struct kevent ev;
	int kq, level, bad = 5 << 20;
	size_t len = sizeof(level);
	dispatch_source_t ds;
	unsigned f;

	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(90);
	{ char *p = malloc(64 << 20); memset(p, 1, 64 << 20); CHECK(p[12345] == 1, "64 MB resident: XNU tells only tasks above a footprint"); }
	CHECK(trigger(1) == 0, "trigger: normal");
	errno = 0;
	CHECK(sysctlbyname("kern.memorypressure_manual_trigger", NULL, NULL, &bad, sizeof(bad)) == -1 && errno == EINVAL, "a request that does not exist is EINVAL");

	kq = kqueue();
	EV_SET(&ev, 0, EVFILT_MEMORYSTATUS, EV_ADD, 0x1 | 0x2 | 0x4, 0, 0);	/* NORMAL, WARN, CRITICAL */
	CHECK(kevent(kq, &ev, 1, NULL, 0, NULL) == 0, "EVFILT_MEMORYSTATUS is registered");
	CHECK(trigger(2) == 0, "trigger: warn");
	f = wait_event(kq);
	CHECK(f == 0x2, "kevent says warn (%#x)", f);
	sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &len, NULL, 0);
	CHECK(level == 2, "kern.memorystatus_vm_pressure_level is 2 (%d)", level);
	CHECK(trigger(4) == 0, "trigger: critical");
	f = wait_event(kq);
	CHECK(f == 0x4, "kevent says critical (%#x)", f);
	CHECK(trigger(1) == 0, "trigger: normal again");
	f = wait_event(kq);
	CHECK(f == 0x1, "kevent says normal (%#x)", f);
	close(kq);	/* XNU tells one knote of a process at a pressure level: libdispatch alone now */
	ds = dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE, 0, DISPATCH_MEMORYPRESSURE_WARN | DISPATCH_MEMORYPRESSURE_CRITICAL | DISPATCH_MEMORYPRESSURE_NORMAL,
	    dispatch_get_global_queue(0, 0));
	dispatch_source_set_event_handler(ds, ^{ seen |= dispatch_source_get_data(ds); });
	dispatch_resume(ds);
	sleep(1);

	CHECK(trigger(2) == 0, "trigger: warn for the dispatch source");
	sleep(2);
	CHECK((seen & DISPATCH_MEMORYPRESSURE_WARN) != 0, "the dispatch source fired (%#lx)", seen);
	CHECK(trigger(1) == 0, "trigger: normal");
	printf("%s: %d failure(s)\n", fails ? "FAILED" : "all passed", fails);
	return (fails != 0);
}
