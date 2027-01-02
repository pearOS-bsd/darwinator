/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * IOPMrootDomain's user client (xnu-12377.121.6 iokit/Kernel/RootDomainUserClient.cpp) and IOHIDSystem's parameter
 * client (IOHIDFamily IOHIDUserClient.cpp, IOHIDSystem.cpp; the methods IOKitUser's IOPMLib.c and IOHIDLib.c call).
 * The answers are those of macOS 26.7.2 (tests/mac/iokit_pm.c).  There is no display power and no way from the
 * kernel into the window server's events here: the calls that need them say kIOReturnUnsupported.  kPMSleepSystem
 * suspends the machine (ACPI); programs are told (mach_ipc.c, "Sleep and wake").
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/power.h>
#include <sys/proc.h>
#include <sys/ucred.h>

#include "iokit_methods.h"

#define	IO_SUCCESS		0
#define	IO_ERROR_NOVALUE	((int)0xe0000001)	/* what getAggressiveness answers for a type nobody has set */
#define	IO_NOTPRIVILEGED	((int)0xe00002c1)
#define	IO_BADARG		((int)0xe00002c2)
#define	IO_UNSUPPORTED		((int)0xe00002c7)

#define	HIDPOSTEVENT_SIZE	72	/* struct evioLLEvent and the sender's pid */
#define	HIDFIXEDMOUSE_SIZE	28	/* IOKitUser struct SetFixedMouseLocData */

/* the aggressiveness levels of the power plane: 1..4 (minutes to dim, to spin down, to sleep; wake on LAN) are 0,
 * never, which is what happens here; the others have no value until somebody sets one */
#define	NAGGR	128
static uint32_t aggr[NAGGR] = { [6] = 2 };		/* 6: 2 on a Mac */
static uint8_t aggr_set[NAGGR] = { [1] = 1, [2] = 1, [3] = 1, [4] = 1, [6] = 1 };

#define	SHAPE(ni, si, no, so)	(a->nin == (ni) && a->ninbytes == (si) && a->maxout >= (no) && a->maxoutbytes >= (so))

int
darwin_rootdomain_method(struct thread *td, struct iom *a)
{
	bool root = td->td_ucred->cr_uid == 0;

	switch (a->sel) {
	case 0:					/* kPMSetAggressiveness */
		if (!SHAPE(2, 0, 1, 0))
			return (IO_BADARG);
		if (a->in[0] < NAGGR) {
			aggr[a->in[0]] = (uint32_t)a->in[1];
			aggr_set[a->in[0]] = 1;
		}
		a->out[0] = 0; a->nout = 1;
		return (IO_SUCCESS);
	case 1:					/* kPMGetAggressiveness */
		if (!SHAPE(1, 0, 1, 0))
			return (IO_BADARG);
		if (a->in[0] >= NAGGR || !aggr_set[a->in[0]])
			return (IO_ERROR_NOVALUE);
		a->out[0] = aggr[a->in[0]]; a->nout = 1;
		return (IO_SUCCESS);
	case 2:					/* kPMSleepSystem: the result is in the scalar */
		if (!SHAPE(0, 0, 1, 0))
			return (IO_BADARG);
		a->nout = 1;
		if (!root && td->td_ucred->cr_uid < 501)	/* XNU: root, an administrator or the user at the console */
			a->out[0] = (uint32_t)IO_NOTPRIVILEGED;
		else if (power_pm_get_type() == POWER_PM_TYPE_NONE)
			a->out[0] = (uint32_t)IO_UNSUPPORTED;
		else {
			power_pm_suspend(POWER_SLEEP_STATE_SUSPEND);
			a->out[0] = IO_SUCCESS;
		}
		return (IO_SUCCESS);
	case 3: case 4:				/* kPMAllowPowerChange, kPMCancelPowerChange */
		if (!SHAPE(1, 0, 0, 0))
			return (IO_BADARG);
		darwin_power_ack(a->in[0]);
		return (IO_SUCCESS);
	case 12:				/* kPMSetClamshellSleepState */
	case 18:				/* kPMSetLDMHibernationDisable */
		return (SHAPE(1, 0, 0, 0) ? IO_SUCCESS : IO_BADARG);
	case 5: case 6:				/* shutdown, restart: XNU has dropped them */
		return (SHAPE(0, 0, 0, 0) ? IO_UNSUPPORTED : IO_BADARG);
	case 9:					/* kPMSetUserAssertionLevels: powerd's */
		return (SHAPE(1, 0, 0, 0) ? IO_SUCCESS : IO_BADARG);
	case 10:				/* kPMActivityTickle */
		return (SHAPE(0, 0, 0, 0) ? IO_SUCCESS : IO_BADARG);
	case 11:				/* kPMGetSystemSleepType: normal sleep, and the day of a Mac's standby timer */
		if (!SHAPE(0, 0, 2, 0))
			return (IO_BADARG);
		if (!root)
			return (IO_NOTPRIVILEGED);
		a->out[0] = 2; a->out[1] = 86400; a->nout = 2;
		return (IO_SUCCESS);
	case 13: case 14:			/* sleep/wake watchdog and debug trigger */
		if (!SHAPE(0, 0, 0, 0))
			return (IO_BADARG);
		return (root ? IO_SUCCESS : IO_NOTPRIVILEGED);
	case 15:				/* kPMSetDisplayPowerOn */
		if (!SHAPE(1, 0, 0, 0))
			return (IO_BADARG);
		return (root ? IO_SUCCESS : IO_NOTPRIVILEGED);
	case 17:				/* kPMRequestIdleSleepRevert: 1, as a Mac that is awake */
		if (!SHAPE(0, 0, 1, 0))
			return (IO_BADARG);
		if (!root)
			return (IO_NOTPRIVILEGED);
		a->out[0] = 1; a->nout = 1;
		return (IO_SUCCESS);
	}
	return (IO_BADARG);
}

int
darwin_hidparam_method(struct thread *td __unused, struct iom *a)
{
	switch (a->sel) {
	case 3:					/* extPostEvent */
		if (!SHAPE(0, HIDPOSTEVENT_SIZE, 0, 0))
			return (IO_BADARG);
		return (IO_UNSUPPORTED);
	case 4:					/* extSetMouseLocation */
		if (a->nin != 0 || a->ninbytes != HIDFIXEDMOUSE_SIZE)
			return (IO_BADARG);
		return (IO_UNSUPPORTED);
	case 5:					/* extGetStateForSelector: caps lock, num lock, user idle */
		if (!SHAPE(1, 0, 1, 0) || a->in[0] < 1 || a->in[0] > 3)
			return (IO_BADARG);
		a->out[0] = 0; a->nout = 1;
		return (IO_SUCCESS);
	case 6:					/* extSetStateForSelector: XNU's has no selector left */
		return (IO_BADARG);
	case 8:					/* extUnregisterVirtualDisplay: nobody has a token */
	case 9:					/* extSetVirtualDisplayBounds */
		return (IO_BADARG);
	case 10:				/* extGetUserHidActivityState: not idle */
		if (!SHAPE(0, 0, 1, 0))
			return (IO_BADARG);
		a->out[0] = 0; a->nout = 1;
		return (IO_SUCCESS);
	}
	return (IO_UNSUPPORTED);		/* 0..2 are the server client's; 7, 11 need the screens */
}
