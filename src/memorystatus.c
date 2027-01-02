/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Memory pressure events of XNU (bsd/kern/kern_memorystatus_notify.c): EVFILT_MEMORYSTATUS (libdispatch's DISPATCH_SOURCE_TYPE_MEMORYPRESSURE) and the older
 * EVFILT_VM with NOTE_VM_PRESSURE.  The level is the one of kern.memorystatus_vm_pressure_level; FreeBSD has no event for it, so it is looked at once a second while
 * somebody listens.  kern.memorypressure_manual_trigger forces a level as on XNU (what Apple's `memory_pressure -S -l warn` writes).  The filter takes the slot of
 * FreeBSD's EVFILT_SENDFILE, which no program can register.  There is no jetsam: no process is ever killed for memory here, and no per process limits.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/event.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>

#include "darwinator.h"
#include "memorystatus.h"

static struct mtx ms_mtx;
static struct knlist ms_knotes;
static struct timeout_task ms_task;
static int ms_manual;			/* the level of the manual trigger, 0: none */
static int ms_last = 1;

static int
ms_level(void)
{
	return (ms_manual != 0 ? ms_manual : darwin_memorystatus_pressure_real());
}

int
darwin_memorystatus_pressure(void)
{
	return (ms_level());
}

static void
ms_check(void *arg __unused, int pending __unused)
{
	int level = ms_level();

	mtx_lock(&ms_mtx);
	if (level != ms_last) {
		ms_last = level;
		KNOTE_LOCKED(&ms_knotes, level);
	}
	if (!KNLIST_EMPTY(&ms_knotes))
		taskqueue_enqueue_timeout(taskqueue_thread, &ms_task, hz);
	mtx_unlock(&ms_mtx);
}

/* the fflags of a knote at a level: 0 when it did not ask for it */
static u_int
ms_note(const struct knote *kn, long level)
{
	if (kn->kn_kevent.ext[3] == DARWIN_EVFILT_VM_TAG)
		return (level > 1 ? kn->kn_sfflags & DARWIN_NOTE_VM_PRESSURE : 0);
	return (kn->kn_sfflags & (u_int)level);		/* NOTE_MEMORYSTATUS_PRESSURE_NORMAL 1, WARN 2, CRITICAL 4 */
}

static int
ms_attach(struct knote *kn)
{
	int level = ms_level();

	kn->kn_flags |= EV_CLEAR;
	mtx_lock(&ms_mtx);
	if (KNLIST_EMPTY(&ms_knotes)) {
		ms_last = level;
		taskqueue_enqueue_timeout(taskqueue_thread, &ms_task, hz);
	}
	if (level > 1)			/* a new listener hears of a pressure that is there */
		kn->kn_fflags = ms_note(kn, level);
	knlist_add(&ms_knotes, kn, 1);
	mtx_unlock(&ms_mtx);
	return (0);
}

static void
ms_detach(struct knote *kn)
{
	knlist_remove(&ms_knotes, kn, 0);
}

static int
ms_event(struct knote *kn, long hint)
{
	u_int note;

	if (hint != 0 && (note = ms_note(kn, hint)) != 0)
		kn->kn_fflags = note;
	return (kn->kn_fflags != 0);
}

static const struct filterops ms_filtops = {
	.f_isfd = 0,
	.f_attach = ms_attach,
	.f_detach = ms_detach,
	.f_event = ms_event,
};

/* kern.memorypressure_manual_trigger: (request << 16) | NOTE_MEMORYSTATUS_PRESSURE_*; XNU's errors */
int
darwin_memorypressure_trigger(int value)
{
	int request = (value >> 16) & 0xffff, level = value & 0xffff;

	if (request < 1 || request > 6 || (level != 1 && level != 2 && level != 4))
		return (EINVAL);
	ms_manual = level == 1 ? 0 : level;
	mtx_lock(&ms_mtx);
	ms_last = level;
	KNOTE_LOCKED(&ms_knotes, level);
	mtx_unlock(&ms_mtx);
	return (0);
}

/*
 * memorystatus_control(2), answered as macOS 26.7.2 answers it (tests/mac/memorystatus_control.c): root only; no jetsam, so limits and bands that are set are
 * accepted and not kept, and read back as "none".  The priority list (1, 35) is not served.
 */
int
darwin_memorystatus_control(struct thread *td, struct darwin_args *uap)
{
	int cmd = (int)uap->a[0];
	pid_t pid = (pid_t)uap->a[1];
	void *buf = (void *)uap->a[3];
	size_t len = (size_t)uap->a[4];
	static const int32_t nolimits[4] = { -1, 0, -1, 0 };	/* active limit and its attributes, inactive limit and its attributes */
	struct proc *p;

	if (cmd == 18 || cmd == 19 || cmd == 24)		/* the freezer: not there */
		return (EINVAL);
	if (td->td_ucred->cr_uid != 0)
		return (EPERM);
	if (len > 65536 && cmd != 3 && cmd != 35)
		return (EINVAL);
	td->td_retval[0] = 0;
	switch (cmd) {
	case 4:				/* GET_PRESSURE_STATUS */
		td->td_retval[0] = ms_level() != 1;
		return (0);
	case 2: case 7: case 8:		/* SET_PRIORITY_PROPERTIES, SET_ and GET_MEMLIMIT_PROPERTIES of a process */
		if (cmd != 2 && (buf == NULL || len != sizeof(nolimits)))
			return (EINVAL);
		if ((p = pfind(pid)) == NULL)
			return (ESRCH);
		PROC_UNLOCK(p);
		return (cmd == 8 ? copyout(nolimits, buf, sizeof(nolimits)) : 0);
	case 3:				/* GET_JETSAM_SNAPSHOT: nothing was ever killed */
	case 9: case 10: case 11: case 12:	/* privileged listener, lenient mode */
	case 14: case 15: case 16: case 17:	/* elevated inactive band, managed processes */
	case 21: case 38:
		return (0);
	default:
		return (EINVAL);
	}
}

void
darwin_memorystatus_init(void)
{
	mtx_init(&ms_mtx, "darwin memorystatus", NULL, MTX_DEF);
	knlist_init_mtx(&ms_knotes, &ms_mtx);
	TIMEOUT_TASK_INIT(taskqueue_thread, &ms_task, 0, ms_check, NULL);
	if (kqueue_add_filteropts(EVFILT_SENDFILE, &ms_filtops) != 0)
		printf("darwinator: EVFILT_MEMORYSTATUS is not available\n");
}

void
darwin_memorystatus_fini(void)
{
	(void)kqueue_del_filteropts(EVFILT_SENDFILE);
	while (taskqueue_cancel_timeout(taskqueue_thread, &ms_task, NULL) != 0)
		taskqueue_drain_timeout(taskqueue_thread, &ms_task);
	knlist_destroy(&ms_knotes);
	mtx_destroy(&ms_mtx);
}
