/*
 * Copyright (c) 2004-2021 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 *
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 *
 * Modified for pearOS: /dev/fsevents for the FreeBSD kernel.  The structure follows bsd/vfs/vfs_fsevents.c of xnu (the watcher table, the
 * event queue of each watcher, the record that read() returns, the coalescing of equal events, the drops); the place where events
 * are made is not the VFS of xnu (add_fsevent() calls in the vnode layer) but the Darwin system calls of this module: a wrapper around
 * each Darwin call that changes a file (open with O_CREAT, mkdir, unlink, rename, chmod ...) sends the event that xnu sends for that call.
 * Files opened for writing by a Darwin process get a file operations table of their own that remembers the first write
 * (xnu's FWASWRITTEN) and sends FSE_CONTENT_MODIFIED when the last reference to the open file goes away.
 * Not covered: changes made by FreeBSD-native processes (no Darwin system call), FSE_DOCID_*, FSE_ACTIVITY, FSE_UNMOUNT_PENDING,
 * FSE_CLONE (a clone reports FSE_CREATE_FILE of the new file only), FSE_EXCHANGE (exchangedata answers ENOTSUP) and FSE_FINDER_INFO_CHANGED.
 * See docs/development/FSEVENTS-KERNEL.md.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/sysctl.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/selinfo.h>
#include <sys/poll.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/event.h>
#include <sys/fcntl.h>
#include <sys/namei.h>
#include <sys/stat.h>
#include <sys/sysent.h>
#include <sys/syscallsubr.h>
#include <sys/sysproto.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/mount.h>
#include <sys/ioccom.h>
#include <sys/filio.h>
#include <sys/time.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/user.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "darwin_fsevents.h"


static MALLOC_DEFINE(M_FSEVENT, "fsevents", "/dev/fsevents");

#define	MAX_WATCHERS		8
#define	DEFAULT_MAX_KFS_EVENTS	4096		/* xnu: kern.maxkfsevents */
#define	EVENT_DELAY_IN_MS	10
#define	MAX_NUM_PENDING		16
#define	EVBUF_SIZE		4096		/* one record: 2 paths of MAXPATHLEN and the fixed fields fit */

#define	KFSE_COMBINED_EVENTS		0x0001
#define	KFSE_CONTAINS_DROPPED_EVENTS	0x0002

#define	WATCHER_DROPPED_EVENTS		0x0001
#define	WATCHER_CLOSING			0x0002
#define	WATCHER_WANTS_COMPACT_EVENTS	0x0004
#define	WATCHER_WANTS_EXTENDED_INFO	0x0008
#define	WATCHER_APPLE_SYSTEM_SERVICE	0x0010

#define	FSEVENTS_WATCHER_ENTITLEMENT		"com.apple.private.vfs.fsevents-watcher"
#define	FSEVENTS_ACCESS_GRANTED_ENTITLEMENT	"com.apple.private.vfs.fsevents-access-granted-watcher"
#define	FSEVENTS_ACTIVITY_ENTITLEMENT		"com.apple.private.vfs.fsevents-activity-watcher"

/* what a file operation knows about the file: the fields of xnu's fse_info (nlink is not sent) */
struct fse_finfo {
	uint64_t	ino;
	uint32_t	dev;
	int32_t		mode;
	uint32_t	uid;
	uint32_t	document_id;
};

struct kfs_event {
	uint64_t	abstime;	/* when the event happened (mach_absolute_time: nanoseconds of uptime) */
	int16_t		type;
	uint16_t	flags;
	volatile u_int	refcount;
	pid_t		pid;
	struct fse_finfo info;
	struct kfs_event *dest;		/* the second file of FSE_RENAME */
	char		*str;
	uint16_t	len;		/* with the NUL */
};

struct fs_event_watcher {
	int8_t		*event_list;
	int32_t		num_events;
	uint32_t	*devices_not_to_watch;
	uint32_t	num_devices;
	int32_t		flags;
	struct kfs_event **event_queue;
	int32_t		eventq_size;
	int32_t		num_readers;
	int32_t		rd, wr;
	int32_t		my_id;
	uint32_t	num_dropped;
	uint64_t	max_event_id;
	pid_t		pid;
	char		proc_name[2 * MAXCOMLEN + 1];
	struct selinfo	si;
};

static struct mtx fse_mtx;
static struct fs_event_watcher *watcher_table[MAX_WATCHERS];
static int16_t fs_event_type_watchers[FSE_MAX_EVENTS];
static int max_kfs_events = DEFAULT_MAX_KFS_EVENTS;
static u_int num_events_outstanding;
static int num_dropped;
static int nwatchers;
static int timer_set;
static struct callout fse_co;
static u_int fse_nfiles;		/* open files that carry our file operations */
static bool fse_inited;

/* the last event, for the coalescing of equal events */
static int last_event_type = -1;
static char last_str[MAXPATHLEN];
static uint64_t last_coalesced_time;
static pid_t last_pid = -1;
static struct kfs_event *last_event_ptr;
int fse_last_coalesced;

SYSCTL_DECL(_kern_darwinator);
static SYSCTL_NODE(_kern_darwinator, OID_AUTO, fsevents, CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "/dev/fsevents");
SYSCTL_UINT(_kern_darwinator_fsevents, OID_AUTO, files, CTLFLAG_RD, &fse_nfiles, 0, "open files that carry the file operations of fsevents (the module cannot unload while there are some)");
SYSCTL_INT(_kern_darwinator_fsevents, OID_AUTO, watchers, CTLFLAG_RD, &nwatchers, 0, "open watchers");
SYSCTL_UINT(_kern_darwinator_fsevents, OID_AUTO, outstanding, CTLFLAG_RD, &num_events_outstanding, 0, "events queued for a watcher");
SYSCTL_INT(_kern_darwinator_fsevents, OID_AUTO, dropped, CTLFLAG_RD, &num_dropped, 0, "events lost because no event record was free");
SYSCTL_INT(_kern_darwinator_fsevents, OID_AUTO, coalesced, CTLFLAG_RD, &fse_last_coalesced, 0, "events dropped as equal to the previous one");
SYSCTL_INT(_kern_darwinator_fsevents, OID_AUTO, max_events, CTLFLAG_RWTUN, &max_kfs_events, 0, "event records that can be queued at once (kern.maxkfsevents)");

/* ---- events ---- */

static void
release_event_ref(struct kfs_event *k)
{
	if (k == NULL)
		return;
	if (refcount_release(&k->refcount)) {
		struct kfs_event *d = k->dest;

		free(k->str, M_FSEVENT);
		free(k, M_FSEVENT);
		atomic_subtract_int(&num_events_outstanding, 1);
		release_event_ref(d);
	}
}

static struct kfs_event *
kfse_new(int type, uint64_t now, pid_t pid, const char *str, const struct fse_finfo *fi, uint32_t dev)
{
	struct kfs_event *k = malloc(sizeof(*k), M_FSEVENT, M_NOWAIT | M_ZERO);

	if (k == NULL)
		return (NULL);
	refcount_init(&k->refcount, 1);
	k->type = (int16_t)type;
	k->abstime = now;
	k->pid = pid;
	if (str != NULL) {
		char vp[MAXPATHLEN + 32];
		size_t n;

		/* only the data volume is shown under /System/Volumes/Data; another mounted volume keeps its path (a Mac says /Volumes/NAME/...) */
		if ((dev == 0 || dev == 16777225) && darwin_volume_path(str, vp, sizeof(vp)) != 0)
			str = vp;
		n = strlen(str) + 1;

		if (n > 0x7fff)
			n = 0x7fff;
		k->str = malloc(n, M_FSEVENT, M_NOWAIT);
		if (k->str == NULL) {
			free(k, M_FSEVENT);
			return (NULL);
		}
		memcpy(k->str, str, n - 1);
		k->str[n - 1] = '\0';
		k->len = (uint16_t)n;
	}
	if (fi != NULL)
		k->info = *fi;
	return (k);
}

/* ---- watchers ---- */

static void fsevents_wakeup(struct fs_event_watcher *w);

static bool
watcher_cares_about_dev(struct fs_event_watcher *w, uint32_t dev)
{
	uint32_t i;

	if (w->devices_not_to_watch == NULL)
		return (true);
	for (i = 0; i < w->num_devices; i++)
		if (dev == w->devices_not_to_watch[i])
			return (false);
	return (true);
}

static void
fsevents_wakeup(struct fs_event_watcher *w)
{
	mtx_assert(&fse_mtx, MA_OWNED);
	selwakeup(&w->si);
	KNOTE_LOCKED(&w->si.si_note, 0);
	wakeup(w);
}

static void
delayed_event_delivery(void *arg)
{
	int i;

	mtx_assert(&fse_mtx, MA_OWNED);
	for (i = 0; i < MAX_WATCHERS; i++)
		if (watcher_table[i] != NULL && watcher_table[i]->rd != watcher_table[i]->wr)
			fsevents_wakeup(watcher_table[i]);
	timer_set = 0;
}

static int
watcher_add_event(struct fs_event_watcher *w, struct kfs_event *k)
{
	int32_t num_pending = 0;

	mtx_assert(&fse_mtx, MA_OWNED);
	if (k->abstime > w->max_event_id)
		w->max_event_id = k->abstime;
	if (((w->wr + 1) % w->eventq_size) == w->rd) {
		w->flags |= WATCHER_DROPPED_EVENTS;
		fsevents_wakeup(w);
		return (ENOSPC);
	}
	refcount_acquire(&k->refcount);
	w->event_queue[w->wr] = k;
	w->wr = (w->wr + 1) % w->eventq_size;

	/* wake the reader at once when more than MAX_NUM_PENDING events wait, else after EVENT_DELAY_IN_MS ms */
	if (w->rd < w->wr)
		num_pending = w->wr - w->rd;
	if (w->rd > w->wr)
		num_pending = w->wr + w->eventq_size - w->rd;
	if (num_pending > (w->eventq_size * 3 / 4) && !(w->flags & WATCHER_APPLE_SYSTEM_SERVICE)) {
		/* a program that is not a system service and falls behind loses its queue: it gets FSE_EVENTS_DROPPED */
		while (w->rd != w->wr) {
			struct kfs_event *q = w->event_queue[w->rd];

			w->event_queue[w->rd] = NULL;
			w->rd = (w->rd + 1) % w->eventq_size;
			release_event_ref(q);
		}
		w->flags |= WATCHER_DROPPED_EVENTS;
		if (darwin_debug >= 1)
			printf("fsevents: watcher falling behind: %s (pid: %d) q_size: %4d flags: 0x%x\n", w->proc_name, w->pid, w->eventq_size, w->flags);
		fsevents_wakeup(w);
	} else if (num_pending > MAX_NUM_PENDING)
		fsevents_wakeup(w);
	else if (!timer_set) {
		callout_reset_sbt(&fse_co, EVENT_DELAY_IN_MS * SBT_1MS, 0, delayed_event_delivery, NULL, 0);
		timer_set = 1;
	}
	return (0);
}

static int
add_watcher(struct thread *td, int8_t *event_list, int32_t num_events, int32_t eventq_size, struct fs_event_watcher **out)
{
	struct fs_event_watcher *w;
	int i;

	if (eventq_size <= 0 || eventq_size > 100 * max_kfs_events)
		eventq_size = max_kfs_events;
	if (num_events > FSE_ACTIVITY && event_list[FSE_ACTIVITY] != FSE_IGNORE &&
	    !darwin_has_entitlement(td, FSEVENTS_ACTIVITY_ENTITLEMENT))
		event_list[FSE_ACTIVITY] = FSE_IGNORE;
	w = malloc(sizeof(*w), M_FSEVENT, M_WAITOK | M_ZERO);
	w->event_queue = mallocarray(eventq_size, sizeof(struct kfs_event *), M_FSEVENT, M_WAITOK | M_ZERO);
	w->event_list = event_list;
	w->num_events = num_events;
	w->eventq_size = eventq_size;
	w->pid = td->td_proc->p_pid;
	strlcpy(w->proc_name, td->td_proc->p_comm, sizeof(w->proc_name));
	/* entitled processes are Apple's system services: they see every directory and are never cut off */
	if (darwin_has_entitlement(td, FSEVENTS_WATCHER_ENTITLEMENT) || darwin_has_entitlement(td, FSEVENTS_ACCESS_GRANTED_ENTITLEMENT) ||
	    darwin_has_entitlement(td, FSEVENTS_ACTIVITY_ENTITLEMENT))
		w->flags |= WATCHER_APPLE_SYSTEM_SERVICE;
	else if (darwin_debug >= 1)
		printf("fsevents: watcher %s (pid: %d) - Using /dev/fsevents directly is unsupported.  Migrate to FSEventsFramework\n", w->proc_name, w->pid);
	knlist_init_mtx(&w->si.si_note, &fse_mtx);

	mtx_lock(&fse_mtx);
	for (i = 0; i < MAX_WATCHERS; i++)
		if (watcher_table[i] == NULL) {
			w->my_id = i;
			watcher_table[i] = w;
			break;
		}
	if (i >= MAX_WATCHERS) {
		mtx_unlock(&fse_mtx);
		printf("fsevents: too many watchers!\n");
		knlist_destroy(&w->si.si_note);
		free(w->event_queue, M_FSEVENT);
		free(w, M_FSEVENT);
		return (ENOSPC);
	}
	for (i = 0; i < num_events; i++)
		if (event_list[i] != FSE_IGNORE && i < FSE_MAX_EVENTS)
			fs_event_type_watchers[i]++;
	nwatchers++;
	mtx_unlock(&fse_mtx);
	*out = w;
	return (0);
}

static void
remove_watcher(struct fs_event_watcher *w)
{
	int i;

	mtx_lock(&fse_mtx);
	w->flags |= WATCHER_CLOSING;
	for (i = 0; i < MAX_WATCHERS; i++)
		if (watcher_table[i] == w) {
			watcher_table[i] = NULL;
			break;
		}
	for (i = 0; i < w->num_events; i++)
		if (w->event_list[i] != FSE_IGNORE && i < FSE_MAX_EVENTS && fs_event_type_watchers[i] > 0)
			fs_event_type_watchers[i]--;
	nwatchers--;
	wakeup(w);
	/* a reader that sleeps holds a reference to the file, so it cannot be here; the queue is ours alone */
	while (w->rd != w->wr) {
		struct kfs_event *q = w->event_queue[w->rd];

		w->event_queue[w->rd] = NULL;
		w->rd = (w->rd + 1) % w->eventq_size;
		mtx_unlock(&fse_mtx);
		release_event_ref(q);
		mtx_lock(&fse_mtx);
	}
	mtx_unlock(&fse_mtx);
	seldrain(&w->si);
	knlist_destroy(&w->si.si_note);
	free(w->devices_not_to_watch, M_FSEVENT);
	free(w->event_list, M_FSEVENT);
	free(w->event_queue, M_FSEVENT);
	free(w, M_FSEVENT);
}

/* ---- add an event (add_fsevent of xnu) ---- */

static inline bool
need_fsevent(int type)
{
	return (type >= 0 && type < FSE_MAX_EVENTS && fs_event_type_watchers[type] != 0);
}

static bool
fse_never_coalesced(int type)
{
	return (type == FSE_CREATE_FILE || type == FSE_DELETE || type == FSE_RENAME || type == FSE_EXCHANGE || type == FSE_CHOWN ||
	    type == FSE_DOCID_CHANGED || type == FSE_DOCID_CREATED || type == FSE_CLONE || type == FSE_ACTIVITY);
}

/*
 * One event: the path (and the file's facts) of the first file; for FSE_RENAME the path and the facts of the second (the facts NULL when
 * the target did not exist).  Equal events of the same kind, process and path within a second are dropped (xnu coalesces them too).
 */
static int
fse_post(struct thread *td, int type, const char *s1, const struct fse_finfo *i1, const char *s2, const struct fse_finfo *i2)
{
	struct kfs_event *k, *kd = NULL;
	struct fs_event_watcher *w;
	struct timespec ts;
	uint64_t now;
	pid_t pid = td->td_proc->p_pid;
	int i;
	uint32_t dev = i1 != NULL ? i1->dev : 0;

	if (type < 0 || type >= FSE_MAX_EVENTS)
		return (EINVAL);
	if (!need_fsevent(type) || s1 == NULL)
		return (0);
	nanouptime(&ts);
	now = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;

	mtx_lock(&fse_mtx);
	if (!need_fsevent(type)) {
		mtx_unlock(&fse_mtx);
		return (0);
	}
	if (!fse_never_coalesced(type)) {
		if (type == last_event_type && now - last_coalesced_time < 1000000000ULL && last_pid == pid && last_str[0] != '\0' &&
		    strcmp(last_str, s1) == 0) {
			fse_last_coalesced++;
			mtx_unlock(&fse_mtx);
			return (0);
		}
		strlcpy(last_str, s1, sizeof(last_str));
		last_event_type = type;
		last_coalesced_time = now;
		last_pid = pid;
	}
	if ((int)num_events_outstanding + (s2 != NULL ? 2 : 1) > max_kfs_events) {
		/* no free event record: every watcher is told that events were lost */
		num_dropped++;
		for (i = 0; i < MAX_WATCHERS; i++)
			if ((w = watcher_table[i]) != NULL) {
				w->flags |= WATCHER_DROPPED_EVENTS;
				fsevents_wakeup(w);
			}
		mtx_unlock(&fse_mtx);
		return (ENOSPC);
	}
	atomic_add_int(&num_events_outstanding, s2 != NULL ? 2 : 1);
	mtx_unlock(&fse_mtx);

	k = kfse_new(type, now, pid, s1, i1, dev);
	if (s2 != NULL && k != NULL) {
		kd = kfse_new(type, now, pid, s2, i2, i2 != NULL && i2->dev != 0 ? i2->dev : dev);
		if (kd == NULL) {
			free(k->str, M_FSEVENT);
			free(k, M_FSEVENT);
			k = NULL;
		}
	}
	if (k == NULL) {
		atomic_subtract_int(&num_events_outstanding, s2 != NULL ? 2 : 1);
		return (ENOMEM);
	}
	k->dest = kd;

	mtx_lock(&fse_mtx);
	last_event_ptr = k;
	for (i = 0; i < MAX_WATCHERS; i++) {
		w = watcher_table[i];
		if (w == NULL)
			continue;
		if (type < w->num_events && w->event_list[type] == FSE_REPORT && watcher_cares_about_dev(w, dev))
			if (watcher_add_event(w, k) != 0)
				w->num_dropped++;
	}
	mtx_unlock(&fse_mtx);
	release_event_ref(k);	/* the creator's reference; the events are freed when the last watcher has read them */
	return (0);
}

/* ---- the record that read() returns ---- */

static int
fill(char *buf, int idx, uint16_t type, uint16_t size, const void *data)
{
	memcpy(buf + idx, &type, 2);
	memcpy(buf + idx + 2, &size, 2);
	if (size > 0)
		memcpy(buf + idx + 4, data, size);
	return (idx + 4 + size);
}

/* type, pid, then (arg type, size, bytes) tuples, then the time of the last file and FSE_ARG_DONE; as copy_out_kfse() of xnu */
static int
format_kfse(struct fs_event_watcher *w, struct kfs_event *k, char *buf)
{
	struct kfs_event *cur = k;
	int32_t type;
	int idx = 0;
	uint16_t done = FSE_ARG_DONE;

	if (k->type == FSE_RENAME && k->dest == NULL)
		return (0);
	if (w->flags & WATCHER_WANTS_EXTENDED_INFO) {
		type = k->type & FSE_TYPE_MASK;
		if (k->flags & KFSE_CONTAINS_DROPPED_EVENTS)
			type |= (FSE_CONTAINS_DROPPED_EVENTS << FSE_FLAG_SHIFT);
		else if (k->flags & KFSE_COMBINED_EVENTS)
			type |= (FSE_COMBINED_EVENTS << FSE_FLAG_SHIFT);
	} else
		type = k->type;
	memcpy(buf + idx, &type, 4);
	idx += 4;
	memcpy(buf + idx, &k->pid, 4);
	idx += 4;
	for (;;) {
		if (cur->str == NULL || cur->str[0] == '\0')
			idx = fill(buf, idx, FSE_ARG_STRING, 2, "/");
		else
			idx = fill(buf, idx, FSE_ARG_STRING, cur->len, cur->str);
		if (cur->info.dev == 0 && cur->info.ino == 0)
			break;		/* the target of a rename that did not exist: no facts, and the record ends here */
		if (w->flags & WATCHER_WANTS_COMPACT_EVENTS) {
			/* fse_info up to nlink: ino, dev, mode, uid, document_id */
			idx = fill(buf, idx, FSE_ARG_FINFO, 24, &cur->info);
		} else {
			idx = fill(buf, idx, FSE_ARG_DEV, 4, &cur->info.dev);
			idx = fill(buf, idx, FSE_ARG_INO, 8, &cur->info.ino);
			idx = fill(buf, idx, FSE_ARG_MODE, 4, &cur->info.mode);
			idx = fill(buf, idx, FSE_ARG_UID, 4, &cur->info.uid);
			idx = fill(buf, idx, FSE_ARG_GID, 4, &cur->info.document_id);
		}
		if (cur->dest == NULL)
			break;
		cur = cur->dest;
	}
	idx = fill(buf, idx, FSE_ARG_INT64, 8, &cur->abstime);
	memcpy(buf + idx, &done, 2);
	return (idx + 2);
}

static bool
is_ignored_directory(const char *path)
{
	if (path == NULL)
		return (false);
	return (strnstr(path, "/.Spotlight-V100/", MAXPATHLEN) != NULL || strnstr(path, "/.MobileBackups/", MAXPATHLEN) != NULL ||
	    strnstr(path, "/Backups.backupdb/", MAXPATHLEN) != NULL);
}

static int
fse_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct fs_event_watcher *w = fp->f_data;
	char *buf;
	int error = 0, skipped;

	if (uio->uio_resid < 2048)
		return (EINVAL);		/* need at least 2048 bytes of space (maxpathlen + 1 event buf) */
	buf = malloc(EVBUF_SIZE, M_FSEVENT, M_WAITOK);
	mtx_lock(&fse_mtx);
	if (w->flags & WATCHER_CLOSING) {
		mtx_unlock(&fse_mtx);
		free(buf, M_FSEVENT);
		return (0);
	}
	if (w->num_readers != 0) {		/* one reader at a time */
		mtx_unlock(&fse_mtx);
		free(buf, M_FSEVENT);
		return (EAGAIN);
	}
	w->num_readers++;
restart:
	if (w->rd == w->wr) {
		/* nothing to do: sleep (xnu sleeps whatever O_NONBLOCK says; a program polls first) */
		error = msleep(w, &fse_mtx, PUSER | PCATCH, "fsevents_empty", 0);
		if (error != 0 || (w->flags & WATCHER_CLOSING))
			goto out;
	}
	if (w->flags & WATCHER_DROPPED_EVENTS) {
		/* events were lost: say so first, as a record without arguments */
		int32_t v[2] = { FSE_EVENTS_DROPPED, 0 };
		uint16_t done = FSE_ARG_DONE;

		w->flags &= ~WATCHER_DROPPED_EVENTS;
		mtx_unlock(&fse_mtx);
		memcpy(buf, v, 8);
		memcpy(buf + 8, &done, 2);
		error = uiomove(buf, 10, uio);
		mtx_lock(&fse_mtx);
		if (error != 0)
			goto out;
	}
	skipped = 0;
	while (uio->uio_resid > 0 && w->rd != w->wr) {
		struct kfs_event *k = w->event_queue[w->rd];
		int n;

		if (w->flags & WATCHER_CLOSING)
			break;
		if (k == NULL || k->type == FSE_INVALID || k->type >= w->num_events)
			break;
		if (w->event_list[k->type] == FSE_REPORT) {
			if (!(w->flags & WATCHER_APPLE_SYSTEM_SERVICE) && is_ignored_directory(k->str)) {
				skipped = 1;	/* not a system service: some directories are not for it */
			} else {
				skipped = 0;
				if (last_event_ptr == k) {
					last_event_ptr = NULL;
					last_event_type = -1;
					last_coalesced_time = 0;
				}
				n = format_kfse(w, k, buf);
				if (n > uio->uio_resid)
					break;	/* does not fit: it stays in the queue for the next read */
				if (n > 0) {
					mtx_unlock(&fse_mtx);
					error = uiomove(buf, n, uio);
					mtx_lock(&fse_mtx);
					if (error != 0)
						break;
				}
			}
		}
		w->event_queue[w->rd] = NULL;
		w->rd = (w->rd + 1) % w->eventq_size;
		mtx_unlock(&fse_mtx);
		release_event_ref(k);
		mtx_lock(&fse_mtx);
	}
	if (skipped && error == 0 && uio->uio_resid == 0)
		skipped = 0;
	if (skipped && error == 0 && w->rd == w->wr)
		goto restart;
out:
	w->num_readers--;
	mtx_unlock(&fse_mtx);
	free(buf, M_FSEVENT);
	return (error);
}

static int
fse_write(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	return (EBADF);
}

static int
fse_truncate(struct file *fp, off_t length, struct ucred *cred, struct thread *td)
{
	return (EINVAL);
}

static int
fse_ioctl(struct file *fp, u_long cmd, void *data, struct ucred *cred, struct thread *td)
{
	struct fs_event_watcher *w = fp->f_data;
	int ret = 0;

	switch (cmd) {
	case FIONBIO:
	case FIOASYNC:
		break;
	case DARWIN_FSEVENTS_WANT_COMPACT_EVENTS:
		mtx_lock(&fse_mtx);
		w->flags |= WATCHER_WANTS_COMPACT_EVENTS;
		mtx_unlock(&fse_mtx);
		break;
	case DARWIN_FSEVENTS_WANT_EXTENDED_INFO:
		mtx_lock(&fse_mtx);
		w->flags |= WATCHER_WANTS_EXTENDED_INFO;
		mtx_unlock(&fse_mtx);
		break;
	case DARWIN_FSEVENTS_GET_CURRENT_ID:
		mtx_lock(&fse_mtx);
		*(uint64_t *)data = w->max_event_id;
		mtx_unlock(&fse_mtx);
		break;
	case DARWIN_FSEVENTS_DEVICE_FILTER: {	/* {u_int32 num_devices; user pointer to num_devices dev_t (32 bit)}, packed to 4 */
		uint32_t num;
		uint64_t uaddr;
		uint32_t *devs = NULL, *old;

		memcpy(&num, data, 4);
		memcpy(&uaddr, (char *)data + 4, 8);
		if (num > 256) {
			ret = EINVAL;
			break;
		}
		if (num != 0) {
			devs = malloc(num * sizeof(uint32_t), M_FSEVENT, M_WAITOK);
			if ((ret = copyin((void *)(uintptr_t)uaddr, devs, num * sizeof(uint32_t))) != 0) {
				free(devs, M_FSEVENT);
				break;
			}
		}
		mtx_lock(&fse_mtx);
		old = w->devices_not_to_watch;
		w->devices_not_to_watch = devs;
		w->num_devices = num;
		mtx_unlock(&fse_mtx);
		free(old, M_FSEVENT);
		break;
	}
	case DARWIN_FSEVENTS_UNMOUNT_PENDING_ACK:
		ret = EINVAL;			/* FSE_UNMOUNT_PENDING is never sent here, so nothing is waiting for an acknowledgement */
		break;
	default:
		ret = EINVAL;
		break;
	}
	return (ret);
}

static int
fse_poll(struct file *fp, int events, struct ucred *cred, struct thread *td)
{
	struct fs_event_watcher *w = fp->f_data;
	int revents = 0;

	mtx_lock(&fse_mtx);
	if (w->flags & WATCHER_CLOSING)
		goto out;
	if (events & (POLLIN | POLLRDNORM)) {
		if (w->rd != w->wr)
			revents |= events & (POLLIN | POLLRDNORM);
		else
			selrecord(td, &w->si);
	}
out:
	mtx_unlock(&fse_mtx);
	return (revents);
}

static int
fse_kqread_event(struct knote *kn, long hint)
{
	struct fs_event_watcher *w = kn->kn_hook;
	int32_t rd = w->rd, wr = w->wr;

	kn->kn_data = rd <= wr ? wr - rd : w->eventq_size - (rd - wr);
	return (kn->kn_data != 0);
}

static void
fse_kqread_detach(struct knote *kn)
{
	struct fs_event_watcher *w = kn->kn_hook;

	knlist_remove(&w->si.si_note, kn, 0);
}

static const struct filterops fse_read_filtops = {
	.f_isfd = 1,
	.f_detach = fse_kqread_detach,
	.f_event = fse_kqread_event,
};

static int
fse_kqfilter(struct file *fp, struct knote *kn)
{
	struct fs_event_watcher *w = fp->f_data;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &fse_read_filtops;
	kn->kn_hook = w;
	mtx_lock(&fse_mtx);
	knlist_add(&w->si.si_note, kn, 1);
	mtx_unlock(&fse_mtx);
	return (0);
}

static int
fse_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{
	return (EOPNOTSUPP);
}

static int
fse_close(struct file *fp, struct thread *td)
{
	struct fs_event_watcher *w = fp->f_data;

	fp->f_data = NULL;
	remove_watcher(w);
	return (0);
}

static int
fse_chmod(struct file *fp, mode_t mode, struct ucred *cred, struct thread *td)
{
	return (EINVAL);
}

static int
fse_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *cred, struct thread *td)
{
	return (EINVAL);
}

static int
fse_seek(struct file *fp, off_t offset, int whence, struct thread *td)
{
	return (ESPIPE);
}

static int
fse_fill_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{
	kif->kf_type = KF_TYPE_NONE;
	return (0);
}

static const struct fileops fse_fileops = {
	.fo_read = fse_read,
	.fo_write = fse_write,
	.fo_truncate = fse_truncate,
	.fo_ioctl = fse_ioctl,
	.fo_poll = fse_poll,
	.fo_kqfilter = fse_kqfilter,
	.fo_stat = fse_stat,
	.fo_close = fse_close,
	.fo_chmod = fse_chmod,
	.fo_chown = fse_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_seek = fse_seek,
	.fo_fill_kinfo = fse_fill_kinfo,
	.fo_flags = 0,
};

/* FSEVENTS_CLONE on /dev/fsevents: {int8 *event_list; int32 num_events; int32 event_queue_depth; int32 *fd} */
int
darwin_fsevents_clone(struct thread *td, void *uargs)
{
	struct { uint64_t list; int32_t nev, depth; uint64_t fdp; } fa;
	struct fs_event_watcher *w = NULL;
	struct file *fp;
	int8_t *event_list;
	int error, fd;

	if ((error = copyin(uargs, &fa, sizeof(fa))) != 0)
		return (error);
	if (fa.nev <= 0 || fa.nev > 4096)
		return (EINVAL);
	event_list = malloc(fa.nev, M_FSEVENT, M_WAITOK);
	if ((error = copyin((void *)(uintptr_t)fa.list, event_list, fa.nev)) != 0) {
		free(event_list, M_FSEVENT);
		return (error);
	}
	if ((error = add_watcher(td, event_list, fa.nev, fa.depth, &w)) != 0) {
		free(event_list, M_FSEVENT);
		return (error);
	}
	if ((error = falloc(td, &fp, &fd, 0)) != 0) {
		remove_watcher(w);
		return (error);
	}
	finit(fp, FREAD | FWRITE, DTYPE_NONE, w, &fse_fileops);
	error = copyout(&fd, (void *)(uintptr_t)fa.fdp, sizeof(int32_t));
	if (error != 0)
		fdclose(td, fp, fd);
	fdrop(fp, td);
	if (darwin_debug >= 1)
		printf("darwinator: %s[%d]: FSEVENTS_CLONE: fd %d (error %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, fd, error);
	td->td_retval[0] = 0;
	return (error);
}

/* ---- paths and facts ---- */

#define	DARWIN_AT_FDCWD		(-2)
#define	DARWIN_AT_SYMLINK_NOFOLLOW	0x0020
#define	DARWIN_AT_REMOVEDIR	0x0080

static inline int
fse_dfd(int64_t fd)
{
	return ((int)fd == DARWIN_AT_FDCWD ? AT_FDCWD : (int)fd);
}

/*
 * The files that had several names (APFS keeps VISHARDLINK on such a vnode): when the last name of one is deleted, xnu sends the path without the facts.  The
 * last ones seen are kept.
 */
static struct { uint64_t ino; uint32_t dev; } fse_linked[256];
static u_int fse_linked_next;

static bool
fse_linked_find(const struct fse_finfo *fi, bool forget)
{
	bool found = false;
	u_int i;

	mtx_lock(&fse_mtx);
	for (i = 0; i < nitems(fse_linked); i++)
		if (fse_linked[i].ino == fi->ino && fse_linked[i].dev == fi->dev) {
			found = true;
			if (forget)
				fse_linked[i].ino = 0;
		}
	mtx_unlock(&fse_mtx);
	return (found);
}

static void
fse_linked_add(const struct fse_finfo *fi)
{
	if (fse_linked_find(fi, false))
		return;
	mtx_lock(&fse_mtx);
	fse_linked[fse_linked_next].ino = fi->ino;
	fse_linked[fse_linked_next].dev = fi->dev;
	fse_linked_next = (fse_linked_next + 1) % nitems(fse_linked);
	mtx_unlock(&fse_mtx);
}

static void
fse_finfo_of(const struct stat *sb, struct fse_finfo *fi)
{
	memset(fi, 0, sizeof(*fi));
	fi->ino = darwin_file_id(sb);
	fi->dev = (uint32_t)darwin_from_dev(sb->st_dev);
	fi->mode = (int32_t)sb->st_mode;
	fi->uid = sb->st_uid;
	/* a file with several names is a hard link (APFS marks those vnodes VISHARDLINK) */
	if (S_ISREG(sb->st_mode) && sb->st_nlink > 1) {
		fi->mode |= (int32_t)FSE_MODE_HLINK;
		fse_linked_add(fi);
	}
}

/* the canonical path of a directory (or of an object that is followed): the absolute path of the vnode that the lookup ends at */
static int
fse_vp_path(struct vnode *vp, char *out, size_t outlen)
{
	char *fullpath, *freepath;
	int error;

	error = vn_fullpath_global(vp, &fullpath, &freepath);	/* not vn_fullpath: that one reads the process's root directory, which is gone while the process exits (and its files are closed) */
	if (error == 0) {
		strlcpy(out, fullpath, outlen);
		free(freepath, M_TEMP);
	}
	return (error);
}

static int
fse_lookup_path(struct thread *td, int dirfd, const char *kpath, bool follow, char *out, size_t outlen)
{
	struct nameidata nd;
	int error;

	NDINIT_AT(&nd, LOOKUP, (follow ? FOLLOW : NOFOLLOW) | LOCKLEAF | LOCKSHARED, UIO_SYSSPACE, kpath, dirfd);
	if ((error = namei(&nd)) != 0)
		return (error);
	NDFREE_PNBUF(&nd);
	error = fse_vp_path(nd.ni_vp, out, outlen);
	vput(nd.ni_vp);
	return (error);
}

/*
 * The path that xnu reports for the name KPATH (relative to DIRFD or the working directory): the real path of the directory that holds the name
 * (symbolic links resolved) and the last component as it is (xnu: path of the parent vnode + the name).  FOLLOW: the object itself.
 */
static int
fse_path(struct thread *td, int dirfd, const char *kpath, bool follow, char *out, size_t outlen)
{
	char *tmp, *slash;
	const char *leaf;
	size_t n;
	int error;

	if (kpath[0] == '\0')
		return (ENOENT);
	if (follow) {
		struct stat sb;

		/* only a symbolic link is followed to the path of its target; any other name is told as it was given (a file with two names has two paths, and the vnode knows just one) */
		if (kern_statat(td, AT_SYMLINK_NOFOLLOW, dirfd, kpath, UIO_SYSSPACE, &sb) != 0 || S_ISLNK(sb.st_mode))
			return (fse_lookup_path(td, dirfd, kpath, true, out, outlen));
	}
	tmp = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	strlcpy(tmp, kpath, MAXPATHLEN);
	n = strlen(tmp);
	while (n > 1 && tmp[n - 1] == '/')
		tmp[--n] = '\0';
	slash = strrchr(tmp, '/');
	leaf = slash != NULL ? slash + 1 : tmp;
	if (strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0 || strcmp(tmp, "/") == 0) {
		error = fse_lookup_path(td, dirfd, tmp, true, out, outlen);
	} else {
		if (slash == NULL)
			error = fse_lookup_path(td, dirfd, ".", true, out, outlen);
		else if (slash == tmp)
			error = fse_lookup_path(td, dirfd, "/", true, out, outlen);
		else {
			*slash = '\0';
			error = fse_lookup_path(td, dirfd, tmp, true, out, outlen);
		}
		if (error == 0) {
			n = strlen(out);
			if (n > 0 && out[n - 1] != '/')
				strlcat(out, "/", outlen);
			strlcat(out, leaf, outlen);
		}
	}
	free(tmp, M_TEMP);
	return (error);
}

/* facts and path of a name; ENOENT when it does not exist */
static int
fse_name(struct thread *td, int dirfd, const char *kpath, bool follow, char *path, size_t pathlen, struct fse_finfo *fi)
{
	struct stat sb;
	int error;

	error = kern_statat(td, follow ? 0 : AT_SYMLINK_NOFOLLOW, dirfd, kpath, UIO_SYSSPACE, &sb);
	if (error != 0)
		return (error);
	if (fi != NULL)
		fse_finfo_of(&sb, fi);
	return (fse_path(td, dirfd, kpath, follow, path, pathlen));
}

static inline bool
fse_in_dev(const char *path)
{
	return (strncmp(path, "/dev/", 5) == 0 || strcmp(path, "/dev") == 0);	/* events in /dev are not interesting (need_fsevent) */
}

/* post the event for a name that exists now (path and facts at this moment): FSE_ARG_VNODE */
static void
fse_post_name(struct thread *td, int type, int dirfd, const char *kpath, bool follow)
{
	char *path;
	struct fse_finfo fi;
	int error;

	if (!need_fsevent(type))
		return;
	path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	error = fse_name(td, dirfd, kpath, follow, path, MAXPATHLEN, &fi);
	if (error == 0 && !fse_in_dev(path))
		(void)fse_post(td, type, path, &fi, NULL, NULL);
	else if (darwin_debug >= 1)
		printf("fsevents: %s[%d]: no path for %s (type %d): error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, kpath, type, error);
	free(path, M_TEMP);
}

static int fse_fd_facts(struct thread *td, int fd, char *path, size_t pathlen, struct fse_finfo *fi);

static void
fse_post_fd(struct thread *td, int type, int fd)
{
	char *path;
	struct fse_finfo fi;
	int error;

	if (!need_fsevent(type))
		return;
	path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	error = fse_fd_facts(td, fd, path, MAXPATHLEN, &fi);
	if (error == 0 && !fse_in_dev(path))
		(void)fse_post(td, type, path, &fi, NULL, NULL);
	else if (darwin_debug >= 1)
		printf("fsevents: %s[%d]: no path for fd %d (type %d): error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, fd, type, error);
	free(path, M_TEMP);
}

/* ---- FWASWRITTEN: the file operations of a file that a Darwin process opened for writing ---- */

/*
 * Such a file gets a table of file operations of its own (a copy of the one it had, with write, truncate and close replaced).  The table says whether the file
 * was written (xnu's FWASWRITTEN: a write, a truncate by ftruncate or O_TRUNC), keeps the path that the open was given (the name cache of a file system may not
 * know a file that was just made, and a closing file must be told with its path), and sends FSE_CONTENT_MODIFIED when the last reference to the open file is
 * dropped: on close(2), or when the process ends.
 */
struct fse_vops {
	struct fileops		ops;
	const struct fileops	*orig;
	char			*path;
	bool			written;
};

static inline struct fse_vops *
fse_vops_of(const struct fileops *ops)
{
	return ((struct fse_vops *)__DECONST(void *, ops));
}

static int fse_vn_close(struct file *fp, struct thread *td);

static inline bool
fse_ours(const struct fileops *ops)
{
	return (ops->fo_close == fse_vn_close);
}

/* facts and path of an open file: the path of the vnode when the name cache has it, else the one that the open was given */
static int
fse_file_facts(struct thread *td, struct file *fp, char *path, size_t pathlen, struct fse_finfo *fi)
{
	struct stat sb;
	int error;

	if (fp->f_vnode == NULL)
		return (EINVAL);
	error = fo_stat(fp, &sb, td->td_ucred);
	if (error != 0)
		return (error);
	if (fi != NULL)
		fse_finfo_of(&sb, fi);
	vref(fp->f_vnode);
	error = fse_vp_path(fp->f_vnode, path, pathlen);
	vrele(fp->f_vnode);
	if (error != 0 && fse_ours(fp->f_ops) && fse_vops_of(fp->f_ops)->path != NULL) {
		strlcpy(path, fse_vops_of(fp->f_ops)->path, pathlen);
		error = 0;
	}
	return (error);
}

static int
fse_fd_facts(struct thread *td, int fd, char *path, size_t pathlen, struct fse_finfo *fi)
{
	struct file *fp;
	cap_rights_t rights;
	int error;

	error = getvnode(td, fd, cap_rights_init_one(&rights, CAP_FSTAT), &fp);
	if (error != 0)
		return (error);
	error = fse_file_facts(td, fp, path, pathlen, fi);
	fdrop(fp, td);
	return (error);
}

static int
fse_vn_close(struct file *fp, struct thread *td)
{
	struct fse_vops *v = fse_vops_of(fp->f_ops);
	char *path = NULL;
	struct fse_finfo fi;
	int error;

	if (v->written && fp->f_vnode != NULL && need_fsevent(FSE_CONTENT_MODIFIED)) {
		path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
		if (fse_file_facts(td, fp, path, MAXPATHLEN, &fi) != 0) {
			free(path, M_TEMP);
			path = NULL;
		}
	}
	fp->f_ops = v->orig;
	error = v->orig->fo_close(fp, td);
	atomic_subtract_int(&fse_nfiles, 1);
	free(v->path, M_FSEVENT);
	free(v, M_FSEVENT);
	if (path != NULL) {
		if (!fse_in_dev(path))
			(void)fse_post(td, FSE_CONTENT_MODIFIED, path, &fi, NULL, NULL);
		free(path, M_TEMP);
	}
	return (error);
}

static int
fse_vn_write(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct fse_vops *v = fse_vops_of(fp->f_ops);
	int error = v->orig->fo_write(fp, uio, cred, flags, td);

	if (error == 0)
		v->written = true;
	return (error);
}

static int
fse_vn_truncate(struct file *fp, off_t length, struct ucred *cred, struct thread *td)
{
	struct fse_vops *v = fse_vops_of(fp->f_ops);
	int error = v->orig->fo_truncate(fp, length, cred, td);

	if (error == 0)
		v->written = true;
	return (error);
}

/* a regular file that a Darwin process opened for writing: from now on its writes are noticed; PATH is the name it was opened by (may be NULL) */
static void
fse_track_file(struct thread *td, int fd, bool written, const char *path)
{
	struct file *fp;
	cap_rights_t rights;
	struct fse_vops *v;

	if (getvnode(td, fd, cap_rights_init_one(&rights, CAP_FSTAT), &fp) != 0)
		return;
	if ((fp->f_flag & FWRITE) && fp->f_type == DTYPE_VNODE && fp->f_vnode != NULL && fp->f_vnode->v_type == VREG && !fse_ours(fp->f_ops)) {
		v = malloc(sizeof(*v), M_FSEVENT, M_WAITOK | M_ZERO);
		v->ops = *fp->f_ops;
		v->orig = fp->f_ops;
		v->ops.fo_close = fse_vn_close;
		v->ops.fo_write = fse_vn_write;
		v->ops.fo_truncate = fse_vn_truncate;
		v->written = written;
		if (path != NULL)
			v->path = strdup(path, M_FSEVENT);
		atomic_add_int(&fse_nfiles, 1);
		fp->f_ops = &v->ops;
	}
	fdrop(fp, td);
}

/* the file of fd was truncated or written by something that is not a write: FWASWRITTEN */
static void
fse_file_written(struct thread *td, int fd)
{
	struct file *fp;
	cap_rights_t rights;

	if (getvnode(td, fd, cap_rights_init_one(&rights, CAP_FSTAT), &fp) != 0)
		return;
	if (fse_ours(fp->f_ops))
		fse_vops_of(fp->f_ops)->written = true;
	fdrop(fp, td);
}

/* ---- the wrappers of the Darwin system calls ---- */

enum fse_kind {
	K_OPEN, K_OPENAT, K_UNLINK, K_UNLINKAT, K_RMDIR, K_MKDIR, K_MKDIRAT, K_CREATE, K_CREATEAT, K_SYMLINK, K_SYMLINKAT,
	K_LINK, K_LINKAT, K_RENAME, K_RENAMEAT, K_CHMOD, K_FCHMOD, K_FCHMODAT, K_CHOWN, K_LCHOWN, K_FCHOWN, K_FCHOWNAT,
	K_CHFLAGS, K_FCHFLAGS, K_TRUNCATE, K_FTRUNCATE, K_UTIMES, K_FUTIMES, K_SETXATTR, K_FSETXATTR, K_REMOVEXATTR, K_FREMOVEXATTR,
	K_CLONE, K_FCLONE,
};

static const struct { int code; enum fse_kind kind; } fse_calls[] = {
	{ 5, K_OPEN }, { 398, K_OPEN }, { 277, K_OPEN }, { 463, K_OPENAT }, { 464, K_OPENAT },
	{ 10, K_UNLINK }, { 472, K_UNLINKAT }, { 137, K_RMDIR },
	{ 136, K_MKDIR }, { 292, K_MKDIR }, { 475, K_MKDIRAT },
	{ 14, K_CREATE }, { 132, K_CREATE }, { 291, K_CREATE }, { 554, K_CREATEAT }, { 553, K_CREATEAT },
	{ 57, K_SYMLINK }, { 474, K_SYMLINKAT },
	{ 9, K_LINK }, { 471, K_LINKAT },
	{ 128, K_RENAME }, { 465, K_RENAMEAT }, { 488, K_RENAMEAT },
	{ 462, K_CLONE }, { 517, K_FCLONE },
	{ 15, K_CHMOD }, { 282, K_CHMOD }, { 124, K_FCHMOD }, { 283, K_FCHMOD }, { 467, K_FCHMODAT },
	{ 16, K_CHOWN }, { 364, K_LCHOWN }, { 123, K_FCHOWN }, { 468, K_FCHOWNAT },
	{ 34, K_CHFLAGS }, { 35, K_FCHFLAGS },
	{ 200, K_TRUNCATE }, { 201, K_FTRUNCATE },
	{ 138, K_UTIMES }, { 139, K_FUTIMES },
	{ 236, K_SETXATTR }, { 237, K_FSETXATTR }, { 238, K_REMOVEXATTR }, { 239, K_FREMOVEXATTR },
};

static sy_call_t *fse_orig[DARWIN_NSYSCALLS];
static bool fse_kind_set[DARWIN_NSYSCALLS];
static enum fse_kind fse_kind_of[DARWIN_NSYSCALLS];

#define	DARWIN_O_TRUNC	0x0400
#define	DARWIN_O_CREAT	0x0200

struct fse_pre {
	char		*path;		/* first name: the path before the call */
	struct fse_finfo fi;
	bool		have;
	char		*path2;		/* second name (rename's target) */
	struct fse_finfo fi2;
	bool		have2;
	bool		existed;
};

static char *
fse_copyin_path(const void *u)
{
	char *p = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);

	if (copyinstr(u, p, MAXPATHLEN, NULL) != 0) {
		free(p, M_TEMP);
		return (NULL);
	}
	return (p);
}

static void
fse_dirname(char *p)
{
	char *sl = strrchr(p, '/');

	if (sl == NULL)
		strlcpy(p, ".", 2);
	else if (sl == p)
		p[1] = '\0';
	else
		*sl = '\0';
}

/* the events of the call that has succeeded; PRE is what was found before it */
static void
fse_after(struct thread *td, enum fse_kind kind, struct darwin_args *uap, struct fse_pre *pre, const char *kp1, const char *kp2)
{
	switch (kind) {
	case K_UNLINK: case K_UNLINKAT: case K_RMDIR:
		if (pre->have) {
			struct fse_finfo fi = pre->fi;

			/* the last name of a file that had several: the path only, as xnu; the other names carry FSE_MODE_HLINK */
			bool last = S_ISREG(fi.mode) && (fi.mode & (int32_t)FSE_MODE_HLINK) == 0 && fse_linked_find(&fi, true);

			if (!fse_in_dev(pre->path))
				(void)fse_post(td, FSE_DELETE, pre->path, last ? NULL : &fi, NULL, NULL);
		}
		break;
	case K_RENAME: case K_RENAMEAT:
		if (pre->have && pre->path2 != NULL && !fse_in_dev(pre->path))
			(void)fse_post(td, FSE_RENAME, pre->path, &pre->fi, pre->path2, pre->have2 ? &pre->fi2 : NULL);
		/* RENAME_SWAP of renameatx_np: the other file moved too (xnu reports both) */
		if (td->td_sa.code == 488 && (uap->a[4] & 0x2) != 0 && pre->have && pre->have2 && !fse_in_dev(pre->path))
			(void)fse_post(td, FSE_RENAME, pre->path2, &pre->fi2, pre->path, &pre->fi);
		break;
	case K_CLONE:
		fse_post_name(td, FSE_CREATE_FILE, fse_dfd(uap->a[2]), kp1, false);
		break;
	case K_FCLONE:
		fse_post_name(td, FSE_CREATE_FILE, fse_dfd(uap->a[1]), kp1, false);
		break;
	case K_MKDIR:
		fse_post_name(td, FSE_CREATE_DIR, AT_FDCWD, kp1, false);
		break;
	case K_MKDIRAT:
		fse_post_name(td, FSE_CREATE_DIR, fse_dfd(uap->a[0]), kp1, false);
		break;
	case K_CREATE:
		fse_post_name(td, FSE_CREATE_FILE, AT_FDCWD, kp1, false);
		break;
	case K_CREATEAT:
		fse_post_name(td, FSE_CREATE_FILE, fse_dfd(uap->a[0]), kp1, false);
		break;
	case K_SYMLINK:
		fse_post_name(td, FSE_CREATE_FILE, AT_FDCWD, kp2, false);
		break;
	case K_SYMLINKAT:
		fse_post_name(td, FSE_CREATE_FILE, fse_dfd(uap->a[1]), kp2, false);
		break;
	case K_LINK: case K_LINKAT: {
		/* FSE_CREATE_FILE for the new name with the facts of the file, and FSE_STAT_CHANGED for the directory of the old name */
		int fd2 = kind == K_LINK ? AT_FDCWD : fse_dfd(uap->a[2]);
		char *np = malloc(MAXPATHLEN, M_TEMP, M_WAITOK), *od = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
		struct fse_finfo fi;

		if (fse_name(td, fd2, kp2, false, np, MAXPATHLEN, &fi) == 0 && !fse_in_dev(np)) {
			(void)fse_post(td, FSE_CREATE_FILE, np, &fi, NULL, NULL);
			if (pre->have && need_fsevent(FSE_STAT_CHANGED)) {
				struct stat sb;

				strlcpy(od, pre->path, MAXPATHLEN);
				fse_dirname(od);
				if (kern_statat(td, 0, AT_FDCWD, od, UIO_SYSSPACE, &sb) == 0) {
					fse_finfo_of(&sb, &fi);
					(void)fse_post(td, FSE_STAT_CHANGED, od, &fi, NULL, NULL);
				}
			}
		}
		free(np, M_TEMP);
		free(od, M_TEMP);
		break;
	}
	case K_CHMOD:
		fse_post_name(td, FSE_CHOWN, AT_FDCWD, kp1, true);
		break;
	case K_FCHMOD:
		fse_post_fd(td, FSE_CHOWN, (int)uap->a[0]);
		break;
	case K_FCHMODAT:
		fse_post_name(td, FSE_CHOWN, fse_dfd(uap->a[0]), kp1, !(uap->a[3] & DARWIN_AT_SYMLINK_NOFOLLOW));
		break;
	case K_CHOWN: case K_LCHOWN:
		if ((int)uap->a[1] != -1 || (int)uap->a[2] != -1)
			fse_post_name(td, FSE_CHOWN, AT_FDCWD, kp1, kind == K_CHOWN);
		break;
	case K_FCHOWN:
		if ((int)uap->a[1] != -1 || (int)uap->a[2] != -1)
			fse_post_fd(td, FSE_CHOWN, (int)uap->a[0]);
		break;
	case K_FCHOWNAT:
		if ((int)uap->a[2] != -1 || (int)uap->a[3] != -1)
			fse_post_name(td, FSE_CHOWN, fse_dfd(uap->a[0]), kp1, !(uap->a[4] & DARWIN_AT_SYMLINK_NOFOLLOW));
		break;
	case K_CHFLAGS: case K_TRUNCATE: case K_UTIMES:
		fse_post_name(td, FSE_STAT_CHANGED, AT_FDCWD, kp1, true);
		break;
	case K_FCHFLAGS: case K_FUTIMES:
		fse_post_fd(td, FSE_STAT_CHANGED, (int)uap->a[0]);
		break;
	case K_FTRUNCATE:
		fse_file_written(td, (int)uap->a[0]);
		fse_post_fd(td, FSE_STAT_CHANGED, (int)uap->a[0]);
		break;
	case K_SETXATTR:
		fse_post_name(td, FSE_XATTR_MODIFIED, AT_FDCWD, kp1, !(uap->a[5] & 1));
		break;
	case K_FSETXATTR:
		fse_post_fd(td, FSE_XATTR_MODIFIED, (int)uap->a[0]);
		break;
	case K_REMOVEXATTR:
		fse_post_name(td, FSE_XATTR_REMOVED, AT_FDCWD, kp1, !(uap->a[2] & 1));
		break;
	case K_FREMOVEXATTR:
		fse_post_fd(td, FSE_XATTR_REMOVED, (int)uap->a[0]);
		break;
	default:
		break;
	}
}

static int
fse_wrap(struct thread *td, struct darwin_args *uap)
{
	u_int code = td->td_sa.code;
	sy_call_t *orig = fse_orig[code];
	enum fse_kind kind;
	struct fse_pre pre = { 0 };
	char *kp1 = NULL, *kp2 = NULL;
	int dfd1 = AT_FDCWD, dfd2 = AT_FDCWD, error, oflags = 0;
	bool watch, is_open;

	if (code >= DARWIN_NSYSCALLS || orig == NULL || !fse_kind_set[code])
		return (ENOSYS);
	kind = fse_kind_of[code];
	is_open = kind == K_OPEN || kind == K_OPENAT;
	watch = nwatchers != 0;
	if (!watch)
		return (orig(td, uap));

	/* what is looked at before the call */
	switch (kind) {
	case K_OPEN:
		kp1 = fse_copyin_path((void *)uap->a[0]);
		oflags = (int)uap->a[1];
		break;
	case K_OPENAT:
		kp1 = fse_copyin_path((void *)uap->a[1]);
		dfd1 = fse_dfd(uap->a[0]);
		oflags = (int)uap->a[2];
		break;
	case K_UNLINK: case K_RMDIR: case K_MKDIR: case K_CREATE: case K_CHMOD: case K_CHOWN: case K_LCHOWN: case K_CHFLAGS: case K_TRUNCATE:
	case K_UTIMES: case K_SETXATTR: case K_REMOVEXATTR:
		kp1 = fse_copyin_path((void *)uap->a[0]);
		break;
	case K_UNLINKAT: case K_MKDIRAT: case K_CREATEAT: case K_FCHMODAT: case K_FCHOWNAT:
		kp1 = fse_copyin_path((void *)uap->a[1]);
		dfd1 = fse_dfd(uap->a[0]);
		break;
	case K_SYMLINK: case K_LINK: case K_RENAME:
		kp1 = fse_copyin_path((void *)uap->a[0]);
		kp2 = fse_copyin_path((void *)uap->a[1]);
		break;
	case K_CLONE:
		kp1 = fse_copyin_path((void *)uap->a[3]);
		break;
	case K_FCLONE:
		kp1 = fse_copyin_path((void *)uap->a[2]);
		break;
	case K_SYMLINKAT:
		kp1 = fse_copyin_path((void *)uap->a[0]);
		kp2 = fse_copyin_path((void *)uap->a[2]);
		dfd2 = fse_dfd(uap->a[1]);
		break;
	case K_LINKAT:
		kp1 = fse_copyin_path((void *)uap->a[1]);
		kp2 = fse_copyin_path((void *)uap->a[3]);
		dfd1 = fse_dfd(uap->a[0]);
		dfd2 = fse_dfd(uap->a[2]);
		break;
	case K_RENAMEAT:
		kp1 = fse_copyin_path((void *)uap->a[1]);
		kp2 = fse_copyin_path((void *)uap->a[3]);
		dfd1 = fse_dfd(uap->a[0]);
		dfd2 = fse_dfd(uap->a[2]);
		break;
	default:
		break;
	}
	if (watch) {
		switch (kind) {
		case K_UNLINK: case K_RMDIR: case K_UNLINKAT:
			if (kp1 != NULL) {
				pre.path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				pre.have = fse_name(td, dfd1, kp1, false, pre.path, MAXPATHLEN, &pre.fi) == 0;
			}
			break;
		case K_RENAME: case K_RENAMEAT:
			if (kp1 != NULL && kp2 != NULL) {
				pre.path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				pre.path2 = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				pre.have = fse_name(td, dfd1, kp1, false, pre.path, MAXPATHLEN, &pre.fi) == 0;
				pre.have2 = fse_name(td, dfd2, kp2, false, pre.path2, MAXPATHLEN, &pre.fi2) == 0;
				if (!pre.have2 && fse_path(td, dfd2, kp2, false, pre.path2, MAXPATHLEN) != 0) {
					free(pre.path2, M_TEMP);
					pre.path2 = NULL;
				}
			}
			break;
		case K_LINK: case K_LINKAT:
			if (kp1 != NULL) {
				pre.path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				pre.have = fse_name(td, dfd1, kp1, false, pre.path, MAXPATHLEN, &pre.fi) == 0;
			}
			break;
		default:
			break;
		}
	}
	if (is_open && kp1 != NULL && (oflags & DARWIN_O_CREAT)) {
		struct stat sb;

		pre.existed = kern_statat(td, 0, dfd1, kp1, UIO_SYSSPACE, &sb) == 0;
	} else
		pre.existed = true;

	error = orig(td, uap);

	if (error == 0) {
		if (is_open) {
			int fd = (int)td->td_retval[0];

			if (kp1 != NULL && ((oflags & 3) != 0 || (oflags & (DARWIN_O_CREAT | DARWIN_O_TRUNC)) != 0)) {	/* a read only open of an existing file is nothing to tell */
				bool created = !pre.existed, trunc = (oflags & DARWIN_O_TRUNC) != 0 && pre.existed;	/* xnu drops O_TRUNC for a file it just made */
				char *np = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				struct fse_finfo fi;
				struct stat sb;
				bool haveinfo = false;

				/* the name the file was opened by (the name cache may not know a new file) */
				if (fse_path(td, dfd1, kp1, true, np, MAXPATHLEN) != 0)
					np[0] = '\0';
				fse_track_file(td, fd, trunc, np[0] != '\0' ? np : NULL);
				if (np[0] != '\0' && (created || trunc) && kern_fstat(td, fd, &sb) == 0) {
					fse_finfo_of(&sb, &fi);
					haveinfo = true;
				}
				if (haveinfo && !fse_in_dev(np))
					(void)fse_post(td, created ? FSE_CREATE_FILE : FSE_STAT_CHANGED, np, &fi, NULL, NULL);
				free(np, M_TEMP);
			}
		} else if (watch && (kp1 != NULL || kind == K_FCHMOD || kind == K_FCHOWN || kind == K_FCHFLAGS || kind == K_FUTIMES ||
		    kind == K_FTRUNCATE || kind == K_FSETXATTR || kind == K_FREMOVEXATTR)) {
			if (kind == K_UNLINKAT && (uap->a[2] & (DARWIN_AT_REMOVEDIR | 0x0100 /* REMOVEDIR_DATALESS */)) == 0 && pre.have && S_ISDIR(pre.fi.mode))
				pre.have = false;
			fse_after(td, kind, uap, &pre, kp1, kp2);
		}
	}
	free(pre.path, M_TEMP);
	free(pre.path2, M_TEMP);
	free(kp1, M_TEMP);
	free(kp2, M_TEMP);
	return (error);
}

/* a write on a file that is not tracked (opened before the module, by a native process, a socket ...): nothing to do */

void
darwin_fsevents_init(void)
{
	u_int i;

	if (!fse_inited) {
		mtx_init(&fse_mtx, "fsevents", NULL, MTX_DEF);
		callout_init_mtx(&fse_co, &fse_mtx, 0);
		fse_inited = true;
	}
	for (i = 0; i < nitems(fse_calls); i++) {
		int n = fse_calls[i].code;

		if (darwin_sysent[n].sy_call == NULL || darwin_sysent[n].sy_call == (sy_call_t *)fse_wrap)
			continue;
		fse_orig[n] = darwin_sysent[n].sy_call;
		fse_kind_of[n] = fse_calls[i].kind;
		fse_kind_set[n] = true;
		darwin_sysent[n].sy_call = (sy_call_t *)fse_wrap;
	}
}

int
darwin_fsevents_fini(void)
{
	u_int i;
	int n;

	if (!fse_inited)
		return (0);
	mtx_lock(&fse_mtx);
	if (nwatchers != 0 || fse_nfiles != 0) {
		mtx_unlock(&fse_mtx);
		return (EBUSY);
	}
	mtx_unlock(&fse_mtx);
	for (i = 0; i < nitems(fse_calls); i++) {
		n = fse_calls[i].code;
		if (fse_kind_set[n] && darwin_sysent[n].sy_call == (sy_call_t *)fse_wrap) {
			darwin_sysent[n].sy_call = fse_orig[n];
			fse_kind_set[n] = false;
		}
	}
	callout_drain(&fse_co);
	mtx_destroy(&fse_mtx);
	fse_inited = false;
	return (0);
}
