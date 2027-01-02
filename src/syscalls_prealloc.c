/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * What fcntl of Darwin keeps about a file: the blocks of F_PREALLOCATE and F_TRANSFEREXTENTS, and F_GLOBAL_NOCACHE.
 *
 * APFS keeps blocks beyond the end of a file.  UFS cannot (fsck clears an inode that has them), so the blocks are held by a second file,
 * <volume>/.preallocated/<number>, and the file it is for is remembered here.  As on macOS 26.7.2: st_blocks counts them, they stay after
 * close, a write that makes the file longer uses them up, a shorter size frees them, and so does the removal of the file after its last
 * close.  The second file gives its blocks back before the write that needs them.  Only the fact is lost at a restart (the held files of a
 * volume are removed when it is next mounted or darwinator is loaded).  No vnode is referenced, only held: a volume can be unmounted.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/dirent.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/queue.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include "darwinator.h"

#define	HELD_DIR	".preallocated"

struct darwin_vstate {
	TAILQ_ENTRY(darwin_vstate) link;
	struct vnode	*vp;		/* the file (held) */
	struct mount	*mp;
	struct vnode	*held;		/* the file that holds the blocks (held), or NULL */
	uint64_t	seq;		/* its name */
	dev_t		dev;		/* of the file, as stat gives them */
	ino_t		ino;
	off_t		size;		/* the file's size when last seen */
	off_t		bytes;		/* held for it */
	int64_t		blocks;		/* st_blocks of the held file */
	bool		nocache;
};

static TAILQ_HEAD(, darwin_vstate) darwin_vstates = TAILQ_HEAD_INITIALIZER(darwin_vstates);
static struct sx darwin_vstate_sx;
SX_SYSINIT(darwin_vstate, &darwin_vstate_sx, "darwin prealloc");
volatile u_int darwin_vstate_count;
static uint64_t darwin_held_seq;
static struct timeout_task darwin_reap_task;
static struct task darwin_purge_task;
static volatile u_int darwin_purged_at_use;
static struct taskqueue *darwin_reap_tq;

/* the kernel's own credentials for the held files: the directory is root's */
static struct ucred *
darwin_as_kernel(struct thread *td)
{
	struct ucred *old = td->td_ucred;

	td->td_ucred = thread0.td_ucred;
	return (old);
}

/* <volume>/.preallocated, locked; made if asked */
static int
darwin_held_dir(struct mount *mp, bool make, struct vnode **dvpp)
{
	struct nameidata nd;
	struct vnode *root;
	struct vattr va;
	struct mount *wmp;
	int error;

	error = VFS_ROOT(mp, LK_SHARED, &root);
	if (error != 0)
		return (error);
	VOP_UNLOCK(root);
	/* namei takes over the reference of the start directory (ni_startdir): root's is the one of VFS_ROOT, the others give one of their own */
	NDINIT_ATVP(&nd, make ? CREATE : LOOKUP, LOCKPARENT | LOCKLEAF, UIO_SYSSPACE, HELD_DIR, root);
	error = namei(&nd);
	if (error != 0)
		goto out;
	if (nd.ni_vp == NULL) {
		if (!make) {
			NDFREE_PNBUF(&nd);
			vput(nd.ni_dvp);
			error = ENOENT;
			goto out;
		}
		VATTR_NULL(&va);
		va.va_type = VDIR;
		va.va_mode = 0700;
		error = vn_start_write(nd.ni_dvp, &wmp, V_NOWAIT);
		if (error == 0) {
			error = VOP_MKDIR(nd.ni_dvp, &nd.ni_vp, &nd.ni_cnd, &va);
			vn_finished_write(wmp);
		}
		NDFREE_PNBUF(&nd);
		vput(nd.ni_dvp);
		if (error != 0)
			goto out;
	} else {
		NDFREE_PNBUF(&nd);
		if (nd.ni_dvp == nd.ni_vp)
			vrele(nd.ni_dvp);
		else
			vput(nd.ni_dvp);
	}
	if (nd.ni_vp->v_type != VDIR) {
		vput(nd.ni_vp);
		error = ENOTDIR;
		goto out;
	}
	*dvpp = nd.ni_vp;
	VOP_UNLOCK(*dvpp);
out:
	return (error);
}

static int
darwin_held_remove_name(struct vnode *dvp, const char *name)
{
	struct nameidata nd;
	struct mount *wmp;
	int error;

	vref(dvp);
	NDINIT_ATVP(&nd, DELETE, LOCKPARENT | LOCKLEAF, UIO_SYSSPACE, name, dvp);
	if ((error = namei(&nd)) != 0)
		return (error);
	if ((error = vn_start_write(nd.ni_dvp, &wmp, V_NOWAIT)) == 0) {
		error = VOP_REMOVE(nd.ni_dvp, nd.ni_vp, &nd.ni_cnd);
		vn_finished_write(wmp);
	}
	NDFREE_PNBUF(&nd);
	vput(nd.ni_vp);
	vput(nd.ni_dvp);
	return (error);
}

/* is the name that of a file in use? */
static bool
darwin_held_live(struct mount *mp, const char *name)
{
	struct darwin_vstate *s;
	char own[32];

	sx_assert(&darwin_vstate_sx, SA_LOCKED);
	TAILQ_FOREACH(s, &darwin_vstates, link)
		if (s->mp == mp && s->held != NULL) {
			snprintf(own, sizeof(own), "%ju", (uintmax_t)s->seq);
			if (strcmp(own, name) == 0)
				return (true);
		}
	return (false);
}

/* the held files that an earlier run left behind (or an unmount took the memory of) */
static void
darwin_held_purge(struct mount *mp)
{
	struct thread *td = curthread;
	struct ucred *cred;
	struct vnode *dvp;
	struct dirent *dp;
	off_t off;
	char *buf, (*names)[32];
	size_t len;
	int error, eof, i, n, round;

	if (strcmp(mp->mnt_vfc->vfc_name, "ufs") != 0 || (mp->mnt_flag & MNT_RDONLY) != 0)
		return;
	sx_xlock(&darwin_vstate_sx);
	cred = darwin_as_kernel(td);
	if (darwin_held_dir(mp, false, &dvp) != 0)
		goto out;
	buf = malloc(DEV_BSIZE * 8, M_TEMP, M_WAITOK);
	names = malloc(64 * sizeof(*names), M_TEMP, M_WAITOK);
	for (round = 0; round < 1000; round++) {	/* collect some names, then remove them: a removal changes the directory */
		dp = NULL;
		len = 0;
		off = 0;
		eof = 0;
		n = 0;
		vn_lock(dvp, LK_SHARED | LK_RETRY);
		while (n < 64) {
			error = vn_dir_next_dirent(dvp, td, buf, DEV_BSIZE * 8, &dp, &len, &off, &eof);
			if (error != 0 || dp == NULL)
				break;
			if (strcmp(dp->d_name, ".") != 0 && strcmp(dp->d_name, "..") != 0 && strlen(dp->d_name) < sizeof(*names) &&
			    !darwin_held_live(mp, dp->d_name))
				strlcpy(names[n++], dp->d_name, sizeof(*names));
		}
		VOP_UNLOCK(dvp);
		for (i = 0; i < n && darwin_held_remove_name(dvp, names[i]) == 0; i++)
			;
		if (n == 0 || i < n)
			break;
	}
	free(names, M_TEMP);
	free(buf, M_TEMP);
	vrele(dvp);
out:
	td->td_ucred = cred;
	sx_xunlock(&darwin_vstate_sx);
}

/* set the length of the held file: VOP_ALLOCATE to grow it (real blocks, with the caller's right to the reserve of the volume) */
static int
darwin_held_resize(struct darwin_vstate *s, off_t bytes, struct ucred *who)
{
	struct thread *td = curthread;
	struct vnode *vp = s->held;
	struct mount *wmp;
	struct vattr va;
	off_t off, len;
	int error;

	error = vget(vp, LK_EXCLUSIVE);
	if (error != 0)
		return (error);
	error = vn_start_write(vp, &wmp, V_NOWAIT);
	if (error != 0)
		goto out;
	if (bytes < s->bytes)
		error = vn_truncate_locked(vp, bytes, false, who);
	else {
		off = s->bytes;
		len = bytes - s->bytes;
		while (len > 0 && error == 0) {
			error = VOP_ALLOCATE(vp, &off, &len, 0, who);
			if (error == 0 && SIGPENDING(td))
				error = EINTR;
			kern_yield(PRI_USER);
		}
		if (error != 0)
			(void)vn_truncate_locked(vp, s->bytes, false, who);
	}
	vn_finished_write(wmp);
	if (error == 0) {
		s->bytes = bytes;
		if (VOP_GETATTR(vp, &va, who) == 0)
			s->blocks = va.va_bytes / S_BLKSIZE;
	}
out:
	vput(vp);
	return (error);
}

/* forget a file: its held blocks go */
static void
darwin_vstate_drop(struct darwin_vstate *s)
{
	struct thread *td = curthread;
	struct ucred *cred;
	struct vnode *dvp;
	char name[32];

	sx_assert(&darwin_vstate_sx, SA_XLOCKED);
	if (s->held != NULL) {
		if (!VN_IS_DOOMED(s->held)) {
			cred = darwin_as_kernel(td);
			if (darwin_held_dir(s->mp, false, &dvp) == 0) {
				snprintf(name, sizeof(name), "%ju", (uintmax_t)s->seq);
				(void)darwin_held_remove_name(dvp, name);
				vrele(dvp);
			}
			td->td_ucred = cred;
		}
		vdrop(s->held);
	}
	TAILQ_REMOVE(&darwin_vstates, s, link);
	atomic_subtract_int(&darwin_vstate_count, 1);
	vdrop(s->vp);
	free(s, M_TEMP);
}

/* what the file did since it was last seen; false: it is gone and forgotten */
static bool
darwin_vstate_check(struct darwin_vstate *s)
{
	struct thread *td = curthread;
	struct vattr va;
	off_t grown, left;
	int error;

	if (VN_IS_DOOMED(s->vp)) {		/* removed and closed, or unmounted */
		darwin_vstate_drop(s);
		return (false);
	}
	if (s->held == NULL)
		return (true);
	vn_lock(s->vp, LK_SHARED | LK_RETRY);
	error = VN_IS_DOOMED(s->vp) ? ENOENT : VOP_GETATTR(s->vp, &va, td->td_ucred);
	VOP_UNLOCK(s->vp);
	if (error != 0)
		return (true);
	if (va.va_nlink == 0 && s->vp->v_usecount == 0) {	/* removed and closed, the inode not yet freed (soft updates) */
		darwin_vstate_drop(s);
		return (false);
	}
	if ((off_t)va.va_size < s->size)
		left = 0;
	else {
		grown = (off_t)va.va_size - s->size;
		left = grown >= s->bytes ? 0 : s->bytes - grown;
	}
	s->size = va.va_size;
	if (left != s->bytes)
		(void)darwin_held_resize(s, left, thread0.td_ucred);
	if (s->bytes == 0 && !s->nocache) {
		darwin_vstate_drop(s);
		return (false);
	}
	return (true);
}

static struct darwin_vstate *
darwin_vstate_find(struct vnode *vp)
{
	struct darwin_vstate *s;

	TAILQ_FOREACH(s, &darwin_vstates, link)
		if (s->vp == vp)
			return (s);
	return (NULL);
}

static struct darwin_vstate *
darwin_vstate_get(struct vnode *vp, const struct vattr *va)
{
	struct darwin_vstate *s = darwin_vstate_find(vp);

	if (s != NULL)
		return (s);
	s = malloc(sizeof(*s), M_TEMP, M_WAITOK | M_ZERO);
	vhold(vp);
	s->vp = vp;
	s->mp = vp->v_mount;
	s->dev = va->va_fsid;
	s->ino = va->va_fileid;
	s->size = va->va_size;
	TAILQ_INSERT_TAIL(&darwin_vstates, s, link);
	if (atomic_fetchadd_int(&darwin_vstate_count, 1) == 0)
		taskqueue_enqueue_timeout(darwin_reap_tq, &darwin_reap_task, hz);
	return (s);
}

/* the held file of a file, made when first asked for */
static int
darwin_held_make(struct darwin_vstate *s)
{
	struct thread *td = curthread;
	struct nameidata nd;
	struct ucred *cred;
	struct vnode *dvp;
	char name[32];
	int error, flags = FWRITE | O_CREAT | O_EXCL;

	if (s->held != NULL)
		return (0);
	cred = darwin_as_kernel(td);
	error = darwin_held_dir(s->mp, true, &dvp);
	if (error != 0)
		goto out;
	s->seq = ++darwin_held_seq;
	snprintf(name, sizeof(name), "%ju", (uintmax_t)s->seq);
	(void)darwin_held_remove_name(dvp, name);
	vref(dvp);
	NDINIT_ATVP(&nd, LOOKUP, 0, UIO_SYSSPACE, name, dvp);
	error = vn_open_cred(&nd, &flags, 0600, 0, td->td_ucred, NULL);
	if (error == 0) {
		NDFREE_PNBUF(&nd);
		s->held = nd.ni_vp;
		vhold(s->held);
		VOP_UNLOCK(nd.ni_vp);
		(void)vn_close(nd.ni_vp, FWRITE, td->td_ucred, td);
	}
	vrele(dvp);
out:
	td->td_ucred = cred;
	return (error);
}

/* F_PREALLOCATE: hold length more bytes for the file */
int
darwin_prealloc_add(struct vnode *vp, off_t length, struct ucred *who)
{
	struct darwin_vstate *s;
	struct statfs *sf;
	struct vattr va;
	uint64_t avail;
	int error;

	if (vp->v_type != VREG || vp->v_mount == NULL || strcmp(vp->v_mount->mnt_vfc->vfc_name, "ufs") != 0)
		return (ENOTSUP);
	sf = malloc(sizeof(*sf), M_TEMP, M_WAITOK);
	vfs_ref(vp->v_mount);
	error = VFS_STATFS(vp->v_mount, sf);
	vfs_rel(vp->v_mount);
	if (error == 0) {		/* before blocks are written out for nothing */
		avail = who->cr_uid == 0 ? sf->f_bfree : (uint64_t)MAX(sf->f_bavail, 0);
		if ((uint64_t)length / sf->f_bsize >= avail)
			error = ENOSPC;
	}
	if (error == 0) {
		length = roundup(length, (off_t)sf->f_bsize);
		vn_lock(vp, LK_SHARED | LK_RETRY);
		error = VOP_GETATTR(vp, &va, who);
		VOP_UNLOCK(vp);
	}
	free(sf, M_TEMP);
	if (error != 0)
		return (error);
	if (atomic_cmpset_int(&darwin_purged_at_use, 0, 1))	/* a preloaded module does not see the root being made writable */
		taskqueue_enqueue(darwin_reap_tq, &darwin_purge_task);
	sx_xlock(&darwin_vstate_sx);
	s = darwin_vstate_find(vp);
	if (s != NULL && !darwin_vstate_check(s))
		s = NULL;
	if (s == NULL)
		s = darwin_vstate_get(vp, &va);
	error = darwin_held_make(s);
	if (error == 0)
		error = darwin_held_resize(s, s->bytes + length, who);
	if (s->bytes == 0 && !s->nocache)
		darwin_vstate_drop(s);
	sx_xunlock(&darwin_vstate_sx);
	return (error);
}

/* F_TRANSFEREXTENTS: what is held for one file is held for another */
int
darwin_prealloc_transfer(struct vnode *from, struct vnode *to, struct ucred *who)
{
	struct darwin_vstate *a, *b;
	struct vattr va;
	off_t bytes;
	int error;

	vn_lock(to, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(to, &va, who);
	VOP_UNLOCK(to);
	if (error != 0)
		return (error);
	sx_xlock(&darwin_vstate_sx);
	a = darwin_vstate_find(from);
	if (a != NULL && darwin_vstate_check(a) && a->held != NULL) {
		bytes = a->bytes;
		error = darwin_held_resize(a, 0, who);		/* first: the volume may have no room for both */
		if (error == 0) {
			b = darwin_vstate_get(to, &va);
			error = darwin_held_make(b);
			if (error == 0)
				error = darwin_held_resize(b, b->bytes + bytes, who);
		}
		if (a->bytes == 0 && !a->nocache)
			darwin_vstate_drop(a);
	}
	sx_xunlock(&darwin_vstate_sx);
	return (error);
}

/* before a write of len bytes at off: the held blocks that the longer file will use are given back */
void
darwin_prealloc_write(struct vnode *vp, off_t off, off_t len)
{
	struct darwin_vstate *s;
	off_t end, grow;

	sx_xlock(&darwin_vstate_sx);
	s = darwin_vstate_find(vp);
	if (s != NULL && darwin_vstate_check(s) && s->held != NULL) {
		end = off < 0 ? s->size + len : off + len;	/* -1: at the end */
		if (end > s->size) {
			grow = end - s->size;
			(void)darwin_held_resize(s, grow >= s->bytes ? 0 : s->bytes - grow, thread0.td_ucred);
			s->size = end;		/* what the write does not reach is not given back twice */
		}
	}
	sx_xunlock(&darwin_vstate_sx);
}

/* after a change of the size of a file */
void
darwin_prealloc_resized(struct vnode *vp)
{
	struct darwin_vstate *s;

	sx_xlock(&darwin_vstate_sx);
	s = darwin_vstate_find(vp);
	if (s != NULL)
		(void)darwin_vstate_check(s);
	sx_xunlock(&darwin_vstate_sx);
}

/* the held blocks of a file, for st_blocks */
int64_t
darwin_prealloc_blocks(dev_t dev, ino_t ino)
{
	struct darwin_vstate *s, *next;
	int64_t blocks = 0;

	if (darwin_vstate_count == 0)
		return (0);
	sx_xlock(&darwin_vstate_sx);
	TAILQ_FOREACH_SAFE(s, &darwin_vstates, link, next)
		/* a removed file may still be remembered when its number is given out again: it is forgotten here, the new one comes later */
		if (s->ino == ino && s->dev == dev && darwin_vstate_check(s)) {
			blocks = s->blocks;
			break;
		}
	sx_xunlock(&darwin_vstate_sx);
	return (blocks);
}

/* F_GLOBAL_NOCACHE: the flag of the file, and what it was */
int
darwin_global_nocache(struct vnode *vp, bool on, struct ucred *who, bool *was)
{
	struct darwin_vstate *s;
	struct vattr va;
	int error;

	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, who);
	VOP_UNLOCK(vp);
	if (error != 0)
		return (error);
	sx_xlock(&darwin_vstate_sx);
	s = darwin_vstate_find(vp);
	*was = s != NULL && s->nocache;
	if (on)
		darwin_vstate_get(vp, &va)->nocache = true;
	else if (s != NULL) {
		s->nocache = false;
		if (s->held == NULL)
			darwin_vstate_drop(s);
	}
	sx_xunlock(&darwin_vstate_sx);
	return (0);
}

/* every second while something is remembered: files that were removed or changed by others */
static void
darwin_reap(void *arg __unused, int pending __unused)
{
	struct darwin_vstate *s, *next;

	sx_xlock(&darwin_vstate_sx);
	TAILQ_FOREACH_SAFE(s, &darwin_vstates, link, next)
		(void)darwin_vstate_check(s);
	if (!TAILQ_EMPTY(&darwin_vstates))
		taskqueue_enqueue_timeout(darwin_reap_tq, &darwin_reap_task, hz);
	sx_xunlock(&darwin_vstate_sx);
}

static void
darwin_purge_all(void *arg __unused, int pending __unused)
{
	struct mount *mp, *nmp;

	mtx_lock(&mountlist_mtx);
	for (mp = TAILQ_FIRST(&mountlist); mp != NULL; mp = nmp) {
		if (vfs_busy(mp, MBF_NOWAIT | MBF_MNTLSTLOCK) != 0) {
			nmp = TAILQ_NEXT(mp, mnt_list);
			continue;
		}
		darwin_held_purge(mp);
		mtx_lock(&mountlist_mtx);
		nmp = TAILQ_NEXT(mp, mnt_list);
		vfs_unbusy(mp);
	}
	mtx_unlock(&mountlist_mtx);
}

/* called with the new root locked: the work is done later */
static void
darwin_vstate_mounted(void *arg __unused, struct mount *mp __unused, struct vnode *newdp __unused, struct thread *td __unused)
{

	taskqueue_enqueue(darwin_reap_tq, &darwin_purge_task);
}

static eventhandler_tag darwin_mounted_tag;

static void
darwin_vstate_load(void *arg __unused)
{

	darwin_reap_tq = taskqueue_create("darwin_prealloc", M_WAITOK, taskqueue_thread_enqueue, &darwin_reap_tq);
	(void)taskqueue_start_threads(&darwin_reap_tq, 1, PWAIT, "darwin prealloc");
	TIMEOUT_TASK_INIT(darwin_reap_tq, &darwin_reap_task, 0, darwin_reap, NULL);
	TASK_INIT(&darwin_purge_task, 0, darwin_purge_all, NULL);
	darwin_mounted_tag = EVENTHANDLER_REGISTER(vfs_mounted, darwin_vstate_mounted, NULL, EVENTHANDLER_PRI_ANY);
	taskqueue_enqueue(darwin_reap_tq, &darwin_purge_task);
}
/* after the kernel can start threads: a module preloaded by the loader runs the earlier stages before that */
SYSINIT(darwin_vstate_load, SI_SUB_SMP, SI_ORDER_ANY, darwin_vstate_load, NULL);

static void
darwin_vstate_unload(void *arg __unused)
{
	struct darwin_vstate *s;

	EVENTHANDLER_DEREGISTER(vfs_mounted, darwin_mounted_tag);
	while (taskqueue_cancel_timeout(darwin_reap_tq, &darwin_reap_task, NULL) != 0)
		taskqueue_drain_timeout(darwin_reap_tq, &darwin_reap_task);
	taskqueue_drain(darwin_reap_tq, &darwin_purge_task);
	sx_xlock(&darwin_vstate_sx);
	while ((s = TAILQ_FIRST(&darwin_vstates)) != NULL)
		darwin_vstate_drop(s);
	sx_xunlock(&darwin_vstate_sx);
	taskqueue_drain_timeout(darwin_reap_tq, &darwin_reap_task);
	taskqueue_free(darwin_reap_tq);
}
SYSUNINIT(darwin_vstate_unload, SI_SUB_SMP, SI_ORDER_ANY, darwin_vstate_unload, NULL);
