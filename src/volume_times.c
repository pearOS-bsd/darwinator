/*
 * The two fsctl requests of HFS+ and APFS that tell when a volume was mounted and when it was last written before that mount (XNU bsd/hfs/hfs_fsctl.h: HFSIOC_GET_MOUNT_TIME,
 * HFSIOC_GET_LAST_MTIME), which fseventsd asks to know whether the history it kept in <volume>/.fseventsd still belongs to the volume.
 *
 * FreeBSD keeps the second in mnt_time ("last time written": UFS copies the superblock's time there at mount) and does not keep the first, so it is noted when a volume is mounted; a volume
 * mounted before the module was loaded counts from boot.  A file system without mnt_time (tmpfs, msdosfs ...) answers ENOTSUP, as one without these requests does on a Mac.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/lock.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/vnode.h>

#include "darwinator.h"

#define HFSIOC_GET_MOUNT_TIME	0x40046812UL	/* _IOR('h', 18, u_int32_t) */
#define HFSIOC_GET_LAST_MTIME	0x40046813UL	/* _IOR('h', 19, u_int32_t) */
#define NMOUNTS			64

static struct { fsid_t fsid; uint32_t when; } mounted[NMOUNTS];
static int next_slot;
static struct mtx voltime_mtx;
static eventhandler_tag voltime_tag;

static void
voltime_mounted(void *arg __unused, struct mount *mp, struct vnode *root __unused, struct thread *td __unused)
{
	int i;

	mtx_lock(&voltime_mtx);
	for (i = 0; i < NMOUNTS; i++)
		if (fsidcmp(&mounted[i].fsid, &mp->mnt_stat.f_fsid) == 0)
			break;
	if (i == NMOUNTS) {
		i = next_slot;
		next_slot = (next_slot + 1) % NMOUNTS;
		mounted[i].fsid = mp->mnt_stat.f_fsid;
	}
	mounted[i].when = (uint32_t)time_second;
	mtx_unlock(&voltime_mtx);
}

void
darwin_voltime_init(void)
{
	mtx_init(&voltime_mtx, "darwinator voltime", NULL, MTX_DEF);
	voltime_tag = EVENTHANDLER_REGISTER(vfs_mounted, voltime_mounted, NULL, EVENTHANDLER_PRI_ANY);
}

void
darwin_voltime_fini(void)
{
	EVENTHANDLER_DEREGISTER(vfs_mounted, voltime_tag);
	mtx_destroy(&voltime_mtx);
}

int
darwin_fsctl(struct thread *td, struct darwin_args *uap)		/* (path, cmd, data, options) */
{
	struct nameidata nd;
	struct timeval boot;
	struct mount *mp;
	unsigned long cmd = (uint32_t)uap->a[1];
	uint32_t value = 0;
	time_t written;
	fsid_t fsid;
	int error, i;

	if (cmd != HFSIOC_GET_MOUNT_TIME && cmd != HFSIOC_GET_LAST_MTIME)
		return (ENOTSUP);
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKSHARED | LOCKLEAF, UIO_USERSPACE, (const char *)uap->a[0]);
	if ((error = namei(&nd)) != 0)
		return (error);
	mp = nd.ni_vp->v_mount;		/* stays while the vnode is locked */
	fsid = mp->mnt_stat.f_fsid;
	written = mp->mnt_time;
	NDFREE_PNBUF(&nd);
	vput(nd.ni_vp);
	if (written == 0)
		return (ENOTSUP);
	if (cmd == HFSIOC_GET_LAST_MTIME)
		value = (uint32_t)written;
	else {
		getboottime(&boot);
		value = (uint32_t)boot.tv_sec;
		mtx_lock(&voltime_mtx);
		for (i = 0; i < NMOUNTS; i++)
			if (fsidcmp(&mounted[i].fsid, &fsid) == 0)
				value = mounted[i].when;
		mtx_unlock(&voltime_mtx);
	}
	return (copyout(&value, (void *)uap->a[2], sizeof(value)));
}
