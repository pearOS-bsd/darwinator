/*
 * The two fsctl requests of HFS+ and APFS that tell when a volume was mounted and when it was last written before that mount (XNU bsd/hfs/hfs_fsctl.h: HFSIOC_GET_MOUNT_TIME,
 * HFSIOC_GET_LAST_MTIME), which fseventsd asks to know whether the history it kept in <volume>/.fseventsd still belongs to the volume.
 *
 * FreeBSD has the second in mnt_time ("last time written") for the root volume only: UFS copies the superblock's time there at the root mount.  A read-write mount writes the superblock at once, so
 * for another UFS volume the time is read from the device before UFS mounts it (the vfs_mount of "ufs" is wrapped).  The data volume of pearOS is a nullfs mount of "/" and answers as the root.
 * The first time is not kept by FreeBSD, so it is noted when a volume is mounted; a volume mounted before the module was loaded counts from boot.  A volume without a known time (tmpfs,
 * msdosfs ..., a UFS volume mounted before the module) answers ENOTSUP, as one without these requests does on a Mac.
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

#include <geom/geom.h>
#include <geom/geom_vfs.h>
#include <ufs/ufs/dinode.h>
#include <ufs/ffs/fs.h>

#include "darwinator.h"

#define HFSIOC_GET_MOUNT_TIME	0x40046812UL	/* _IOR('h', 18, u_int32_t) */
#define HFSIOC_GET_LAST_MTIME	0x40046813UL	/* _IOR('h', 19, u_int32_t) */
#define NMOUNTS			64

static struct { fsid_t fsid; uint32_t when, written; } mounted[NMOUNTS];
static int next_slot;
static struct mtx voltime_mtx;
static eventhandler_tag voltime_tag;
static struct vfsops *ufs_ops;
static vfs_mount_t *ufs_mount_orig;

static int
voltime_slot(const fsid_t *fsid)		/* voltime_mtx held: the entry of a volume, a new one when it has none */
{
	int i;

	for (i = 0; i < NMOUNTS; i++)
		if (fsidcmp(&mounted[i].fsid, fsid) == 0)
			return (i);
	i = next_slot;
	next_slot = (next_slot + 1) % NMOUNTS;
	mounted[i].fsid = *fsid;
	mounted[i].when = mounted[i].written = 0;
	return (i);
}

/* fs_time of the UFS2 superblock on the device FROM, 0 when it cannot be read */
static uint32_t
voltime_superblock(const char *from)
{
	struct nameidata nd;
	struct g_consumer *cp = NULL;
	struct vnode *vp;
	struct fs *fs;
	uint32_t written = 0;
	int error;

	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF, UIO_SYSSPACE, from);
	if (namei(&nd) != 0)
		return (0);
	NDFREE_PNBUF(&nd);
	vp = nd.ni_vp;
	if (vp->v_type == VCHR) {
		g_topology_lock();
		error = g_vfs_open(vp, &cp, "darwinator", 0);
		g_topology_unlock();
		if (error == 0) {
			if ((fs = g_read_data(cp, SBLOCK_UFS2, 8192, NULL)) != NULL) {
				if (fs->fs_magic == FS_UFS2_MAGIC)
					written = (uint32_t)fs->fs_time;
				g_free(fs);
			}
			g_topology_lock();
			g_vfs_close(cp);
			g_topology_unlock();
		}
	}
	vput(vp);
	return (written);
}

static int
voltime_ufs_mount(struct mount *mp)
{
	uint32_t written = 0;
	char *from;
	int error, i;

	if ((mp->mnt_flag & (MNT_UPDATE | MNT_ROOTFS)) == 0 && vfs_getopt(mp->mnt_optnew, "from", (void **)&from, NULL) == 0)
		written = voltime_superblock(from);
	error = ufs_mount_orig(mp);
	if (error == 0 && written != 0) {
		mtx_lock(&voltime_mtx);
		i = voltime_slot(&mp->mnt_stat.f_fsid);
		mounted[i].written = written;
		mtx_unlock(&voltime_mtx);
	}
	return (error);
}

static void
voltime_mounted(void *arg __unused, struct mount *mp, struct vnode *root __unused, struct thread *td __unused)
{
	int i;

	mtx_lock(&voltime_mtx);
	i = voltime_slot(&mp->mnt_stat.f_fsid);
	mounted[i].when = (uint32_t)time_second;
	mtx_unlock(&voltime_mtx);
}

void
darwin_voltime_init(void)
{
	struct vfsconf *vfsp;

	mtx_init(&voltime_mtx, "darwinator voltime", NULL, MTX_DEF);
	voltime_tag = EVENTHANDLER_REGISTER(vfs_mounted, voltime_mounted, NULL, EVENTHANDLER_PRI_ANY);
	if ((vfsp = vfs_byname("ufs")) != NULL) {
		ufs_ops = vfsp->vfc_vfsops;
		ufs_mount_orig = ufs_ops->vfs_mount;
		ufs_ops->vfs_mount = voltime_ufs_mount;
	}
}

void
darwin_voltime_fini(void)
{
	if (ufs_ops != NULL)
		ufs_ops->vfs_mount = ufs_mount_orig;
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
	uint32_t value = 0, when;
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
	if (strcmp(mp->mnt_vfc->vfc_name, "nullfs") == 0 && strcmp(mp->mnt_stat.f_mntfromname, "/") == 0) {
		mp = rootvnode->v_mount;
		fsid = mp->mnt_stat.f_fsid;
	}
	written = mp->mnt_time;
	NDFREE_PNBUF(&nd);
	vput(nd.ni_vp);
	getboottime(&boot);
	when = (uint32_t)boot.tv_sec;
	mtx_lock(&voltime_mtx);
	for (i = 0; i < NMOUNTS; i++)
		if (fsidcmp(&mounted[i].fsid, &fsid) == 0) {
			if (mounted[i].when != 0)
				when = mounted[i].when;
			if (mounted[i].written != 0)
				written = mounted[i].written;
		}
	mtx_unlock(&voltime_mtx);
	if (written == 0)
		return (ENOTSUP);
	value = cmd == HFSIOC_GET_LAST_MTIME ? (uint32_t)written : when;
	return (copyout(&value, (void *)uap->a[2], sizeof(value)));
}
