/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * fcntl of Darwin: the commands, structures and errors of XNU (bsd/kern/kern_descrip.c; edge cases read on macOS 26.7.2,
 * tests/c/sysctlfcntl.c runs on both).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include "darwinator.h"
#include "darwin_abi.h"

#define	DARWIN_PAGE_ALIGN	4096		/* the block of an APFS volume */

/* a descriptor of a file of a file system, else EBADF (XNU: f_type != DTYPE_VNODE); the file is returned held if asked for */
static int
darwin_fcntl_vnode(struct thread *td, int fd, struct file **fpp)
{
	struct file *fp;
	cap_rights_t rights;

	if (fget(td, fd, cap_rights_init_one(&rights, CAP_FCNTL), &fp) != 0)
		return (EBADF);
	if ((fp->f_type != DTYPE_VNODE && fp->f_type != DTYPE_FIFO) || fp->f_vnode == NULL) {
		fdrop(fp, td);
		return (EBADF);
	}
	if (fpp != NULL)
		*fpp = fp;
	else
		fdrop(fp, td);
	return (0);
}

/*
 * F_PREALLOCATE: APFS reserves blocks beyond the end of the file and leaves its size.  UFS cannot keep blocks beyond the end, so nothing is
 * reserved: the free space is checked and the answer is the one of the Mac (a later write can still find the volume full).
 */
static int
darwin_f_preallocate(struct thread *td, int fd, void *uarg)
{
	struct darwin_fstore fs;
	struct statfs *sf;
	struct file *fp;
	uint64_t avail;
	int error, error2;

	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	if ((fp->f_flag & FWRITE) == 0) {
		error = EBADF;
		goto out;
	}
	if ((error = copyin(uarg, &fs, sizeof(fs))) != 0)
		goto out;
	fs.fst_bytesalloc = 0;
	if (fs.fst_posmode == DARWIN_F_PEOFPOSMODE) {
		if (fs.fst_offset != 0)
			error = EINVAL;
	} else if (fs.fst_posmode != DARWIN_F_VOLPOSMODE || fs.fst_offset <= 0)
		error = EINVAL;
	else
		error = EINVAL;		/* a place on the volume cannot be chosen (APFS answers the same) */
	if (error != 0)
		goto out;		/* nothing is copied out */
	if (fs.fst_length < 0)
		error = EINVAL;
	else if (fs.fst_length > 0) {
		sf = malloc(sizeof(*sf), M_TEMP, M_WAITOK);
		vfs_ref(fp->f_vnode->v_mount);
		error = VFS_STATFS(fp->f_vnode->v_mount, sf);
		vfs_rel(fp->f_vnode->v_mount);
		if (error == 0) {
			avail = td->td_ucred->cr_uid == 0 ? sf->f_bfree : (uint64_t)MAX(sf->f_bavail, 0);
			if ((uint64_t)fs.fst_length / sf->f_bsize > avail)
				error = ENOSPC;
			else
				fs.fst_bytesalloc = fs.fst_length;
		}
		free(sf, M_TEMP);
	}
	error2 = copyout(&fs, uarg, sizeof(fs));
	if (error == 0)
		error = error2;
out:
	fdrop(fp, td);
	return (error);
}

static int
darwin_f_punchhole(struct thread *td, int fd, void *uarg)
{
	struct darwin_fpunchhole ph;
	struct spacectl_range range;
	struct file *fp;
	int error, flags;

	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	flags = fp->f_flag;
	fdrop(fp, td);
	if ((flags & FWRITE) == 0)
		return (EPERM);
	if ((error = copyin(uarg, &ph, sizeof(ph))) != 0)
		return (error);
	if (ph.fp_flags != 0)
		return (EPERM);
	if (ph.fp_offset < 0 || ph.fp_length < 0 || ph.fp_offset % DARWIN_PAGE_ALIGN != 0 || ph.fp_length % DARWIN_PAGE_ALIGN != 0)
		return (EINVAL);
	if (ph.fp_length == 0)
		return (0);
	range.r_offset = ph.fp_offset;
	range.r_len = ph.fp_length;
	return (kern_fspacectl(td, fd, SPACECTL_DEALLOC, &range, 0, NULL));
}

/* F_SETSIZE(off_t *): ftruncate for root only */
static int
darwin_f_setsize(struct thread *td, int fd, void *uarg)
{
	struct file *fp;
	off_t size;
	int error, flags;

	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	flags = fp->f_flag;
	fdrop(fp, td);
	if ((flags & FWRITE) == 0)
		return (EBADF);
	if ((error = copyin(uarg, &size, sizeof(size))) != 0)
		return (error);
	if (td->td_ucred->cr_uid != 0)
		return (EACCES);
	return (kern_ftruncate(td, fd, size));
}

static int
darwin_f_rdadvise(struct thread *td, int fd, void *uarg)
{
	struct darwin_radvisory ra;
	int error;

	if ((error = darwin_fcntl_vnode(td, fd, NULL)) != 0)
		return (error);
	if ((error = copyin(uarg, &ra, sizeof(ra))) != 0)
		return (error);
	if (ra.ra_offset < 0 || ra.ra_count < 0)
		return (EINVAL);
	if (ra.ra_count > 0)
		(void)kern_posix_fadvise(td, fd, ra.ra_offset, ra.ra_count, POSIX_FADV_WILLNEED);
	return (0);
}

/* F_LOG2PHYS(_EXT): where on the device a byte of the file is (UFS: VOP_BMAP answers in DEV_BSIZE blocks, -1 for a hole) */
static int
darwin_f_log2phys(struct thread *td, int fd, void *uarg, bool ext)
{
	struct darwin_log2phys l = { 0, 0, 0 };
	struct file *fp;
	struct vnode *vp;
	off_t off;
	daddr_t bn;
	long bsize, in;
	int error, run = 0;

	if (ext && (error = copyin(uarg, &l, sizeof(l))) != 0)
		return (error);
	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	off = ext ? l.l2p_devoffset : fp->f_offset;
	vp = fp->f_vnode;
	if (ext && l.l2p_contigbytes < 0)
		error = EINVAL;
	else if (off < 0)
		error = EINVAL;
	else if (vp->v_type != VREG || vp->v_mount == NULL || strcmp(vp->v_mount->mnt_vfc->vfc_name, "ufs") != 0)
		error = ENOTSUP;
	if (error == 0) {
		bsize = vp->v_mount->mnt_stat.f_iosize;
		in = off % bsize;
		vn_lock(vp, LK_SHARED | LK_RETRY);
		error = VN_IS_DOOMED(vp) ? EBADF : VOP_BMAP(vp, off / bsize, NULL, &bn, &run, NULL);
		VOP_UNLOCK(vp);
	}
	if (error == 0) {
		l.l2p_flags = 0;
		l.l2p_devoffset = bn == -1 ? -1 : (off_t)bn * DEV_BSIZE + in;
		l.l2p_contigbytes = ext ? MIN(l.l2p_contigbytes, (off_t)(run + 1) * bsize - in) : 0;
		error = copyout(&l, uarg, sizeof(l));
	}
	fdrop(fp, td);
	return (error);
}

int
darwin_fcntl(struct thread *td, struct darwin_args *uap)
{
	int fd = (int)uap->a[0], cmd = (int)uap->a[1], error;
	long arg = (long)uap->a[2];
	struct darwin_flock df;
	struct flock fl;

	switch (cmd) {
	case DARWIN_F_DUPFD:		return (kern_fcntl(td, fd, F_DUPFD, arg));
	case DARWIN_F_GETFD:		return (kern_fcntl(td, fd, F_GETFD, arg));
	case DARWIN_F_SETFD:		return (kern_fcntl(td, fd, F_SETFD, arg));
	case DARWIN_F_DUPFD_CLOEXEC:	return (kern_fcntl(td, fd, F_DUPFD_CLOEXEC, arg));
	case DARWIN_F_GETOWN:		return (kern_fcntl(td, fd, F_GETOWN, arg));
	case DARWIN_F_SETOWN:		return (kern_fcntl(td, fd, F_SETOWN, arg));
	case DARWIN_F_GETFL:
		error = kern_fcntl(td, fd, F_GETFL, 0);
		if (error == 0)
			td->td_retval[0] &= 0xff;	/* access mode, O_NONBLOCK, O_APPEND, O_ASYNC, O_SYNC: the same bits */
		return (error);
	case DARWIN_F_SETFL:
		return (kern_fcntl(td, fd, F_SETFL, arg & (DARWIN_O_NONBLOCK | DARWIN_O_APPEND | DARWIN_O_ASYNC)));
	case 95:			/* F_SETCONFINED: the descriptor may not leave the process (in a message): nothing to enforce here */
		return (0);
	case 96:			/* F_GETCONFINED */
		td->td_retval[0] = 0;
		return (0);
	case 10:			/* F_SETLKWTIMEOUT, F_OFD_SETLKWTIMEOUT (struct flocktimeout: struct flock, then a timespec): take the lock, wait for it at most the timeout; */
	case 93:			/* SQLite of the Mac waits for a write lock of a WAL database this way (without it every second BEGIN EXCLUSIVE was "database is locked"). */
	{
		struct { struct darwin_flock fl; int64_t tv_sec, tv_nsec; } ft;
		sbintime_t end;

		error = copyin((void *)uap->a[2], &ft, sizeof(ft));
		if (error != 0)
			return (error);
		memset(&fl, 0, sizeof(fl));
		fl.l_start = ft.fl.l_start;
		fl.l_len = ft.fl.l_len;
		fl.l_pid = ft.fl.l_pid;
		fl.l_type = ft.fl.l_type;
		fl.l_whence = ft.fl.l_whence;
		if (ft.tv_sec < 0 || ft.tv_nsec < 0 || ft.tv_nsec >= 1000000000)
			return (EINVAL);
		end = sbinuptime() + (ft.tv_sec > 3600 ? 3600 : ft.tv_sec) * SBT_1S + ft.tv_nsec * SBT_1NS;
		for (;;) {		/* the kernel's lock queue has no timeout: poll every millisecond */
			error = kern_fcntl(td, fd, F_SETLK, (intptr_t)&fl);
			if (error != EAGAIN && error != EACCES)
				return (error);
			if (sbinuptime() >= end)
				return (EAGAIN);	/* xnu: the lock is still held after the timeout */
			error = tsleep(&fl, PCATCH | PZERO, "dwflkt", MAX(1, hz / 1000));
			if (error != 0 && error != EWOULDBLOCK)
				return (error);
		}
	}
	case 90:			/* F_OFD_SETLK, F_OFD_SETLKW, F_OFD_GETLK: locks owned by the open file, not the process (SQLite of the Mac takes them); FreeBSD has no such fcntl locks: */
	case 91:			/* they become POSIX locks of the process (the same ranges; two descriptors of one process share them, which a single connection does not notice) */
	case 92:
		cmd = cmd == 90 ? DARWIN_F_SETLK : cmd == 91 ? DARWIN_F_SETLKW : DARWIN_F_GETLK;
		/* FALLTHROUGH */
	case DARWIN_F_GETLK:
	case DARWIN_F_SETLK:
	case DARWIN_F_SETLKW:
		error = copyin((void *)uap->a[2], &df, sizeof(df));
		if (error != 0)
			return (error);
		memset(&fl, 0, sizeof(fl));
		fl.l_start = df.l_start;
		fl.l_len = df.l_len;
		fl.l_pid = df.l_pid;
		fl.l_type = df.l_type;		/* F_RDLCK 1, F_UNLCK 2, F_WRLCK 3 on both */
		fl.l_whence = df.l_whence;
		error = kern_fcntl(td, fd, cmd == DARWIN_F_GETLK ? F_GETLK : cmd == DARWIN_F_SETLK ? F_SETLK : F_SETLKW,
		    (intptr_t)&fl);
		if (error == 0 && cmd == DARWIN_F_GETLK) {
			df.l_start = fl.l_start;
			df.l_len = fl.l_len;
			df.l_pid = fl.l_pid;
			df.l_type = fl.l_type;
			df.l_whence = fl.l_whence;
			error = copyout(&df, (void *)uap->a[2], sizeof(df));
		}
		return (error);
	case DARWIN_F_FULLFSYNC:
	case DARWIN_F_BARRIERFSYNC:	/* XNU makes it a full sync where the file system has no barrier */
	case DARWIN_F_FLUSH_DATA: {
		struct fsync_args fa = { .fd = fd };

		if ((error = darwin_fcntl_vnode(td, fd, NULL)) != 0)
			return (error);
		return (sys_fsync(td, &fa));
	}
	case DARWIN_F_PREALLOCATE:	return (darwin_f_preallocate(td, fd, (void *)uap->a[2]));
	case DARWIN_F_PUNCHHOLE:	return (darwin_f_punchhole(td, fd, (void *)uap->a[2]));
	case DARWIN_F_SETSIZE:		return (darwin_f_setsize(td, fd, (void *)uap->a[2]));
	case DARWIN_F_RDADVISE:		return (darwin_f_rdadvise(td, fd, (void *)uap->a[2]));
	case DARWIN_F_LOG2PHYS:
	case DARWIN_F_LOG2PHYS_EXT:	return (darwin_f_log2phys(td, fd, (void *)uap->a[2], cmd == DARWIN_F_LOG2PHYS_EXT));
	case DARWIN_F_GETPROTECTIONCLASS:
		/* no data protection: what an Intel Mac without it answers, class C, whatever was set */
		if ((error = darwin_fcntl_vnode(td, fd, NULL)) == 0)
			td->td_retval[0] = 3;
		return (error);
	case DARWIN_F_SETPROTECTIONCLASS:
		if ((error = darwin_fcntl_vnode(td, fd, NULL)) != 0)
			return (error);
		return ((int)arg >= 1 && (int)arg <= 7 ? 0 : EINVAL);
	case DARWIN_F_SETNOSIGPIPE:
	case DARWIN_F_GETNOSIGPIPE: {	/* sockets only: FreeBSD has no such flag on other files */
		int on = (int)arg != 0;
		socklen_t len = sizeof(on);

		if (cmd == DARWIN_F_SETNOSIGPIPE)
			error = kern_setsockopt(td, fd, SOL_SOCKET, SO_NOSIGPIPE, &on, UIO_SYSSPACE, len);
		else {
			error = kern_getsockopt(td, fd, SOL_SOCKET, SO_NOSIGPIPE, &on, UIO_SYSSPACE, &len);
			if (error == 0)
				td->td_retval[0] = on != 0;
		}
		return (error == ENOTSOCK ? ENOTSUP : error);
	}
	case 59: case 61: case 98:	/* F_ADDSIGS, F_ADDFILESIGS, F_CHECK_LV: code signatures are not checked */
		return (0);
	case 97: {			/* F_ADDFILESIGS_RETURN(fsignatures_t *): fs_file_start comes back as the end of the signed part of the file (where the signature starts) */
		uint64_t sig[3];

		error = copyin((void *)uap->a[2], sig, sizeof(sig));	/* fs_file_start, fs_blob_start (the offset of the blob), fs_blob_size */
		if (error != 0)
			return (error);
		sig[0] = sig[1];
		return (copyout(sig, (void *)uap->a[2], sizeof(uint64_t)));
	}
	case DARWIN_F_NOCACHE:		/* hints for the cache of the file system: nothing to do, on a file */
	case DARWIN_F_NOCACHE_EXT:
	case DARWIN_F_RDAHEAD:
	case DARWIN_F_GLOBAL_NOCACHE:
	case DARWIN_F_NODIRECT:
	case DARWIN_F_SINGLE_WRITER:
		return (darwin_fcntl_vnode(td, fd, NULL));
	case DARWIN_F_GETPATH_NOFIRMLINK:
	case DARWIN_F_GETPATH: {
		struct file *fp;
		struct vnode *vp;
		char *path, *freepath = NULL;
		cap_rights_t rights;

		/* an O_PATH descriptor too: a link opened with O_SYMLINK */
		error = getvnode_path(td, fd, cap_rights_init_one(&rights, CAP_FSTAT), NULL, &fp);
		if (error != 0)
			return (error == EINVAL ? EBADF : error);
		vp = fp->f_vnode;
		vref(vp);
		error = vn_fullpath(vp, &path, &freepath);
		vrele(vp);
		if (error == 0)
			error = copyout(path, (void *)uap->a[2], strlen(path) + 1);
		if (freepath != NULL)
			free(freepath, M_TEMP);
		fdrop(fp, td);
		return (error);
	}
	default:
		/* XNU sends an unknown command to the file system as an ioctl: ENOTTY on a file, EBADF on anything else */
		if ((error = darwin_fcntl_vnode(td, fd, NULL)) != 0)
			return (error);
		return (ENOTTY);
	}
}
