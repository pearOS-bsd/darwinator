/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * fcntl of Darwin: the commands, structures and errors of XNU (bsd/kern/kern_descrip.c; edge cases read on macOS 26.7.2,
 * tests/c/sysctlfcntl.c runs on both).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/unistd.h>
#include <vm/vm.h>
#include <sys/signal.h>
#include <sys/uio.h>
#include <sys/stat.h>
#include <sys/signalvar.h>
#include <sys/lockf.h>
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
#include "codesign.h"
#include "darwin_abi.h"

#define	DARWIN_PAGE_ALIGN	4096		/* the block of an APFS volume */
#define	DARWIN_FNOSIGPIPE	0x40000000	/* in f_flag, where FreeBSD has nothing: F_SETNOSIGPIPE of a pipe or a file */

static volatile int darwin_nosigpipe_used;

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

/* F_PREALLOCATE: blocks beyond the end of the file, its size left as it is (syscalls_prealloc.c) */
static int
darwin_f_preallocate(struct thread *td, int fd, void *uarg)
{
	struct darwin_fstore fs;
	struct file *fp;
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
	} else
		error = EINVAL;		/* F_VOLPOSMODE: a place on the volume cannot be chosen (APFS answers the same) */
	if (error != 0)
		goto out;		/* nothing is copied out */
	if (fs.fst_length < 0)
		error = EINVAL;
	else if (fs.fst_length > 0 && (error = darwin_prealloc_add(fp->f_vnode, fs.fst_length, td->td_ucred)) == 0)
		fs.fst_bytesalloc = fs.fst_length;
	error2 = copyout(&fs, uarg, sizeof(fs));
	if (error == 0)
		error = error2;
out:
	fdrop(fp, td);
	return (error);
}

/* F_TRANSFEREXTENTS(fd2): what was preallocated for one file becomes the other's */
static int
darwin_f_transferextents(struct thread *td, int fd, int fd2)
{
	struct file *fp, *fp2;
	int error;

	if (fd2 < 0)
		return (EINVAL);
	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	if ((error = darwin_fcntl_vnode(td, fd2, &fp2)) != 0)
		goto out;
	if (fp->f_vnode == fp2->f_vnode)
		error = EINVAL;
	else if ((fp->f_flag & FWRITE) == 0 || (fp2->f_flag & FWRITE) == 0)
		error = EBADF;
	else if (fp->f_vnode->v_mount != fp2->f_vnode->v_mount ||
	    strcmp(fp->f_vnode->v_mount->mnt_vfc->vfc_name, "ufs") != 0)
		error = ENOTSUP;
	else
		error = darwin_prealloc_transfer(fp->f_vnode, fp2->f_vnode, td->td_ucred);
	fdrop(fp2, td);
out:
	fdrop(fp, td);
	return (error);
}

/* F_SPECULATIVE_READ(fspecread_t *): read ahead, as F_RDADVISE; whole pages */
static int
darwin_f_speculative_read(struct thread *td, int fd, void *uarg)
{
	struct { uint32_t flags, reserved; off_t offset, length; } s;
	int error;

	if ((error = darwin_fcntl_vnode(td, fd, NULL)) != 0)
		return (error);
	if ((error = copyin(uarg, &s, sizeof(s))) != 0)
		return (error);
	if (s.offset < 0 || s.length < 0)
		return (EINVAL);
	if (s.length > OFF_MAX - s.offset - PAGE_SIZE)
		return (EOVERFLOW);
	if (s.length > 0)
		(void)kern_posix_fadvise(td, fd, s.offset & ~(off_t)PAGE_MASK, s.length + (s.offset & PAGE_MASK), POSIX_FADV_WILLNEED);
	return (0);
}

static int
darwin_f_global_nocache(struct thread *td, int fd, bool on)
{
	struct file *fp;
	bool was;
	int error;

	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	error = darwin_global_nocache(fp->f_vnode, on, td->td_ucred, &was);
	if (error == 0)
		td->td_retval[0] = was;
	fdrop(fp, td);
	return (error);
}

/*
 * F_GETLKPID: the first lock of the process l_pid that would stop the described one, else l_type F_UNLCK.  lf_iteratelocks_vnode() gives the
 * ranges of the locks (not their types): the kernel's F_GETLK on each range of that process says whether it stops the request.
 */
struct darwin_lkpid {
	pid_t		pid;
	int		n;
	struct flock	range[32];
};

static int
darwin_lkpid_collect(struct vnode *vp __unused, struct flock *fl, void *arg)
{
	struct darwin_lkpid *l = arg;

	if (fl->l_sysid == 0 && fl->l_pid == l->pid && l->n < (int)nitems(l->range))
		l->range[l->n++] = *fl;
	return (0);
}

static int
darwin_f_getlkpid(struct thread *td, int fd, void *uarg)
{
	struct darwin_lkpid *l;
	struct darwin_flock df;
	struct flock want, fl;
	struct file *fp;
	off_t end, rend, from;
	int error, i;

	if ((error = darwin_fcntl_vnode(td, fd, &fp)) != 0)
		return (error);
	l = malloc(sizeof(*l), M_TEMP, M_WAITOK | M_ZERO);
	if ((error = copyin(uarg, &df, sizeof(df))) != 0)
		goto out;
	if ((df.l_type != F_RDLCK && df.l_type != F_WRLCK && df.l_type != F_UNLCK) || df.l_whence < SEEK_SET || df.l_whence > SEEK_END ||
	    (df.l_whence == SEEK_SET && df.l_start < 0)) {
		error = EINVAL;
		goto out;
	}
	from = df.l_start;
	if (df.l_whence == SEEK_CUR)
		from += fp->f_offset;
	else if (df.l_whence == SEEK_END) {
		struct stat sb;

		if ((error = kern_fstat(td, fd, &sb)) != 0)
			goto out;
		from += sb.st_size;
	}
	end = df.l_len == 0 ? OFF_MAX : from + df.l_len;
	l->pid = df.l_pid;
	if (l->pid != td->td_proc->p_pid)	/* the locks of the caller never stop it */
		(void)lf_iteratelocks_vnode(fp->f_vnode, darwin_lkpid_collect, l);
	for (i = 0; i < l->n; i++) {
		rend = l->range[i].l_len == 0 ? OFF_MAX : l->range[i].l_start + l->range[i].l_len;
		if (l->range[i].l_start >= end || rend <= from)
			continue;
		memset(&want, 0, sizeof(want));
		want.l_whence = SEEK_SET;
		want.l_type = df.l_type == F_UNLCK ? F_WRLCK : df.l_type;
		want.l_start = MAX(from, l->range[i].l_start);
		want.l_len = MIN(end, rend) == OFF_MAX ? 0 : MIN(end, rend) - want.l_start;
		fl = want;
		if (kern_fcntl(td, fd, F_GETLK, (intptr_t)&fl) == 0 && fl.l_type != F_UNLCK && fl.l_pid == l->pid) {
			df.l_start = fl.l_start;
			df.l_len = fl.l_len;
			df.l_type = fl.l_type;
			df.l_whence = SEEK_SET;
			goto answer;
		}
	}
	df.l_type = F_UNLCK;
answer:
	error = copyout(&df, uarg, sizeof(df));
out:
	free(l, M_TEMP);
	fdrop(fp, td);
	return (error);
}

/* F_SETNOSIGPIPE, F_GETNOSIGPIPE: a socket has SO_NOSIGPIPE; on a pipe or a file the open file gets a flag that the writes look at */
static int
darwin_f_nosigpipe(struct thread *td, int fd, bool set, bool on)
{
	struct file *fp;
	cap_rights_t rights;
	int error, v = on;
	socklen_t len = sizeof(v);

	if (fget(td, fd, cap_rights_init_one(&rights, CAP_FCNTL), &fp) != 0)
		return (EBADF);
	if (fp->f_type == DTYPE_SOCKET) {
		if (set)
			error = kern_setsockopt(td, fd, SOL_SOCKET, SO_NOSIGPIPE, &v, UIO_SYSSPACE, len);
		else if ((error = kern_getsockopt(td, fd, SOL_SOCKET, SO_NOSIGPIPE, &v, UIO_SYSSPACE, &len)) == 0)
			td->td_retval[0] = v != 0;
	} else if (fp->f_type == DTYPE_PIPE || fp->f_type == DTYPE_FIFO || fp->f_type == DTYPE_VNODE) {
		error = 0;
		if (set && on) {
			atomic_set_int(&fp->f_flag, DARWIN_FNOSIGPIPE);
			darwin_nosigpipe_used = 1;
		} else if (set)
			atomic_clear_int(&fp->f_flag, DARWIN_FNOSIGPIPE);
		else
			td->td_retval[0] = (fp->f_flag & DARWIN_FNOSIGPIPE) != 0;
	} else
		error = ENOTSUP;
	fdrop(fp, td);
	return (error);
}

/* ---- the writes: a program's write() goes through here, for the two things that depend on the file ---- */

/* off -1: at the file's place (or its end) */
static void
darwin_write_before(struct thread *td, int fd, off_t off, off_t len, bool *quiet)
{
	struct file *fp;

	*quiet = false;
	if (fget_unlocked(td, fd, &cap_no_rights, &fp) != 0)
		return;
	*quiet = (fp->f_flag & DARWIN_FNOSIGPIPE) != 0;
	if (darwin_vstate_count != 0 && fp->f_type == DTYPE_VNODE && fp->f_vnode->v_type == VREG && len > 0) {
		if (off < 0 && (fp->f_flag & O_APPEND) == 0)
			off = foffset_get(fp);
		darwin_prealloc_write(fp->f_vnode, off, len);
	}
	fdrop(fp, td);
}

static off_t
darwin_iov_len(const struct iovec *uiov, u_int cnt)
{
	struct iovec iov;
	off_t n = 0;
	u_int i;

	for (i = 0; i < cnt && i < UIO_MAXIOV; i++) {
		if (copyin(uiov + i, &iov, sizeof(iov)) != 0 || iov.iov_len > INT32_MAX)
			break;
		n += iov.iov_len;
	}
	return (n);
}

/* run a write with SIGPIPE held back and taken away again if the write raised it: EPIPE is all the program hears */
#define	DARWIN_WRITE(td, fd, off, len, call)	do {						\
	sigset_t set, old;										\
	bool quiet, pending;										\
	int error;											\
													\
	if (__predict_true(!darwin_nosigpipe_used && darwin_vstate_count == 0))				\
		return (call);										\
	darwin_write_before(td, fd, off, len, &quiet);							\
	if (!quiet)											\
		return (call);										\
	SIGEMPTYSET(set);										\
	SIGADDSET(set, SIGPIPE);									\
	(void)kern_sigprocmask(td, SIG_BLOCK, &set, &old, 0);						\
	PROC_LOCK(td->td_proc);										\
	pending = SIGISMEMBER(td->td_siglist, SIGPIPE);							\
	PROC_UNLOCK(td->td_proc);									\
	error = (call);											\
	if (error == EPIPE && !pending) {								\
		PROC_LOCK(td->td_proc);									\
		sigqueue_delete(&td->td_sigqueue, SIGPIPE);						\
		PROC_UNLOCK(td->td_proc);								\
	}												\
	(void)kern_sigprocmask(td, SIG_SETMASK, &old, NULL, 0);						\
	return (error);											\
} while (0)

int
darwin_sys_write(struct thread *td, struct write_args *uap)
{
	DARWIN_WRITE(td, uap->fd, -1, uap->nbyte, sys_write(td, uap));
}

int
darwin_sys_writev(struct thread *td, struct writev_args *uap)
{
	DARWIN_WRITE(td, uap->fd, -1, darwin_iov_len(uap->iovp, uap->iovcnt), sys_writev(td, uap));
}

int
darwin_sys_pwrite(struct thread *td, struct pwrite_args *uap)
{
	DARWIN_WRITE(td, uap->fd, uap->offset, uap->nbyte, sys_pwrite(td, uap));
}

int
darwin_sys_pwritev(struct thread *td, struct pwritev_args *uap)
{
	DARWIN_WRITE(td, uap->fd, uap->offset, darwin_iov_len(uap->iovp, uap->iovcnt), sys_pwritev(td, uap));
}

/* ftruncate and truncate: what was preallocated goes when the file gets shorter */
int
darwin_sys_ftruncate(struct thread *td, struct ftruncate_args *uap)
{
	struct file *fp;
	int error;

	if (darwin_vstate_count != 0 && fget_unlocked(td, uap->fd, &cap_no_rights, &fp) == 0) {
		if (fp->f_type == DTYPE_VNODE)
			darwin_prealloc_resized(fp->f_vnode);	/* what it is before */
		error = sys_ftruncate(td, uap);
		if (error == 0 && fp->f_type == DTYPE_VNODE)
			darwin_prealloc_resized(fp->f_vnode);
		fdrop(fp, td);
		return (error);
	}
	return (sys_ftruncate(td, uap));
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
	case DARWIN_F_SETPROTECTIONCLASS:	/* classes C, D and F are taken and C stays the answer, as on that Mac */
		if ((error = darwin_fcntl_vnode(td, fd, NULL)) != 0)
			return (error);
		return ((int)arg >= 3 && (int)arg <= 5 ? 0 : EINVAL);
	case DARWIN_F_SETNOSIGPIPE:
	case DARWIN_F_GETNOSIGPIPE:	return (darwin_f_nosigpipe(td, fd, cmd == DARWIN_F_SETNOSIGPIPE, (int)arg != 0));
	case DARWIN_F_TRANSFEREXTENTS:	return (darwin_f_transferextents(td, fd, (int)arg));
	case DARWIN_F_SPECULATIVE_READ:	return (darwin_f_speculative_read(td, fd, (void *)uap->a[2]));
	case DARWIN_F_GETLKPID:		return (darwin_f_getlkpid(td, fd, (void *)uap->a[2]));
	case DARWIN_F_GLOBAL_NOCACHE:	return (darwin_f_global_nocache(td, fd, arg != 0));
	case DARWIN_F_GETPROTECTIONLEVEL:	/* what a Mac without data protection answers */
		if ((error = darwin_fcntl_vnode(td, fd, NULL)) == 0)
			td->td_retval[0] = 5;
		return (error);
	case 59:		/* F_ADDSIGS: a signature in memory (the dyld of a Mac gives the file's): the pages are verified from the file */
		return (0);
	case 61: {		/* F_ADDFILESIGS(fsignatures_t *) */
		uint64_t sig[3];
		struct vnode *vp;

		error = copyin((void *)uap->a[2], sig, sizeof(sig));
		if (error == 0)
			error = fgetvp(td, fd, &cap_no_rights, &vp);
		if (error != 0)
			return (error);
		error = darwin_cs_addfilesigs(td, vp, sig[0]);
		vrele(vp);
		return (error);
	}
	case 98: {		/* F_CHECK_LV(fchecklv_t *): {lv_file_start, lv_error_message_size, lv_error_message} */
		uint64_t lv[3];
		char why[128];
		struct vnode *vp;

		error = copyin((void *)uap->a[2], lv, sizeof(lv));
		if (error == 0)
			error = fgetvp(td, fd, &cap_no_rights, &vp);
		if (error != 0)
			return (error);
		error = darwin_cs_check_lv(td, vp, lv[0], why, sizeof(why));
		vrele(vp);
		if (why[0] != 0 && lv[1] != 0 && lv[2] != 0)
			(void)copyout(why, (void *)(uintptr_t)lv[2], MIN(lv[1], strlen(why) + 1));
		return (error);
	}
	case 97: {			/* F_ADDFILESIGS_RETURN(fsignatures_t *): fs_file_start comes back as the end of the signed part of the file (where the signature starts) */
		uint64_t sig[3];

		error = copyin((void *)uap->a[2], sig, sizeof(sig));	/* fs_file_start, fs_blob_start (the offset of the blob), fs_blob_size */
		if (error == 0) {
			struct vnode *vp;

			error = fgetvp(td, fd, &cap_no_rights, &vp);
			if (error == 0) {
				error = darwin_cs_addfilesigs(td, vp, sig[0]);
				vrele(vp);
			}
		}
		if (error != 0)
			return (error);
		sig[0] = sig[1];
		return (copyout(sig, (void *)uap->a[2], sizeof(uint64_t)));
	}
	case DARWIN_F_NOCACHE:		/* hints for the cache of the file system: nothing to do, on a file */
	case DARWIN_F_NOCACHE_EXT:
	case DARWIN_F_RDAHEAD:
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
