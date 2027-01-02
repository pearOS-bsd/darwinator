/*
 * The BSD class, the rest that has a meaning on this system: the old 32 bit inode forms (stat, lstat, fstat, getdirentries), the *_extended calls
 * (ACLs are not kept: the extended security argument is dropped), System V IPC and POSIX shared memory, recvmsg/sendmsg, the calls that are the same
 * on FreeBSD (utimes, pathconf, mlockall ...), the guarded descriptors (the guard is ignored), and the answers for what a Mac has and this system
 * has not: ENOTSUP for the file system features of APFS and HFS+ (getdirentriesattr, undelete ...; the calls of APFS such as clonefile and renameatx_np: syscalls_apfs.c: programs check for it and go
 * on without), success for the hints that change nothing (kdebug, iopolicy, process_policy), ENOSYS for the rest (audit, MAC, networking
 * extensions, the nexus and channel kernel networking, coalitions ...).  What is NOT here: posix_spawn, the aio_* calls, sem_open and the other named
 * semaphores, proc_info (and posix_spawn: a child that starts in the kernel needs the fork machinery of FreeBSD; machrun gives programs FreeBSD's posix_spawn).
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/dirent.h>
#include <sys/sysctl.h>
#include <sys/fcntl.h>
#include <sys/ipc.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/mman.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/procctl.h>
#include <sys/ptrace.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/msg.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/signalvar.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "codesign.h"
#include "net_xnu.h"
#include "darwin_abi.h"
#include "darwinator_acl.h"

/* ---- stat, lstat, fstat: the 120 byte structure of the 32 bit inodes ---- */

struct darwin_stat32 {
	int32_t		st_dev;
	uint32_t	st_ino;
	uint16_t	st_mode;
	uint16_t	st_nlink;
	uint32_t	st_uid;
	uint32_t	st_gid;
	int32_t		st_rdev;
	struct { int64_t tv_sec; int64_t tv_nsec; } st_atimespec, st_mtimespec, st_ctimespec;
	int64_t		st_size;
	int64_t		st_blocks;
	int32_t		st_blksize;
	uint32_t	st_flags;
	uint32_t	st_gen;
	int32_t		st_lspare;
	int64_t		st_qspare[2];
};
_Static_assert(sizeof(struct darwin_stat32) == 120, "stat of Darwin (32 bit inodes)");

static int
stat32_out(const struct stat *sb, void *ubuf)
{
	struct darwin_stat32 d;

	memset(&d, 0, sizeof(d));
	d.st_dev = darwin_from_dev(sb->st_dev);
	d.st_ino = (uint32_t)darwin_file_id(sb);	/* the root is 2 as on a Mac, like stat64 and getattrlist */
	d.st_mode = sb->st_mode;
	d.st_nlink = sb->st_nlink > 0xffff ? 0xffff : (uint16_t)sb->st_nlink;
	d.st_uid = sb->st_uid;
	d.st_gid = sb->st_gid;
	d.st_rdev = S_ISCHR(sb->st_mode) || S_ISBLK(sb->st_mode) ? darwin_from_dev(sb->st_rdev) : 0;	/* 0 for what is not a device (FreeBSD: NODEV) */
	d.st_atimespec.tv_sec = sb->st_atim.tv_sec; d.st_atimespec.tv_nsec = sb->st_atim.tv_nsec;
	d.st_mtimespec.tv_sec = sb->st_mtim.tv_sec; d.st_mtimespec.tv_nsec = sb->st_mtim.tv_nsec;
	d.st_ctimespec.tv_sec = sb->st_ctim.tv_sec; d.st_ctimespec.tv_nsec = sb->st_ctim.tv_nsec;
	d.st_size = sb->st_size; d.st_blocks = sb->st_blocks + darwin_prealloc_blocks(sb->st_dev, sb->st_ino); d.st_blksize = sb->st_blksize;
	d.st_flags = sb->st_flags | darwin_nspace_flags(sb); d.st_gen = (uint32_t)sb->st_gen;
	return (copyout(&d, ubuf, sizeof(d)));
}

static int
darwin_stat(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_statat(td, 0, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &sb);

	return (error != 0 ? error : stat32_out(&sb, (void *)uap->a[1]));
}

static int
darwin_lstat(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_statat(td, AT_SYMLINK_NOFOLLOW, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &sb);

	return (error != 0 ? error : stat32_out(&sb, (void *)uap->a[1]));
}

static int
darwin_fstat(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_fstat(td, (int)uap->a[0], &sb);

	return (error != 0 ? error : stat32_out(&sb, (void *)uap->a[1]));
}

static int
darwin_fstatat(struct thread *td, struct darwin_args *uap)		/* (fd, path, ub, flag), the 32 bit form of fstatat64 */
{
	struct stat sb;
	int fd = (int)uap->a[0] == -2 ? AT_FDCWD : (int)uap->a[0], fl = 0;
	int error;

	if (uap->a[3] & 0x20) fl |= AT_SYMLINK_NOFOLLOW;
	error = kern_statat(td, fl, fd, (const char *)uap->a[1], UIO_USERSPACE, &sb);
	return (error != 0 ? error : stat32_out(&sb, (void *)uap->a[2]));
}

/* the *_extended stat forms: (path or fd, ub, xsecurity, *xsecurity_size); the access control list is acl.c's */
static int
darwin_stat_extended(struct thread *td, struct darwin_args *uap)
{
	int error = darwin_stat(td, uap);

	return (error != 0 ? error : darwin_acl_get(td, (const char *)uap->a[0], -1, true, (void *)uap->a[2], (size_t *)uap->a[3]));
}

static int
darwin_lstat_extended(struct thread *td, struct darwin_args *uap)
{
	int error = darwin_lstat(td, uap);

	return (error != 0 ? error : darwin_acl_get(td, (const char *)uap->a[0], -1, false, (void *)uap->a[2], (size_t *)uap->a[3]));
}

static int
darwin_fstat_extended(struct thread *td, struct darwin_args *uap)
{
	int error = darwin_fstat(td, uap);

	return (error != 0 ? error : darwin_acl_get(td, NULL, (int)uap->a[0], true, (void *)uap->a[2], (size_t *)uap->a[3]));
}

static int
darwin_stat64_extended_common(struct thread *td, struct darwin_args *uap, int kind)
{
	struct stat sb;
	int error;

	if (kind == 0)
		error = kern_statat(td, 0, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &sb);
	else if (kind == 1)
		error = kern_statat(td, AT_SYMLINK_NOFOLLOW, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &sb);
	else
		error = kern_fstat(td, (int)uap->a[0], &sb);
	if (error == 0)
		error = darwin_stat_out(td, &sb, (void *)uap->a[1]);
	if (error != 0)
		return (error);
	return (darwin_acl_get(td, kind == 2 ? NULL : (const char *)uap->a[0], kind == 2 ? (int)uap->a[0] : -1, kind != 1,
	    (void *)uap->a[2], (size_t *)uap->a[3]));
}
static int darwin_stat64_extended(struct thread *td, struct darwin_args *uap) { return (darwin_stat64_extended_common(td, uap, 0)); }
static int darwin_lstat64_extended(struct thread *td, struct darwin_args *uap) { return (darwin_stat64_extended_common(td, uap, 1)); }
static int darwin_fstat64_extended(struct thread *td, struct darwin_args *uap) { return (darwin_stat64_extended_common(td, uap, 2)); }

/* open_extended(path, flags, uid, gid, mode, xsecurity), umask_extended(newmask, xsecurity), chmod_extended(path, uid, gid, mode, xsec), fchmod_extended(fd, uid, gid, mode, xsec),
 * mkfifo_extended(path, uid, gid, mode, xsec), mkdir_extended(path, uid, gid, mode, xsec): the mode and the access control list go on, the owner does not */
static int
darwin_open_extended(struct thread *td, struct darwin_args *uap)
{
	int error = darwin_kopen(td, AT_FDCWD, (const char *)uap->a[0], (int)uap->a[1], (int)uap->a[4]);

	/* the list is for a file that the call creates; the open stands even when it cannot be kept */
	if (error == 0 && (uap->a[1] & 0x200 /* Darwin O_CREAT */) != 0 && uap->a[5] > 1)
		(void)darwin_acl_set(td, NULL, (int)td->td_retval[0], true, (const void *)uap->a[5]);
	return (error);
}

static int
darwin_umask_extended(struct thread *td, struct darwin_args *uap)
{
	struct umask_args ua = { .newmask = (int)uap->a[0] };

	return (sys_umask(td, &ua));
}

static int
darwin_chmod_extended(struct thread *td, struct darwin_args *uap)
{
	struct chmod_args ca = { .path = (char *)uap->a[0], .mode = (int)uap->a[3] };
	int error = (int)uap->a[3] == -1 ? 0 : sys_chmod(td, &ca);

	return (error != 0 ? error : darwin_acl_set(td, (const char *)uap->a[0], -1, true, (const void *)uap->a[4]));
}

static int
darwin_fchmod_extended(struct thread *td, struct darwin_args *uap)
{
	struct fchmod_args fa = { .fd = (int)uap->a[0], .mode = (int)uap->a[3] };
	int error = (int)uap->a[3] == -1 ? 0 : sys_fchmod(td, &fa);

	return (error != 0 ? error : darwin_acl_set(td, NULL, (int)uap->a[0], true, (const void *)uap->a[4]));
}

static int
darwin_mkfifo_extended(struct thread *td, struct darwin_args *uap)
{
	bool fresh = darwin_qtn_new(td, AT_FDCWD, (const char *)uap->a[0]);
	int error = kern_mkfifoat(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, (int)uap->a[3]);

	if (error == 0 && fresh)
		darwin_qtn_created(td, AT_FDCWD, (const char *)uap->a[0], -1);

	return (error != 0 ? error : darwin_acl_set(td, (const char *)uap->a[0], -1, false, (const void *)uap->a[4]));
}

static int
darwin_mkdir_extended(struct thread *td, struct darwin_args *uap)
{
	bool fresh = darwin_qtn_new(td, AT_FDCWD, (const char *)uap->a[0]);
	int error = kern_mkdirat(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, (int)uap->a[3]);

	if (error == 0 && fresh)
		darwin_qtn_created(td, AT_FDCWD, (const char *)uap->a[0], -1);
	return (error != 0 ? error : darwin_acl_set(td, (const char *)uap->a[0], -1, false, (const void *)uap->a[4]));
}

static int
darwin_mkfifoat(struct thread *td, struct darwin_args *uap)
{
	return (kern_mkfifoat(td, (int)uap->a[0] == -2 ? AT_FDCWD : (int)uap->a[0], (const char *)uap->a[1], UIO_USERSPACE, (int)uap->a[2]));
}

static int
darwin_mknodat(struct thread *td, struct darwin_args *uap)
{
	return (kern_mknodat(td, (int)uap->a[0] == -2 ? AT_FDCWD : (int)uap->a[0], (const char *)uap->a[1], UIO_USERSPACE, (int)uap->a[2],
	    darwin_to_dev((int32_t)uap->a[3])));
}

/* ---- getdirentries(fd, buf, nbytes, *basep): the old entry, with a 32 bit inode ---- */

static int
darwin_getdirentries(struct thread *td, struct darwin_args *uap)
{
	size_t size = (size_t)uap->a[2], got, off = 0, o = 0;
	char *kbuf, *dbuf;
	off_t base = 0;
	ssize_t resid = 0;
	struct stat dsb, fk;
	dev_t dev = NODEV;
	int error;

	if (size < 16)
		return (EINVAL);
	if (size > 65536)
		size = 65536;
	kbuf = malloc(size, M_DARWIN, M_WAITOK);
	dbuf = malloc(size, M_DARWIN, M_WAITOK | M_ZERO);
	error = kern_getdirentries(td, (int)uap->a[0], kbuf, size, &base, &resid, UIO_SYSSPACE);
	if (error != 0)
		goto out;
	got = size - resid;
	/* the same file ids as getdirentries64 and stat: darwin_file_id (tmpfs and nullfs directories) */
	if (kern_fstat(td, (int)uap->a[0], &dsb) == 0)
		dev = dsb.st_dev;
	memset(&fk, 0, sizeof(fk));
	while (off + offsetof(struct dirent, d_name) <= got) {
		struct dirent *de = (struct dirent *)(kbuf + off);
		size_t namlen = de->d_namlen, reclen;

		if (de->d_reclen == 0)
			break;
		reclen = roundup2(8 + namlen + 1, 4);		/* d_ino 4, d_reclen 2, d_type 1, d_namlen 1, d_name */
		if (o + reclen > size)
			break;
		fk.st_dev = dev;
		fk.st_ino = de->d_fileno;
		*(uint32_t *)(dbuf + o) = (uint32_t)(dev != NODEV ? darwin_file_id(&fk) : de->d_fileno);
		*(uint16_t *)(dbuf + o + 4) = (uint16_t)reclen;
		dbuf[o + 6] = de->d_type;
		dbuf[o + 7] = (char)namlen;
		memcpy(dbuf + o + 8, de->d_name, namlen);
		dbuf[o + 8 + namlen] = '\0';
		o += reclen;
		off += de->d_reclen;
	}
	error = copyout(dbuf, (void *)uap->a[1], o);
	if (error == 0 && uap->a[3] != 0) {
		long b = (long)base;

		error = copyout(&b, (void *)uap->a[3], sizeof(b));
	}
	if (error == 0)
		td->td_retval[0] = o;
out:
	free(kbuf, M_DARWIN);
	free(dbuf, M_DARWIN);
	return (error);
}

/* ---- sigwait(set, *sig): the 32 bit set ---- */

static int
darwin_sigwait(struct thread *td, struct darwin_args *uap)
{
	sigset_t set;
	ksiginfo_t ksi;
	uint32_t m;
	int error, sig, i;

	if ((error = copyin((void *)uap->a[0], &m, sizeof(m))) != 0)
		return (error);
	SIGEMPTYSET(set);
	for (i = 1; i <= 32; i++)
		if (m & (1U << (i - 1)))
			SIGADDSET(set, i);
	error = kern_sigtimedwait(td, set, &ksi, NULL);
	if (error != 0)
		return (error == ERESTART ? EINTR : error);
	sig = ksi.ksi_signo;
	td->td_retval[0] = 0;
	return (uap->a[1] != 0 ? copyout(&sig, (void *)uap->a[1], sizeof(sig)) : 0);
}


/* ---- waitid(idtype, id, siginfo_t *, options): P_ALL 0, P_PID 1, P_PGID 2 and other option bits; the siginfo of Darwin is 104 bytes ---- */

static int
darwin_waitid(struct thread *td, struct darwin_args *uap)
{
	siginfo_t si;
	char out[104];
	int opts = (int)uap->a[3], fo = 0, status = 0, error;
	enum idtype it;

	switch ((int)uap->a[0]) {
	case 0: it = P_ALL; break;
	case 1: it = P_PID; break;
	case 2: it = P_PGID; break;
	default: return (EINVAL);
	}
	if (opts & 0x0001) fo |= WNOHANG;
	if (opts & 0x0004) fo |= WEXITED;
	if (opts & 0x0008) fo |= WUNTRACED;
	if (opts & 0x0010) fo |= WCONTINUED;
	if (opts & 0x0020) fo |= WNOWAIT;
	memset(&si, 0, sizeof(si));
	error = kern_wait6(td, it, (id_t)uap->a[1], &status, fo, NULL, &si);
	if (error != 0)
		return (error);
	memset(out, 0, sizeof(out));
	memcpy(out, &si, MIN(sizeof(si), sizeof(out)));
	td->td_retval[0] = 0;
	return (uap->a[2] != 0 ? copyout(out, (void *)uap->a[2], sizeof(out)) : 0);
}

/* ---- pselect(nd, in, ou, ex, timespec *, sigmask *): the mask is 32 bits, the time is a timespec ---- */

static int
darwin_pselect(struct thread *td, struct darwin_args *uap)
{
	struct timespec ts;
	struct timeval tv, *tvp = NULL;
	sigset_t set, *setp = NULL;
	uint32_t m;
	int error, i;

	if (uap->a[4] != 0) {
		if ((error = copyin((void *)uap->a[4], &ts, sizeof(ts))) != 0)
			return (error);
		TIMESPEC_TO_TIMEVAL(&tv, &ts);
		tvp = &tv;
	}
	if (uap->a[5] != 0) {
		if ((error = copyin((void *)uap->a[5], &m, sizeof(m))) != 0)
			return (error);
		SIGEMPTYSET(set);
		for (i = 1; i <= 32; i++)
			if (m & (1U << (i - 1)))
				SIGADDSET(set, i);
		setp = &set;
	}
	return (kern_pselect(td, (int)uap->a[0], (fd_set *)uap->a[1], (fd_set *)uap->a[2], (fd_set *)uap->a[3], tvp, setp, sizeof(long) * 8));
}

/* ---- sendfile(fd, s, offset, *len, hdtr, flags): FreeBSD takes the length by value and gives the sent bytes in another pointer ---- */

static int
darwin_sendfile(struct thread *td, struct darwin_args *uap)
{
	struct sendfile_args sa;
	off_t len = 0;
	int error;

	if (uap->a[3] != 0 && (error = copyin((void *)uap->a[3], &len, sizeof(len))) != 0)
		return (error);
	sa.fd = (int)uap->a[0];
	sa.s = (int)uap->a[1];
	sa.offset = (off_t)uap->a[2];
	sa.nbytes = (size_t)len;
	sa.hdtr = (struct sf_hdtr *)uap->a[4];
	sa.sbytes = (off_t *)uap->a[3];
	sa.flags = 0;
	return (sys_sendfile(td, &sa));
}

/* ---- System V IPC and POSIX shared memory: the calls that mean the same ---- */

static int
darwin_shm_open(struct thread *td, struct darwin_args *uap)	/* (name, oflag, mode) */
{
	struct shm_open2_args sa = { .path = (const char *)uap->a[0], .flags = darwin_oflags((int)uap->a[1]), .mode = (mode_t)uap->a[2], .shmflags = 0, .name = NULL };
	char kp[256];
	size_t len;
	int error, fd;

	if ((error = copyinstr((const void *)uap->a[0], kp, sizeof(kp) - 1, &len)) != 0)
		return (error);
	if (kp[0] == '/')
		return (sys_shm_open2(td, &sa));
	/* Darwin takes names without the first slash (notifyd's "apple.shm.notification_center"); FreeBSD wants it: the name is made again, with the slash, in a page of the process */
	{
		struct mmap_args ma = { .addr = NULL, .len = PAGE_SIZE, .prot = PROT_READ | PROT_WRITE, .flags = MAP_ANON | MAP_PRIVATE, .fd = -1, .pos = 0 };
		struct munmap_args ua;
		char np[260];

		if ((error = sys_mmap(td, &ma)) != 0)
			return (error);
		ua.addr = (void *)td->td_retval[0]; ua.len = PAGE_SIZE;
		np[0] = '/';
		memcpy(np + 1, kp, len);
		error = copyout(np, ua.addr, len + 1);
		if (error == 0) {
			sa.path = (const char *)ua.addr;
			error = sys_shm_open2(td, &sa);
		}
		fd = td->td_retval[0];
		(void)sys_munmap(td, &ua);
		td->td_retval[0] = fd;
	}
	return (error);
}

static int
darwin_semctl(struct thread *td, struct darwin_args *uap)	/* (semid, semnum, cmd, arg): the union by value on Darwin */
{
	union semun arg;
	int cmd = (int)uap->a[2], error;
	register_t rval = 0;

	arg.val = (int)uap->a[3];
	if (cmd == GETALL || cmd == SETALL)
		arg.array = (unsigned short *)uap->a[3];
	else if (cmd == IPC_STAT || cmd == IPC_SET)
		return (ENOSYS);			/* the semid_ds of Darwin has another layout */
	error = kern_semctl(td, (int)uap->a[0], (int)uap->a[1], cmd, &arg, &rval);
	td->td_retval[0] = rval;
	return (error);
}

static int
darwin_shmctl(struct thread *td, struct darwin_args *uap)	/* (shmid, cmd, buf): IPC_RMID only; the shmid_ds of Darwin has another layout */
{
	if ((int)uap->a[1] != IPC_RMID)
		return (ENOSYS);
	return (kern_shmctl(td, (int)uap->a[0], IPC_RMID, NULL, NULL));
}

static int
darwin_msgctl(struct thread *td, struct darwin_args *uap)
{
	if ((int)uap->a[1] != IPC_RMID)
		return (ENOSYS);
	return (kern_msgctl(td, (int)uap->a[0], IPC_RMID, NULL));
}

/* ---- guarded descriptors: the guard is ignored ---- */

static int
darwin_guarded_open(struct thread *td, struct darwin_args *uap)	/* (path, guard, guardflags, flags, mode) */
{
	return (kern_openat(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, darwin_oflags((int)uap->a[3]), (int)uap->a[4]));
}

static int
darwin_guarded_close(struct thread *td, struct darwin_args *uap)	/* (fd, guard) */
{
	struct close_args ca = { .fd = (int)uap->a[0] };

	return (sys_close(td, &ca));
}

static int
darwin_guarded_kqueue(struct thread *td, struct darwin_args *uap __unused)
{
	struct kqueue_args ka;

	return (sys_kqueue(td, &ka));
}

static int
darwin_guarded_write(struct thread *td, struct darwin_args *uap)	/* (fd, guard, buf, nbyte) */
{
	struct write_args wa = { .fd = (int)uap->a[0], .buf = (const void *)uap->a[2], .nbyte = (size_t)uap->a[3] };

	return (darwin_sys_write(td, &wa));
}

static int
darwin_guarded_pwrite(struct thread *td, struct darwin_args *uap)	/* (fd, guard, buf, nbyte, offset) */
{
	struct pwrite_args wa = { .fd = (int)uap->a[0], .buf = (const void *)uap->a[2], .nbyte = (size_t)uap->a[3], .offset = (off_t)uap->a[4] };

	return (darwin_sys_pwrite(td, &wa));
}

static int
darwin_guarded_writev(struct thread *td, struct darwin_args *uap)	/* (fd, guard, iovp, iovcnt) */
{
	struct writev_args wa = { .fd = (int)uap->a[0], .iovp = (struct iovec *)uap->a[2], .iovcnt = (u_int)uap->a[3] };

	return (darwin_sys_writev(td, &wa));
}

/* ---- small ones ---- */

/*
 * csrctl(op, buffer, size), as xnu bsd/kern/kern_csr.c: 0 = may the masked things be done, 1 = the configuration.  The configuration is the one of the System Integrity
 * Protection policy (rootless/); without the policy nothing is protected, which is what a Mac says after "csrutil disable".
 */
static int
darwin_csrctl(struct thread *td, struct darwin_args *uap)
{
	u_int config;
	uint32_t mask;
	size_t len = sizeof(config);
	int error;

	if (kernel_sysctlbyname(td, "security.mac.rootless.active_config", &config, &len, NULL, 0, NULL, 0) != 0)
		config = 0x6f;
	if ((long)uap->a[0] != 0 && (long)uap->a[0] != 1)
		return (ENOSYS);
	if (uap->a[1] == 0 || uap->a[2] != sizeof(mask))
		return (EINVAL);
	if ((long)uap->a[0] == 1)
		return (copyout(&config, (void *)(uintptr_t)uap->a[1], sizeof(mask)));
	error = copyin((void *)(uintptr_t)uap->a[1], &mask, sizeof(mask));
	if (error != 0)
		return (error);
	/* xnu: kernel debugging is allowed as soon as untrusted extensions or Apple internal are */
	if ((config & (0x1 | 0x10)) != 0)
		config |= 0x8;
	return ((config & mask) == mask ? 0 : EPERM);
}

int darwin_sbx_issue(struct thread *td, const uint64_t a[7]);
int darwin_sbx_consume(struct thread *td, const uint64_t a[3]);

/* What AMFI answers to dyld's question (amfi_check_dyld_policy_self, __mac_syscall("AMFI", 90, {u64 input, u64 *output})) for a process that is not restricted: the bits of dyld 1387's
 * ProcessConfig::Security (disassembly of dyld 1387.2, Security::Security / getAMFI): 0x1 @-paths, 0x2 DYLD_*_PATH variables, 0x4 custom shared cache, 0x8 fallback paths, 0x10 DYLD_PRINT_*,
 * 0x20 a failed DYLD_INSERT_LIBRARIES library is no error, 0x40 interposing, 0x80 variables of LC_DYLD_ENVIRONMENT, 0x100 pseudo dylibs (_dyld_pseudodylib_*),
 * 0x200 AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE (a file may replace a "protected" cache dylib: libSystem.B, libsystem_secinit, libsystem_sandbox, libxpc; ProcessConfig::DyldCache::isProtectedLibSystemPath).
 * The kernel of the Mac VM (macOS 26.7.2, SIP off, amfi_get_out_of_my_way=1) answers 0x3df for input 0 (every bit but 0x20) and 0x340 for input 2 (dyld says: restricted), for any program (unsigned,
 * ad-hoc, hardened runtime, get-task-allow, __RESTRICT segment: measured with amfiprobe).  Input bit 2 is what dyld says of a program with a __RESTRICT segment.  kern.darwinator.amfi_dyld_flags is the answer for a process that System Integrity Protection does not restrict. */
#define	DARWIN_AMFI_DYLD_FLAGS	0x3df
SYSCTL_DECL(_kern_darwinator);
static int darwin_amfi_dyld_flags = DARWIN_AMFI_DYLD_FLAGS;
SYSCTL_INT(_kern_darwinator, OID_AUTO, amfi_dyld_flags, CTLFLAG_RWTUN, &darwin_amfi_dyld_flags, 0, "bits answered to amfi_check_dyld_policy_self for a process that is not restricted (default 0x3df: what AMFI answers on the Mac, 0x200 lets DYLD_LIBRARY_PATH replace libxpc)");

/* __mac_syscall(policy, call, arg) (381): the calls to a policy of the MAC framework.  "Quarantine" and the state of "Sandbox" are in macpolicy.c; no profile is evaluated, so
 * what macpolicy.c does not answer is answered below or succeeds.  Logged at kern.darwinator.debug >= 1. */
static int
darwin_mac_syscall(struct thread *td, struct darwin_args *uap)
{
	char pol[32];

	if (darwin_debug >= 1) {
		memset(pol, 0, sizeof(pol));
		(void)copyinstr((void *)uap->a[0], pol, sizeof(pol), NULL);
		printf("darwinator: %s[%d]: __mac_syscall(\"%s\", %ld, %#lx)\n", td->td_proc->p_comm, td->td_proc->p_pid, pol, (long)uap->a[1], (u_long)uap->a[2]);
	}
	memset(pol, 0, sizeof(pol));
	if (copyinstr((void *)uap->a[0], pol, sizeof(pol), NULL) == 0) {
		if (strcmp(pol, "Quarantine") == 0)
			return (darwin_quarantine_syscall(td, (int)uap->a[1], uap->a[2]));
		if (strcmp(pol, "Sandbox") == 0) {
			bool handled;
			int error = darwin_sandbox_syscall(td, (int)uap->a[1], uap->a[2], &handled);

			if (handled)
				return (error);
		}
	}
	if ((long)uap->a[1] == 90) {
		/* AMFI: amfi_check_dyld_policy_self(input flags, &output flags), asked by dyld: {u64 input, u64 *output}; with no bit set dyld takes the process for a restricted one and ignores DYLD_INSERT_LIBRARIES and the other
		 * variables.  No policy runs here: everything is allowed (at path, path vars, custom shared cache, fallback paths, print vars, failed library insertion, interposing, embedded vars). */
		struct { uint64_t in; uint64_t out; } a;

		memset(pol, 0, sizeof(pol));
		if (copyinstr((void *)uap->a[0], pol, sizeof(pol), NULL) == 0 && strcmp(pol, "AMFI") == 0 && copyin((void *)uap->a[2], &a, sizeof(a)) == 0 && a.out != 0) {
			/* restricted by System Integrity Protection: @-paths only.  dyld says in input bit 1 (PROC_HAS_RESTRICT_SEG) that the program has a __RESTRICT segment: the Mac's
			 * kernel then answers 0x340 (no @-paths, path variables or fallback paths) */
			uint64_t all = darwin_rootless_dyld_restricted(td) ? 0x1 : (a.in & 0x2) != 0 || darwin_cs_dyld_restricted(td->td_proc) ? 0x340 & (uint64_t)(uint32_t)darwin_amfi_dyld_flags : (uint64_t)(uint32_t)darwin_amfi_dyld_flags;

			(void)copyout(&all, (void *)(uintptr_t)a.out, sizeof(all));
		}
	}
	if ((long)uap->a[1] == 5 || (long)uap->a[1] == 6) {
		/* Sandbox extensions (libsystem_sandbox: sandbox_extension_issue_file / _issue_file_to_process / _consume, decompiled from macOS 26.7.2): the kernel's Seatbelt policy hands out a token
		 * for a file and takes it back.  Issue (5): args {u64 class (char *), type, path (char *), flags, buffer (0x3ff0 bytes, receives the token string), pid, pidversion}; consume (6): {token (char *), length,
		 * u64 *handle}.  The token has the Mac's format and an HMAC (sandbox_ext.c); with no policy, nothing is enforced.  (With no token, pboard stored an empty one and CoreFoundation's
		 * CFPasteboardConsumeSandboxExtensionData passed NULL to sandbox_extension_consume, which crashed in strcmp: every read of a file URL from the drag pasteboard killed the Finder.) */
		uint64_t a[7];

		memset(pol, 0, sizeof(pol));
		if (copyinstr((void *)uap->a[0], pol, sizeof(pol), NULL) == 0 && strcmp(pol, "Sandbox") == 0 && copyin((void *)uap->a[2], a, (long)uap->a[1] == 5 ? sizeof(a) : 3 * sizeof(a[0])) == 0) {
			int error = (long)uap->a[1] == 5 ? darwin_sbx_issue(td, a) : darwin_sbx_consume(td, a);

			if (error != 0)
				return (error);
		}
	}
	if ((long)uap->a[1] == 2) {
		/* Sandbox check (libsystem_sandbox ___sandbox_ms("Sandbox", 2, args), decompiled from macOS 26.7.2 _sandbox_query_approval_policy_for_path): args {u64 *result (0 = allowed), pid, operation,
		 * type 1 (path), path, flags 0x10000001, ..., char *buffer [8], u64 *length [9]}; the kernel writes the name of the TCC policy that guards the path into the buffer and its length.
		 * With no policy the call left the length at its initial 0x80, so the caller took the empty buffer for a policy ("" : not on the lists of approved services) and QuickLookSupport's
		 * +[QLURLCheck quickLookPermissionForFileAtURL:] answered "denied": QLPreviewPanel in the Finder showed "Preview not permitted." for every file.  No policy guards anything here:
		 * length 0 = no approval policy, the caller returns NULL and the item is allowed. */
		uint64_t a[10];

		memset(pol, 0, sizeof(pol));
		if (copyinstr((void *)uap->a[0], pol, sizeof(pol), NULL) == 0 && strcmp(pol, "Sandbox") == 0 && copyin((void *)uap->a[2], a, sizeof(a)) == 0 && a[5] == 0x10000001 && a[8] != 0 && a[9] != 0) {
			uint64_t zero = 0;

			(void)copyout(&zero, (void *)(uintptr_t)a[9], sizeof(zero));
		}
	}
	if ((long)uap->a[1] == 4 || (long)uap->a[1] == 0x33) {
		/* The container of a process (4: sandbox_container_path_for_pid {pid, 0, buffer, size}, what _sandbox_in_a_container asks) and the name of its profile or container
		 * (0x33: sandbox_proc_getprofilename / _getcontainer).  No process is sandboxed here: what macOS 26.7.2 answers for an unsandboxed one, measured on the Mac VM, the
		 * buffer untouched: 4 ENOTSUP (ESRCH when there is no such process), 0x33 ENODATA.  With success and nothing written, Apple's library said "in a container". */
		memset(pol, 0, sizeof(pol));
		if (copyinstr((void *)uap->a[0], pol, sizeof(pol), NULL) == 0 && strcmp(pol, "Sandbox") == 0) {
			uint64_t pid = 0;
			struct proc *p;

			if ((long)uap->a[1] == 0x33)
				return (DARWIN_ERRNO_RAW + 96);		/* ENODATA */
			if (copyin((void *)uap->a[2], &pid, sizeof(pid)) == 0 && (pid_t)pid != td->td_proc->p_pid) {
				if ((p = pfind((pid_t)pid)) == NULL)
					return (ESRCH);
				PROC_UNLOCK(p);
			}
			return (EOPNOTSUPP);				/* 45: ENOTSUP on Darwin */
		}
	}
	td->td_retval[0] = 0;
	return (0);
}

/* __iopolicysys(cmd, struct _iopol_param_t *) (322): getiopolicy_np / setiopolicy_np.  struct {int scope (0 process, 1 thread, 2 darwin background); int iotype; int policy}; cmd 2 (IOPOL_CMD_SET) sets, 1 (IOPOL_CMD_GET) gets.
 * Foundation's NSFileCoordinator sets IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES (3) for the thread to OFF (1) around every coordinated access, reads it back and asserts that it got what it set
 * (__NSSetThreadSpecificMaterializationState: "materializationOffState == IOPOL_MATERIALIZE_DATALESS_FILES_OFF", NSFileCoordinator.m:1002): the call was a no-op, a get returned the caller's
 * own uninitialised struct, and every coordinated read (Quick Look reads its item that way) killed the Finder with SIGILL.  A small table keeps what was set, per thread (scope 1) or per process
 * (scope 0), for every iotype; a get returns the value of the scope asked for, as xnu does. */
#define IOP_SLOTS 256
static struct iop_slot { int pid; int tid; int scope; int iotype; int policy; } iop_tab[IOP_SLOTS];
static struct mtx iop_mtx;
MTX_SYSINIT(darwin_iop, &iop_mtx, "darwinator iopolicy", MTX_DEF);

static struct iop_slot *
iop_find(int pid, int tid, int scope, int iotype, int create)
{
	unsigned h = ((unsigned)(scope ? tid : pid) * 2654435761u + (unsigned)iotype) % IOP_SLOTS, i, n;
	struct iop_slot *free_ = NULL;

	for (n = 0; n < IOP_SLOTS; n++) {
		struct iop_slot *e;

		i = (h + n) % IOP_SLOTS; e = &iop_tab[i];
		if (e->pid == 0) { if (free_ == NULL) free_ = e; break; }
		if (e->pid == pid && e->scope == scope && e->iotype == iotype && (scope == 0 || e->tid == tid)) return (e);
	}
	if (!create) return (NULL);
	if (free_ == NULL) free_ = &iop_tab[h];		/* full: the oldest neighbour is overwritten */
	free_->pid = pid; free_->tid = tid; free_->scope = scope; free_->iotype = iotype; free_->policy = 0;
	return (free_);
}

/* what a get of a scope that nobody set answers: the process materializes dataless files by default (IOPOL_MATERIALIZE_DATALESS_FILES_ON, measured on macOS 26.7), everything else 0 */
static int
iop_get(int pid, int tid, int scope, int iotype)
{
	struct iop_slot *e;
	int v;

	mtx_lock(&iop_mtx);
	e = iop_find(pid, tid, scope, iotype, 0);
	v = e != NULL ? e->policy : 0;
	mtx_unlock(&iop_mtx);
	return (v == 0 && scope == 0 && iotype == 3 ? 2 : v);
}

int
darwin_iopolicy_thread(struct thread *td, int iotype)
{
	return (iop_get(td->td_proc->p_pid, td->td_tid, 1, iotype));
}

int
darwin_iopolicy_process(struct thread *td, int iotype)
{
	return (iop_get(td->td_proc->p_pid, 0, 0, iotype));
}

void
darwin_iopolicy_set(struct thread *td, int scope, int iotype, int policy)
{
	mtx_lock(&iop_mtx);
	iop_find(td->td_proc->p_pid, td->td_tid, scope, iotype, 1)->policy = policy;
	mtx_unlock(&iop_mtx);
}

/* XNU keeps the process's materialization policy across fork and exec */
void
darwin_iopolicy_fork(struct proc *parent, struct proc *child)
{
	struct iop_slot *e;

	mtx_lock(&iop_mtx);
	e = iop_find(parent->p_pid, 0, 0, 3, 0);
	if (e != NULL)
		iop_find(child->p_pid, 0, 0, 3, 1)->policy = e->policy;
	mtx_unlock(&iop_mtx);
}

/* a pid that is used again must not get the old process's policy (the slot stays in the probe chain) */
void
darwin_iopolicy_exit(struct proc *p)
{
	u_int i;

	mtx_lock(&iop_mtx);
	for (i = 0; i < IOP_SLOTS; i++)
		if (iop_tab[i].pid == p->p_pid)
			iop_tab[i].policy = 0;
	mtx_unlock(&iop_mtx);
}

static int
darwin_iopolicysys(struct thread *td, struct darwin_args *uap)
{
	struct { int scope; int iotype; int policy; } p;
	int error, scope;

	td->td_retval[0] = 0;
	if ((error = copyin((void *)uap->a[1], &p, sizeof(p))) != 0) return (error);
	if (darwin_debug >= 1) printf("darwinator: %s[%d] tid %d: iopolicysys(cmd %ld, scope %d, iotype %d, policy %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, (long)uap->a[0], p.scope, p.iotype, p.policy);
	scope = p.scope == 1 ? 1 : 0;
	if ((int)uap->a[0] == 2) {		/* IOPOL_CMD_SET */
		darwin_iopolicy_set(td, scope, p.iotype, p.policy);
		return (0);
	}
	if ((int)uap->a[0] != 1) return (0);
	p.policy = scope == 1 ? darwin_iopolicy_thread(td, p.iotype) : darwin_iopolicy_process(td, p.iotype);	/* IOPOL_CMD_GET */
	return (copyout(&p, (void *)uap->a[1], sizeof(p)));
}

/* __pthread_canceled(action): action 0 asks whether the thread was cancelled (0 if it was, EINVAL if not: pthread_cancel is not implemented, so never); 1 and 2 only change the state.  libc calls it when a
 * cancellation point (sleep, nanosleep, ...) was interrupted: "0" for everything made every interrupted sleep end the thread (exit 0). */
static int
darwin_pthread_canceled(struct thread *td, struct darwin_args *uap)
{
	td->td_retval[0] = 0;
	return ((int)uap->a[0] == 0 ? EINVAL : 0);
}

int darwin_csops(struct thread *td, struct darwin_args *uap);

static int
darwin_ok(struct thread *td, struct darwin_args *uap __unused)
{
	td->td_retval[0] = 0;
	return (0);
}

/* kdebug_trace / kdebug_trace64 (code, arg1 .. arg4): nothing is recorded, but with kern.darwinator.debug >= 4 the codes of QuartzCore's display link (0x31ca....: the signposts of DisplayLink::callback and dispatch_items)
 * are printed, because they are the only view into a closed library on this system */
static int
darwin_kdebug_trace(struct thread *td, struct darwin_args *uap)
{
	if (darwin_debug >= 4)
		printf("darwinator: %s[%d]: kdebug_trace %#jx %#jx %#jx %#jx %#jx\n", td->td_proc->p_comm, td->td_proc->p_pid, (uintmax_t)uap->a[0], (uintmax_t)uap->a[1], (uintmax_t)uap->a[2], (uintmax_t)uap->a[3], (uintmax_t)uap->a[4]);
	td->td_retval[0] = 0;
	return (0);
}

/*
 * utimes and futimes: Darwin's struct timeval has a 32 bit tv_usec followed by 4 bytes of padding that hold anything; read as FreeBSD's 64 bit one it was EINVAL
 * ("touch", "gzip: couldn't futimens").
 */
static int
darwin_timevals(const void *u, struct timeval *tv)
{
	struct { int64_t sec; int32_t usec; int32_t pad; } d[2];
	int error = copyin(u, d, sizeof(d));

	if (error != 0)
		return (error);
	tv[0].tv_sec = (time_t)d[0].sec; tv[0].tv_usec = d[0].usec;
	tv[1].tv_sec = (time_t)d[1].sec; tv[1].tv_usec = d[1].usec;
	return (0);
}

static int
darwin_utimes(struct thread *td, struct darwin_args *uap)		/* (path, times) */
{
	struct timeval tv[2];
	int error;

	if ((const void *)uap->a[1] != NULL && (error = darwin_timevals((const void *)uap->a[1], tv)) != 0)
		return (error);
	return (kern_utimesat(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, (const void *)uap->a[1] != NULL ? tv : NULL, UIO_SYSSPACE));
}

static int
darwin_futimes(struct thread *td, struct darwin_args *uap)		/* (fd, times) */
{
	struct timeval tv[2];
	int error;

	if ((const void *)uap->a[1] != NULL && (error = darwin_timevals((const void *)uap->a[1], tv)) != 0)
		return (error);
	return (kern_futimes(td, (int)uap->a[0], (const void *)uap->a[1] != NULL ? tv : NULL, UIO_SYSSPACE));
}

static int
darwin_enotsup(struct thread *td __unused, struct darwin_args *uap __unused)
{
	return (ENOTSUP);
}

static int
darwin_esrch(struct thread *td __unused, struct darwin_args *uap __unused)
{
	return (ESRCH);
}

/*
 * ptrace (XNU: bsd/kern/mach_process.c).  The request numbers of PT_TRACE_ME, CONTINUE, KILL, STEP, ATTACH and DETACH are FreeBSD's, so are the stops that wait4 reports
 * and the errors for a process that is not traced.  PT_DENY_ATTACH: nobody may attach any more (XNU: EBUSY and SIGSEGV for the one who tries; of a traced process: exit
 * with ENOTSUP).  PT_SIGEXC, PT_ATTACHEXC and PT_THUPDATE (signals as Mach exceptions: debugserver, lldb) are ENOTSUP: FreeBSD has no hook for it.
 */
static int
darwin_ptrace(struct thread *td, struct darwin_args *uap)
{
	int req = (int)uap->a[0], data = (int)uap->a[3], arg, error;
	pid_t pid = (pid_t)uap->a[1];
	struct proc *p;
	bool denied;

	switch (req) {
	case 31:				/* PT_DENY_ATTACH */
		if ((td->td_proc->p_flag & P_TRACED) != 0)
			exit1(td, ENOTSUP, 0);
		arg = PROC_TRACE_CTL_DISABLE;
		(void)kern_procctl(td, P_PID, td->td_proc->p_pid, PROC_TRACE_CTL, &arg);
		return (0);
	case PT_TRACE_ME:
		return (kern_ptrace(td, PT_TRACE_ME, 0, NULL, 0));
	case 12: case 13: case 14:		/* PT_SIGEXC, PT_THUPDATE, PT_ATTACHEXC */
		return (ENOTSUP);
	}
	if (pid < 2)
		return (EPERM);
	if (req == PT_ATTACH) {
		if ((p = pfind(pid)) == NULL)
			return (ESRCH);
		denied = p != td->td_proc && (p->p_flag2 & P2_NOTRACE) != 0;
		PROC_UNLOCK(p);
		if (denied) {
			PROC_LOCK(td->td_proc);
			kern_psignal(td->td_proc, SIGSEGV);
			PROC_UNLOCK(td->td_proc);
			return (EBUSY);
		}
		return (kern_ptrace(td, PT_ATTACH, pid, NULL, 0));
	}
	if (req != PT_CONTINUE && req != PT_STEP && req != PT_DETACH && req != PT_KILL)
		return (EINVAL);
	if ((req == PT_CONTINUE || req == PT_STEP) && uap->a[2] != 1)		/* a new program counter is set with thread_set_state */
		return (ENOTSUP);
	if (req != PT_KILL && (data < 0 || data >= 32))
		return (EINVAL);
	error = kern_ptrace(td, req, pid, (void *)1, req == PT_KILL ? 0 : data);
	return (error);
}

static int
darwin_gethostuuid(struct thread *td, struct darwin_args *uap)	/* (uuid_t *uuid, const struct timespec *timeout): the 16 bytes of kern.hostuuid */
{
	unsigned char u[16];
	char s[40];
	size_t len = sizeof(s);
	int mib[2] = { CTL_KERN, KERN_HOSTUUID }, error, i, k = 0, hi = -1;

	memset(s, 0, sizeof(s));
	error = kernel_sysctl(td, mib, 2, s, &len, NULL, 0, &len, 0);
	memset(u, 0, sizeof(u));
	for (i = 0; error == 0 && s[i] != '\0' && k < 16; i++) {
		int c = s[i], v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;

		if (v < 0)
			continue;
		if (hi < 0) hi = v; else { u[k++] = (unsigned char)(hi << 4 | v); hi = -1; }
	}
	return (copyout(u, (void *)uap->a[0], sizeof(u)));
}

static int
darwin_pthread_chdir(struct thread *td, struct darwin_args *uap)	/* per thread on Darwin: here for the process */
{
	struct chdir_args ca = { .path = (char *)uap->a[0] };

	return (sys_chdir(td, &ca));
}

static int
darwin_pthread_fchdir(struct thread *td, struct darwin_args *uap)
{
	struct fchdir_args fa = { .fd = (int)uap->a[0] };

	return (sys_fchdir(td, &fa));
}

/* ---- sendmsg / recvmsg with control data: the header of a control message is the same, but Darwin aligns the data and the next message to 4 bytes
 * (__DARWIN_ALIGN32: the data is at 12) and FreeBSD to 8 (the data is at 16).  Passed through as they were, a Mac program could not send or receive a descriptor
 * (SCM_RIGHTS): the dns_sd client does so for every operation on a shared connection, and so does getaddrinfo. ---- */

#define DARWIN_CMSG_HDR		((int)sizeof(struct cmsghdr))		/* 12 */
#define DARWIN_CMSG_ALIGN(n)	(((n) + 3) & ~3)
#define DARWIN_CMSG_MAX		512					/* all the control data of one message: descriptors, credentials, addresses */

/* the family byte of the address in a message header: AF_INET6 is 30 on Darwin, 28 here (RTADVSocket.c of configd sends its router solicitations with sendmsg) */
static bool
darwin_msg_name_is_inet6(const struct msghdr *msg)
{
	uint8_t fam;

	return (msg->msg_name != NULL && msg->msg_namelen >= 2 && copyin((const char *)msg->msg_name + 1, &fam, 1) == 0 && fam == DARWIN_AF_INET6);
}

/* after a receive: the address the kernel wrote gets Darwin's family */
static void
darwin_msg_name_out(const struct msghdr *umsg)
{
	struct msghdr msg;
	uint8_t fam;

	if (copyin(umsg, &msg, sizeof(msg)) != 0 || msg.msg_name == NULL || msg.msg_namelen < 2)
		return;
	if (copyin((char *)msg.msg_name + 1, &fam, 1) == 0 && fam == AF_INET6) {
		fam = DARWIN_AF_INET6;
		(void)copyout(&fam, (char *)msg.msg_name + 1, 1);
	}
}

/* one message: MSG is the kernel's copy of the header, its pointers are the process's */
static int
darwin_send_one(struct thread *td, int fd, struct msghdr msg, int flags)
{
	struct iovec *iov;
	struct sockaddr *to = NULL;
	struct mbuf *control;
	uint8_t in[DARWIN_CMSG_MAX], *out;
	int error, off, used = 0;

	if (msg.msg_control == NULL || msg.msg_controllen == 0) {
		msg.msg_control = NULL;
		msg.msg_controllen = 0;
	}
	if (msg.msg_controllen != 0 && (msg.msg_controllen > sizeof(in) || msg.msg_controllen < DARWIN_CMSG_HDR))
		return (EINVAL);
	if (msg.msg_controllen != 0 && (error = copyin(msg.msg_control, in, msg.msg_controllen)) != 0)
		return (error);
	control = m_get2(MCLBYTES, M_WAITOK, MT_CONTROL, 0);
	out = mtod(control, uint8_t *);
	memset(out, 0, MCLBYTES);
	for (off = 0; off + DARWIN_CMSG_HDR <= (int)msg.msg_controllen;) {
		struct cmsghdr h, *f;
		int len;

		memcpy(&h, in + off, sizeof(h));
		if (h.cmsg_len < DARWIN_CMSG_HDR || h.cmsg_len > msg.msg_controllen - off) {
			m_freem(control);
			return (EINVAL);
		}
		len = (int)h.cmsg_len - DARWIN_CMSG_HDR;
		if (used + (int)CMSG_SPACE(len) > MCLBYTES) {
			m_freem(control);
			return (EINVAL);
		}
		f = (struct cmsghdr *)(out + used);
		f->cmsg_len = CMSG_LEN(len);
		f->cmsg_level = h.cmsg_level;
		f->cmsg_type = h.cmsg_level == 0 ? darwin_ipopt_to_bsd(h.cmsg_type) : h.cmsg_type;
		memcpy(CMSG_DATA(f), in + off + DARWIN_CMSG_HDR, len);
		used += CMSG_SPACE(len);
		off += DARWIN_CMSG_ALIGN(h.cmsg_len);
	}
	control->m_len = used;
	if ((error = copyiniov(msg.msg_iov, msg.msg_iovlen, &iov, EMSGSIZE)) != 0) {
		m_freem(control);
		return (error);
	}
	msg.msg_iov = iov;
	if (msg.msg_name != NULL) {
		if ((error = getsockaddr(&to, msg.msg_name, msg.msg_namelen)) != 0) {
			m_freem(control);
			free(iov, M_IOV);
			return (error);
		}
		if (to->sa_family == DARWIN_AF_INET6)
			to->sa_family = AF_INET6;
		msg.msg_name = to;
	}
	if (used == 0) {
		m_freem(control);
		control = NULL;
	}
	msg.msg_control = NULL;
	msg.msg_controllen = 0;
	error = kern_sendit(td, fd, &msg, flags, control, UIO_USERSPACE);	/* takes the mbuf */
	free(to, M_SONAME);
	free(iov, M_IOV);
	return (error);
}

static int
darwin_sendmsg(struct thread *td, struct darwin_args *uap)		/* (s, msghdr *, flags) */
{
	struct sendmsg_args sa = { .s = (int)uap->a[0], .msg = (struct msghdr *)uap->a[1], .flags = (int)uap->a[2] };
	struct msghdr msg;
	int error;

	if ((error = copyin((void *)uap->a[1], &msg, sizeof(msg))) != 0)
		return (error);
	if ((msg.msg_control == NULL || msg.msg_controllen == 0) && !darwin_msg_name_is_inet6(&msg))
		return (sys_sendmsg(td, &sa));
	return (darwin_send_one(td, (int)uap->a[0], msg, (int)uap->a[2]));
}

/* one message with room for control data: MSG is the kernel's copy of the header at UMSG, which is written back */
static int
darwin_recv_one(struct thread *td, int fd, struct msghdr msg, int flags, struct msghdr *umsg)
{
	struct iovec *iov, *uiov;
	struct mbuf *control = NULL, *m;
	uint8_t out[DARWIN_CMSG_MAX];
	int error, room, used = 0;

	room = MIN(msg.msg_controllen, sizeof(out));
	uiov = msg.msg_iov;
	if ((error = copyiniov(uiov, msg.msg_iovlen, &iov, EMSGSIZE)) != 0)
		return (error);
	msg.msg_iov = iov;
	msg.msg_flags = flags;
	error = kern_recvit(td, fd, &msg, UIO_USERSPACE, &control);
	free(iov, M_IOV);
	if (error != 0)
		goto out;
	memset(out, 0, sizeof(out));
	for (m = control; m != NULL; m = m->m_next) {
		struct cmsghdr *f = mtod(m, struct cmsghdr *), h;
		int left = m->m_len;

		while (left >= (int)sizeof(*f) && f->cmsg_len >= CMSG_LEN(0) && f->cmsg_len <= left) {
			int len = f->cmsg_len - CMSG_LEN(0);

			if (used + DARWIN_CMSG_HDR + len <= room) {
				h.cmsg_len = DARWIN_CMSG_HDR + len;
				h.cmsg_level = f->cmsg_level;
				h.cmsg_type = f->cmsg_level == 0 ? darwin_ipopt_from_bsd(f->cmsg_type) : f->cmsg_type;
				memcpy(out + used, &h, sizeof(h));
				memcpy(out + used + DARWIN_CMSG_HDR, CMSG_DATA(f), len);
				used = MIN(used + DARWIN_CMSG_ALIGN((int)h.cmsg_len), room);
			} else {		/* no room: the message is dropped, and the descriptors it brought are closed */
				msg.msg_flags |= MSG_CTRUNC;
				if (f->cmsg_level == SOL_SOCKET && f->cmsg_type == SCM_RIGHTS)
					for (int i = 0; i < len / (int)sizeof(int); i++)
						(void)kern_close(td, ((int *)CMSG_DATA(f))[i]);
			}
			left -= MIN(CMSG_SPACE(len), left);
			f = (struct cmsghdr *)((uint8_t *)f + CMSG_SPACE(len));
		}
	}
	msg.msg_iov = uiov;
	msg.msg_controllen = used;
	if (used != 0)
		error = copyout(out, msg.msg_control, used);
	if (error == 0)
		error = copyout(&msg, umsg, sizeof(msg));
	if (error == 0)
		darwin_msg_name_out(umsg);
out:
	m_freem(control);
	return (error);
}

static int
darwin_recvmsg(struct thread *td, struct darwin_args *uap)		/* (s, msghdr *, flags) */
{
	struct recvmsg_args ra = { .s = (int)uap->a[0], .msg = (struct msghdr *)uap->a[1], .flags = (int)uap->a[2] };
	struct msghdr msg;
	int error;

	if (nxnu_is_kev(td, (int)uap->a[0]) || nxnu_is_agent(td, (int)uap->a[0]) || nxnu_is_utun(td, (int)uap->a[0]))		/* a kernel event socket (net_xnu_kev.c) */
		return (nxnu_kev_recvmsg(td, (int)uap->a[0], (void *)uap->a[1]));

	if ((error = copyin((void *)uap->a[1], &msg, sizeof(msg))) != 0)
		return (error);
	if (msg.msg_control == NULL || msg.msg_controllen == 0) {
		if ((error = sys_recvmsg(td, &ra)) == 0)
			darwin_msg_name_out((const struct msghdr *)uap->a[1]);
		return (error);
	}
	return (darwin_recv_one(td, (int)uap->a[0], msg, (int)uap->a[2], (struct msghdr *)uap->a[1]));
}

/*
 * recvmsg_x (480) and sendmsg_x (481): many datagrams in one call (xnu bsd/kern/uipc_syscalls.c; Network.framework and QUIC use them).  struct msghdr_x is a msghdr
 * followed by msg_datalen.  The receive waits (if the socket blocks) for the first message only and takes what else is there; both answer the number of messages.
 */
struct darwin_msghdr_x {
	struct msghdr	m;
	size_t		datalen;
};
_Static_assert(sizeof(struct darwin_msghdr_x) == 56, "msghdr_x");

#define	DARWIN_MSGX_MAX		1024	/* UIO_MAXIOV */
#define	DARWIN_MSGX_RECV	100	/* kern.ipc.somaxrecvmsgx: a longer list is cut to this */

static int
darwin_recvmsg_x(struct thread *td, struct darwin_args *uap)		/* (s, msghdr_x *, cnt, flags) */
{
	struct darwin_msghdr_x *umsg = (void *)uap->a[1], x;
	int fd = (int)uap->a[0], flags = (int)uap->a[3], error = 0;
	u_int cnt = (u_int)uap->a[2], n;

	if ((flags & ~(MSG_DONTWAIT | MSG_NBIO)) != 0 || cnt == 0 || cnt > DARWIN_MSGX_MAX)
		return (EINVAL);
	cnt = MIN(cnt, DARWIN_MSGX_RECV);
	for (n = 0; n < cnt; n++) {
		if ((error = copyin(&umsg[n], &x, sizeof(x))) != 0)
			break;
		if (x.m.msg_iovlen <= 0) {
			error = EMSGSIZE;
			break;
		}
		if (x.m.msg_control == NULL)
			x.m.msg_controllen = 0;
		td->td_retval[0] = 0;
		error = darwin_recv_one(td, fd, x.m, (flags & MSG_NBIO) | (n > 0 || (flags & MSG_DONTWAIT) ? MSG_DONTWAIT : 0), &umsg[n].m);
		if (error != 0)
			break;
		x.datalen = (size_t)td->td_retval[0];
		if ((error = copyin(&umsg[n].m, &x.m, sizeof(x.m))) != 0)
			break;
		x.m.msg_flags &= x.m.msg_control != NULL ? MSG_CTRUNC : 0;	/* a Mac says nothing else here (not MSG_TRUNC) */
		if ((error = copyout(&x, &umsg[n], sizeof(x))) != 0)
			break;
	}
	if (error != 0 && n == 0)
		return (error);
	td->td_retval[0] = n;
	return (0);
}

static int
darwin_sendmsg_x(struct thread *td, struct darwin_args *uap)		/* (s, msghdr_x *, cnt, flags) */
{
	const struct darwin_msghdr_x *umsg = (const void *)uap->a[1];
	struct darwin_msghdr_x x;
	int fd = (int)uap->a[0], flags = (int)uap->a[3], error = 0;
	u_int cnt = (u_int)uap->a[2], n;

	if (cnt > DARWIN_MSGX_MAX)
		return (EINVAL);
	for (n = 0; n < cnt; n++) {
		if ((error = copyin(&umsg[n], &x, sizeof(x))) != 0)
			break;
		if ((error = darwin_send_one(td, fd, x.m, flags)) != 0)
			break;
	}
	if (error != 0 && !(n > 0 && (error == ERESTART || error == EINTR || error == EWOULDBLOCK || error == ENOBUFS || error == EMSGSIZE)))
		return (error);
	td->td_retval[0] = n;
	return (0);
}

static const struct {
	int		num, nargs;
	sy_call_t	*fn;
	const char	*name;
} darwin_compat[] = {
#define	E(num, nargs, fn, name)	{ (num), (nargs), (sy_call_t *)(fn), (name) }
	E(27,  3, darwin_recvmsg,	"recvmsg"),
	E(28,  3, darwin_sendmsg,	"sendmsg"),
	E(401, 3, darwin_recvmsg,	"recvmsg_nocancel"),
	E(402, 3, darwin_sendmsg,	"sendmsg_nocancel"),
	E(480, 4, darwin_recvmsg_x,	"recvmsg_x"),
	E(481, 4, darwin_sendmsg_x,	"sendmsg_x"),
	/* the same calls as FreeBSD's */
	E(49,  2, sys_getlogin,		"getlogin"),
	E(50,  1, sys_setlogin,		"setlogin"),
	E(56,  1, sys_revoke,		"revoke"),
	E(61,  1, sys_chroot,		"chroot"),
	E(66,  0, sys_vfork,		"vfork"),
	E(78,  3, sys_mincore,		"mincore"),
	E(80,  2, sys_setgroups,	"setgroups"),
	E(122, 2, sys_settimeofday,	"settimeofday"),
	E(138, 2, darwin_utimes,		"utimes"),
	E(139, 2, darwin_futimes,		"futimes"),
	E(140, 2, sys_adjtime,		"adjtime"),
	E(187, 1, sys_fdatasync,	"fdatasync"),
	E(191, 2, sys_pathconf,		"pathconf"),
	E(192, 2, sys_fpathconf,	"fpathconf"),
	E(250, 3, sys_minherit,		"minherit"),
	E(324, 1, sys_mlockall,		"mlockall"),
	E(325, 0, sys_munlockall,	"munlockall"),
	E(364, 3, sys_lchown,		"lchown"),
	E(540, 4, sys_preadv,		"preadv"),
	E(541, 4, darwin_sys_pwritev,		"pwritev"),
	E(542, 4, sys_preadv,		"preadv_nocancel"),
	E(543, 4, darwin_sys_pwritev,		"pwritev_nocancel"),
	E(255, 3, sys_semget,		"semget"),
	E(256, 3, sys_semop,		"semop"),
	E(259, 2, sys_msgget,		"msgget"),
	E(260, 4, sys_msgsnd,		"msgsnd"),
	E(261, 5, sys_msgrcv,		"msgrcv"),
	E(262, 3, sys_shmat,		"shmat"),
	E(264, 1, sys_shmdt,		"shmdt"),
	E(265, 3, sys_shmget,		"shmget"),
	E(267, 1, sys_shm_unlink,	"shm_unlink"),
	/* with a translation */
	E(188, 2, darwin_stat,		"stat"),
	E(189, 2, darwin_fstat,		"fstat"),
	E(190, 2, darwin_lstat,		"lstat"),
	E(469, 4, darwin_fstatat,	"fstatat"),
	E(279, 4, darwin_stat_extended,	"stat_extended"),
	E(280, 4, darwin_lstat_extended, "lstat_extended"),
	E(281, 4, darwin_fstat_extended, "fstat_extended"),
	E(341, 4, darwin_stat64_extended, "stat64_extended"),
	E(342, 4, darwin_lstat64_extended, "lstat64_extended"),
	E(343, 4, darwin_fstat64_extended, "fstat64_extended"),
	E(277, 6, darwin_open_extended,	"open_extended"),
	E(278, 2, darwin_umask_extended, "umask_extended"),
	E(282, 5, darwin_chmod_extended, "chmod_extended"),
	E(283, 5, darwin_fchmod_extended, "fchmod_extended"),
	E(291, 5, darwin_mkfifo_extended, "mkfifo_extended"),
	E(292, 5, darwin_mkdir_extended, "mkdir_extended"),
	E(553, 3, darwin_mkfifoat,	"mkfifoat"),
	E(554, 4, darwin_mknodat,	"mknodat"),
	E(196, 4, darwin_getdirentries,	"getdirentries"),
	E(330, 2, darwin_sigwait,	"__sigwait"),
	E(173, 4, darwin_waitid,	"waitid"),
	E(416, 4, darwin_waitid,	"waitid_nocancel"),
	E(394, 6, darwin_pselect,	"pselect"),
	E(395, 6, darwin_pselect,	"pselect_nocancel"),
	E(422, 2, darwin_sigwait,	"__sigwait_nocancel"),
	E(337, 6, darwin_sendfile,	"sendfile"),
	E(266, 3, darwin_shm_open,	"shm_open"),
	E(254, 4, darwin_semctl,	"semctl"),
	E(263, 3, darwin_shmctl,	"shmctl"),
	E(258, 3, darwin_msgctl,	"msgctl"),
	E(441, 5, darwin_guarded_open,	"guarded_open_np"),
	E(442, 2, darwin_guarded_close,	"guarded_close_np"),
	E(443, 2, darwin_guarded_kqueue, "guarded_kqueue_np"),
	E(444, 5, darwin_ok,		"change_fdguard_np"),
	E(485, 4, darwin_guarded_write,	"guarded_write_np"),
	E(486, 5, darwin_guarded_pwrite, "guarded_pwrite_np"),
	E(487, 4, darwin_guarded_writev, "guarded_writev_np"),
	E(26,  4, darwin_ptrace,	"ptrace"),
	E(418, 4, sys_msgsnd,		"msgsnd_nocancel"),
	E(419, 5, sys_msgrcv,		"msgrcv_nocancel"),
	E(312, 3, darwin_ok,		"psynch_cvclrprepost"),
	E(142, 2, darwin_gethostuuid,	"gethostuuid"),
	E(348, 1, darwin_pthread_chdir,	"__pthread_chdir"),
	E(349, 1, darwin_pthread_fchdir, "__pthread_fchdir"),
	/* hints that change nothing here */
	E(170, 5, darwin_csops,	"csops_audittoken"),
	E(177, 4, darwin_ok,		"kdebug_typefilter"),
	E(178, 4, darwin_ok,		"kdebug_trace_string"),
	E(179, 6, darwin_kdebug_trace,	"kdebug_trace64"),
	E(180, 6, darwin_kdebug_trace,	"kdebug_trace"),
	E(296, 1, darwin_ok,		"vm_pressure_monitor"),
	E(322, 3, darwin_iopolicysys,	"iopolicysys"),
	E(323, 4, darwin_ok,		"process_policy"),
	E(331, 1, darwin_ok,		"__disable_threadsignal"),
	E(332, 1, darwin_ok,		"__pthread_markcancel"),
	E(333, 1, darwin_pthread_canceled,	"__pthread_canceled"),
	E(446, 4, darwin_ok,		"proc_rlimit_control"),
	E(478, 3, darwin_ok,		"bsdthread_ctl"),
	E(482, 0, darwin_ok,		"thread_selfusage"),
	E(186, 3, darwin_enotsup,	"thread_selfcounts"),
	E(286, 2, darwin_esrch,		"gettid"),
	E(38,  3, darwin_enotsup,	"crossarch_trap"),
	E(483, 3, darwin_csrctl,	"csrctl"),
	E(381, 3, darwin_mac_syscall,	"__mac_syscall"),
	/* what APFS and HFS+ have and this system has not: ENOTSUP, the answer that programs check for (the other calls of APFS: syscalls_apfs.c) */
	E(205, 2, darwin_enotsup,	"undelete"),
	E(222, 7, darwin_enotsup,	"getdirentriesattr"),
	E(226, 1, darwin_enotsup,	"delete"),
	E(242, 4, darwin_fsctl,	"fsctl"),
	E(245, 4, darwin_enotsup,	"ffsctl"),
	E(549, 4, darwin_enotsup,	"graftdmg"),
	E(555, 2, darwin_enotsup,	"ungraftdmg"),
#undef E
};

void
darwin_compat_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_compat); i++) {
		int n = darwin_compat[i].num;

		if (darwin_sysent[n].sy_call != NULL)
			continue;
		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_compat[i].nargs, .sy_call = darwin_compat[i].fn,
		    .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_compat[i].name;
	}
}
