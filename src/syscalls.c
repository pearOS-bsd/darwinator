/*
 * The BSD class of the Darwin system calls.  The numbers are the ones of xnu's syscalls.master.  A call whose
 * arguments and results are the same as FreeBSD's goes straight to FreeBSD's implementation (PASS); a call whose
 * flags or structures differ has a function here that translates them (open, mmap, stat64, getentropy); errno
 * numbers are translated on the way out (darwin_set_syscall_retval).  What is not in the table fails with ENOSYS.
 *
 * All the functions take the six or eight argument registers as they are (td->td_sa.args).
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/unistd.h>
#include <sys/mman.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/uio.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "sandbox.h"
#include "net_xnu.h"
#include "darwin_abi.h"

/* ---- errno ---- */

int
darwin_errno(int e)
{
	switch (e) {
	case EIDRM:		return (DARWIN_EIDRM);
	case ENOMSG:		return (DARWIN_ENOMSG);
	case ECANCELED:		return (DARWIN_ECANCELED);
	case EILSEQ:		return (DARWIN_EILSEQ);
	case ENOATTR:		return (DARWIN_ENOATTR);
	case EBADMSG:		return (DARWIN_EBADMSG);
	case EMULTIHOP:		return (DARWIN_EMULTIHOP);
	case ENOLINK:		return (DARWIN_ENOLINK);
	case EPROTO:		return (DARWIN_EPROTO);
	case ENOTRECOVERABLE:	return (DARWIN_ENOTRECOVERABLE);
	case EOWNERDEAD:	return (DARWIN_EOWNERDEAD);
	case EDOOFUS:		return (EINVAL);	/* no counterpart on Darwin */
	case ENOTCAPABLE:
	case ECAPMODE:		return (EPERM);
	case EINTEGRITY:	return (EIO);
	default:
		if (e >= DARWIN_ERRNO_RAW)	/* a Darwin errno that has no FreeBSD counterpart (EBADEXEC 85), handed over as DARWIN_ERRNO_RAW + number */
			return (e - DARWIN_ERRNO_RAW);
		return (e);		/* the same number (up to 79, EAUTH, ENEEDAUTH, EOVERFLOW), or not an errno (ERESTART, EJUSTRETURN) */
	}
}

/* ---- open ---- */

int
darwin_oflags(int d)
{
	int f = d & DARWIN_O_ACCMODE;

#define	MAPFLAG(dflag, fflag)	do { if (d & (dflag)) f |= (fflag); } while (0)
	MAPFLAG(DARWIN_O_NONBLOCK, O_NONBLOCK);
	MAPFLAG(DARWIN_O_APPEND, O_APPEND);
	MAPFLAG(DARWIN_O_SHLOCK, O_SHLOCK);
	MAPFLAG(DARWIN_O_EXLOCK, O_EXLOCK);
	MAPFLAG(DARWIN_O_ASYNC, O_ASYNC);
	MAPFLAG(DARWIN_O_SYNC, O_FSYNC);
	MAPFLAG(DARWIN_O_NOFOLLOW, O_NOFOLLOW);
	MAPFLAG(DARWIN_O_CREAT, O_CREAT);
	MAPFLAG(DARWIN_O_TRUNC, O_TRUNC);
	MAPFLAG(DARWIN_O_EXCL, O_EXCL);
	MAPFLAG(DARWIN_O_NOCTTY, O_NOCTTY);
	MAPFLAG(DARWIN_O_DIRECTORY, O_DIRECTORY);
	MAPFLAG(DARWIN_O_DSYNC, O_DSYNC);
	MAPFLAG(DARWIN_O_CLOEXEC, O_CLOEXEC);
#undef MAPFLAG
	return (f);
}

/* Darwin's O_SYMLINK opens a symbolic link itself (Foundation looks at each item of a path this way, with O_EVTONLY); any other file opens as without the flag.
 * FreeBSD has such a descriptor as O_PATH | O_NOFOLLOW, which reads no data: it is used only when the last component is a link. */
static int
qtn_kopen(struct thread *td, int dirfd, const char *path, int dflags, int mode)
{
	int flags = darwin_oflags(dflags), error;

	if ((dflags & DARWIN_O_SYMLINK) == 0)
		return (kern_openat(td, dirfd, path, UIO_USERSPACE, flags, mode));
	error = kern_openat(td, dirfd, path, UIO_USERSPACE, flags | O_NOFOLLOW, mode);
	if (error == EMLINK)
		error = kern_openat(td, dirfd, path, UIO_USERSPACE, O_PATH | O_NOFOLLOW | (flags & O_CLOEXEC), 0);
	return (error);
}

/* A file system does not put a file that was just made or renamed into the name cache, and vn_fullpath of a file needs that (a directory it can walk): F_GETPATH and the
 * paths of proc_info failed with ENOENT for a new file, where XNU's vnode always knows its name.  One look up puts it there. */
void
darwin_name_prime(struct thread *td, int dirfd, const char *upath)
{
	struct stat sb;

	(void)kern_statat(td, AT_SYMLINK_NOFOLLOW, dirfd, upath, UIO_USERSPACE, &sb);
}

/* openat with Darwin's flags; what a quarantined process creates is marked */
int
darwin_kopen(struct thread *td, int dirfd, const char *path, int dflags, int mode)
{
	bool fresh = (dflags & 0x200 /* Darwin O_CREAT */) != 0 && darwin_qtn_new(td, dirfd, path);
	int error = qtn_kopen(td, dirfd, path, dflags, mode);

	if (error == 0 && (dflags & 0x200 /* Darwin O_CREAT */) != 0) {
		register_t fd = td->td_retval[0];

		darwin_name_prime(td, dirfd, path);
		td->td_retval[0] = fd;
	}
	if (error == 0 && fresh)
		darwin_qtn_created(td, AT_FDCWD, NULL, (int)td->td_retval[0]);
	return (error);
}

static int
darwin_open(struct thread *td, struct darwin_args *uap)
{
	char path[32] = "";

	/* /dev/fsevents (coreservicesd's file watch): a descriptor that takes the FSEVENTS_CLONE ioctl (see darwin_ioctl); /dev/null is its body */
	if (copyinstr((const char *)uap->a[0], path, sizeof(path), NULL) == 0 && strcmp(path, "/dev/fsevents") == 0) {
		int error = kern_openat(td, AT_FDCWD, "/dev/null", UIO_SYSSPACE, O_RDWR, 0);

		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: /dev/fsevents opened: error %d fd %ld\n", td->td_proc->p_comm, td->td_proc->p_pid, error, (long)td->td_retval[0]);
		return (error);
	}
	/* /dev/ptmx: the cloning pty master of Darwin (openpty, forkpty, posix_openpt); FreeBSD makes it with posix_openpt(2).  The slave name and the grant and unlock requests are answered in darwin_ioctl */
	if (strcmp(path, "/dev/ptmx") == 0) {
		struct posix_openpt_args pa;
		int error;

		pa.flags = darwin_oflags((int)uap->a[1]) & (O_RDWR | O_NOCTTY | O_CLOEXEC);
		error = sys_posix_openpt(td, &pa);

		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: /dev/ptmx opened: error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, error);
		return (error);
	}
	int error = darwin_kopen(td, AT_FDCWD, (const char *)uap->a[0], (int)uap->a[1], (int)uap->a[2]);

	if (error == 0 && strncmp(path, "/dev/bpf", 8) == 0)	/* the records it reads have XNU's header (net_xnu_bpf.c) */
		nxnu_bpf_attach(td, td->td_retval[0]);
	return (error);
}

/* ---- mmap ---- */

static int
darwin_mmap(struct thread *td, struct darwin_args *uap)
{
	struct mmap_args ma;
	int d = (int)uap->a[3], f = 0;

	if (d & DARWIN_MAP_SHARED)	f |= MAP_SHARED;
	if (d & DARWIN_MAP_PRIVATE)	f |= MAP_PRIVATE;
	if (d & DARWIN_MAP_FIXED)	f |= MAP_FIXED;
	if (d & DARWIN_MAP_HASSEMAPHORE) f |= MAP_HASSEMAPHORE;
	if (d & DARWIN_MAP_ANON)	f |= MAP_ANON;
	ma.addr = (void *)uap->a[0];
	ma.len = (size_t)uap->a[1];
	ma.prot = (int)uap->a[2];
	ma.flags = f;
	ma.fd = (int)uap->a[4];
	ma.pos = (off_t)uap->a[5];
	if (d & DARWIN_MAP_ANON) { ma.fd = -1; ma.pos = 0; }	/* the fd of an anonymous mapping is the VM tag (VM_MAKE_TAG << 24) on a Mac; FreeBSD refuses an fd */
	return (sys_mmap(td, &ma));
}

/* ---- stat64, fstat64, lstat64 ---- */

int
darwin_stat_out(struct thread *td, const struct stat *sb, void *ubuf)
{
	struct darwin_stat64 d;

	memset(&d, 0, sizeof(d));
	d.st_dev = darwin_from_dev(sb->st_dev);
	d.st_mode = sb->st_mode;
	d.st_nlink = sb->st_nlink > 0xffff ? 0xffff : (uint16_t)sb->st_nlink;
	d.st_ino = darwin_file_id(sb);
	d.st_uid = sb->st_uid;
	d.st_gid = sb->st_gid;
	d.st_rdev = S_ISCHR(sb->st_mode) || S_ISBLK(sb->st_mode) ? darwin_from_dev(sb->st_rdev) : 0;	/* 0 for what is not a device (FreeBSD: NODEV) */
	d.st_atimespec.tv_sec = sb->st_atim.tv_sec;	d.st_atimespec.tv_nsec = sb->st_atim.tv_nsec;
	d.st_mtimespec.tv_sec = sb->st_mtim.tv_sec;	d.st_mtimespec.tv_nsec = sb->st_mtim.tv_nsec;
	d.st_ctimespec.tv_sec = sb->st_ctim.tv_sec;	d.st_ctimespec.tv_nsec = sb->st_ctim.tv_nsec;
	d.st_birthtimespec.tv_sec = sb->st_birthtim.tv_sec; d.st_birthtimespec.tv_nsec = sb->st_birthtim.tv_nsec;
	d.st_size = sb->st_size;
	d.st_blocks = sb->st_blocks + darwin_prealloc_blocks(sb->st_dev, sb->st_ino);
	d.st_blksize = sb->st_blksize;
	d.st_flags = sb->st_flags | darwin_nspace_flags(sb);
	d.st_gen = (uint32_t)sb->st_gen;
	return (copyout(&d, ubuf, sizeof(d)));
}

/* the volumes of the Mac under /System/Volumes have their own st_dev (Preboot 16777226, VM 16777229, Update 16777230, Update/mnt1 16777228): CarbonCore finds a volume by the device of a path */
static void
darwin_stat_dev_fix(const char *upath, void *ubuf)
{
	char path[MAXPATHLEN];
	int32_t dev = 0;

	if (copyinstr(upath, path, sizeof(path), NULL) != 0 || strncmp(path, "/System/Volumes/", 16) != 0)
		return;
	if (strncmp(path + 16, "Preboot", 7) == 0) dev = 16777226;
	else if (strncmp(path + 16, "VM", 2) == 0) dev = 16777229;
	else if (strncmp(path + 16, "Update/mnt1", 11) == 0) dev = 16777228;
	else if (strncmp(path + 16, "Update", 6) == 0) dev = 16777230;
	if (dev != 0)
		(void)copyout(&dev, ubuf, sizeof(dev));
}

static int
darwin_stat64(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_statat(td, 0, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &sb);

	if (error == 0)
		sb.st_flags |= darwin_rootless_flags(td, -1, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, false);
	if (error == 0 && (error = darwin_stat_out(td, &sb, (void *)uap->a[1])) == 0)
		darwin_stat_dev_fix((const char *)uap->a[0], (void *)uap->a[1]);
	return (error);
}

static int
darwin_lstat64(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_statat(td, AT_SYMLINK_NOFOLLOW, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &sb);

	if (error == 0)
		sb.st_flags |= darwin_rootless_flags(td, -1, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, true);
	if (error == 0 && (error = darwin_stat_out(td, &sb, (void *)uap->a[1])) == 0)
		darwin_stat_dev_fix((const char *)uap->a[0], (void *)uap->a[1]);
	return (error);
}

static int
darwin_fstat64(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_fstat(td, (int)uap->a[0], &sb);

	if (error == 0)
		sb.st_flags |= darwin_rootless_flags(td, (int)uap->a[0], 0, NULL, UIO_USERSPACE, false);
	return (error != 0 ? error : darwin_stat_out(td, &sb, (void *)uap->a[1]));
}

/* ---- getentropy(buf, size): 0 or an error, at most 256 bytes ---- */

static int
darwin_getentropy(struct thread *td, struct darwin_args *uap)
{
	struct getrandom_args ga;
	int error;

	if (uap->a[1] > 256)
		return (EIO);
	ga.buf = (void *)uap->a[0];
	ga.buflen = (size_t)uap->a[1];
	ga.flags = 0;
	error = sys_getrandom(td, &ga);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

/* Darwin's SEEK_HOLE is 3 and SEEK_DATA 4, FreeBSD's the other way round.  Passed on unchanged, a sparse-aware copy (copyfile: cp, install) took all
 * data for a hole and wrote a file of zeros. */
static int
darwin_lseek(struct thread *td, struct lseek_args *uap)
{
	struct lseek_args a = *uap;

	if (a.whence == 3 /* Darwin SEEK_HOLE */)
		a.whence = SEEK_HOLE;
	else if (a.whence == 4 /* Darwin SEEK_DATA */)
		a.whence = SEEK_DATA;
	return (sys_lseek(td, &a));
}

/* ---- the table ---- */

#define	ENTRY(num, nargs, fn, ev) \
	[num] = { .sy_narg = (nargs), .sy_call = (sy_call_t *)(fn), .sy_auevent = (ev), .sy_thrcnt = SY_THR_STATIC }
#define	NAME(num, s)	[num] = (s)

struct sysent darwin_sysent[DARWIN_NSYSCALLS] = {
	ENTRY(1,   1, sys_exit,		AUE_EXIT),
	ENTRY(3,   3, sys_read,		AUE_READ),
	ENTRY(4,   3, darwin_sys_write,	AUE_WRITE),
	ENTRY(5,   3, darwin_open,	AUE_OPEN_RWTC),
	ENTRY(6,   1, sys_close,	AUE_CLOSE),
	ENTRY(10,  1, sys_unlink,	AUE_UNLINK),
	ENTRY(12,  1, sys_chdir,	AUE_CHDIR),
	ENTRY(20,  0, sys_getpid,	AUE_GETPID),
	ENTRY(24,  0, sys_getuid,	AUE_GETUID),
	ENTRY(25,  0, sys_geteuid,	AUE_GETEUID),
	ENTRY(33,  2, sys_access,	AUE_ACCESS),
	ENTRY(37,  2, sys_kill,		AUE_KILL),
	ENTRY(39,  0, sys_getppid,	AUE_GETPPID),
	ENTRY(41,  1, sys_dup,		AUE_DUP),
	ENTRY(43,  0, sys_getegid,	AUE_GETEGID),
	ENTRY(47,  0, sys_getgid,	AUE_GETGID),
	ENTRY(60,  1, sys_umask,	AUE_UMASK),
	ENTRY(73,  2, sys_munmap,	AUE_MUNMAP),
	ENTRY(74,  3, sys_mprotect,	AUE_MPROTECT),
	ENTRY(90,  2, sys_dup2,		AUE_DUP2),
	ENTRY(95,  1, sys_fsync,	AUE_FSYNC),
	ENTRY(120, 3, sys_readv,	AUE_READV),
	ENTRY(121, 3, darwin_sys_writev,	AUE_WRITEV),
	ENTRY(136, 2, darwin_qtn_mkdir,	AUE_MKDIR),
	ENTRY(137, 1, sys_rmdir,	AUE_RMDIR),
	ENTRY(153, 4, sys_pread,	AUE_PREAD),
	ENTRY(154, 4, darwin_sys_pwrite,	AUE_PWRITE),
	ENTRY(197, 6, darwin_mmap,	AUE_MMAP),
	ENTRY(199, 3, darwin_lseek,	AUE_LSEEK),
	ENTRY(201, 2, darwin_sys_ftruncate,	AUE_FTRUNCATE),
	ENTRY(327, 0, sys_issetugid,	AUE_ISSETUGID),
	ENTRY(338, 2, darwin_stat64,	AUE_STAT),
	ENTRY(339, 2, darwin_fstat64,	AUE_FSTAT),
	ENTRY(340, 2, darwin_lstat64,	AUE_LSTAT),
	ENTRY(398, 3, darwin_open,	AUE_OPEN_RWTC),
	ENTRY(500, 2, darwin_getentropy, AUE_NULL),
};

const char *darwin_syscallnames[DARWIN_NSYSCALLS] = {
	NAME(1, "exit"), NAME(3, "read"), NAME(4, "write"), NAME(5, "open"), NAME(6, "close"), NAME(10, "unlink"),
	NAME(12, "chdir"), NAME(20, "getpid"), NAME(24, "getuid"), NAME(25, "geteuid"), NAME(33, "access"),
	NAME(37, "kill"), NAME(39, "getppid"), NAME(41, "dup"), NAME(43, "getegid"), NAME(47, "getgid"),
	NAME(60, "umask"), NAME(73, "munmap"), NAME(74, "mprotect"), NAME(90, "dup2"), NAME(95, "fsync"),
	NAME(116, "gettimeofday"), NAME(120, "readv"), NAME(121, "writev"), NAME(136, "mkdir"), NAME(137, "rmdir"),
	NAME(153, "pread"), NAME(154, "pwrite"), NAME(197, "mmap"), NAME(199, "lseek"), NAME(201, "ftruncate"),
	NAME(327, "issetugid"), NAME(338, "stat64"), NAME(339, "fstat64"), NAME(340, "lstat64"),
	NAME(398, "open_nocancel"), NAME(500, "getentropy"),
};

const int darwin_nsyscalls = DARWIN_NSYSCALLS;

/* what is not implemented fails with ENOSYS; with kern.darwinator.debug it is logged: the list of what a program needs */
static int
darwin_nosys(struct thread *td, struct nosys_args *uap)
{
	if (darwin_debug)
		printf("darwinator: %s[%d]: unimplemented system call %#x (%s)\n", td->td_proc->p_comm, td->td_proc->p_pid,
		    td->td_sa.original_code, td->td_sa.code < (u_int)DARWIN_NSYSCALLS && darwin_syscallnames[td->td_sa.code] != NULL ? darwin_syscallnames[td->td_sa.code] : "?");
	if (darwin_debug && td->td_sa.original_code == 0x2000226) {		/* os_fault_with_payload(namespace, code, payload, size, string, flags): who complains, and why */
		char str[120] = "";
		size_t done;

		(void)copyinstr((void *)td->td_sa.args[4], str, sizeof(str), &done);
		printf("darwinator: %s[%d]: os_fault_with_payload ns %ld code %#lx string \"%s\"\n", td->td_proc->p_comm, td->td_proc->p_pid,
		    (long)td->td_sa.args[0], (long)td->td_sa.args[1], str);
	}
	return (nosys(td, uap));
}

void
darwin_syscalls_init(void)
{
	int i;

	darwin_more_syscalls_init();		/* syscalls_more.c */
	darwin_machdep_syscalls_init();		/* the entries of the machdep class (per architecture) */
	for (i = 0; i < DARWIN_NSYSCALLS; i++) {
		if (darwin_sysent[i].sy_call == NULL) {
			darwin_sysent[i] = (struct sysent){ .sy_narg = 0, .sy_call = (sy_call_t *)darwin_nosys,
			    .sy_auevent = AUE_NULL, .sy_thrcnt = SY_THR_STATIC };
			darwin_syscallnames[i] = "#unimplemented";
		} else if (darwin_syscallnames[i] == NULL)
			darwin_syscallnames[i] = "#unnamed";
	}
	darwin_nspace_init();		/* then: it wraps what is in the table */
	darwin_sbx_gate_init();		/* last: a denied call goes to no other wrapper */
}
