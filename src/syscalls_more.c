/*
 * More of the BSD class of the Darwin system calls (the base ones are in syscalls.c).  Numbers are xnu's
 * syscalls.master.  Three kinds of entry:
 *   - the call means the same on FreeBSD (process, ids, links, locks, poll, select, ...): it goes to FreeBSD's
 *     implementation as it is (the argument registers are laid out like FreeBSD's argument structures);
 *   - the call takes flags, commands or a structure that differ (fcntl, ioctl for termios, getdirentries64,
 *     statfs64, sigprocmask, getrlimit/setrlimit, msync, sockets, sysctl): a function here translates them;
 *   - the *_nocancel variants that libSystem uses (read_nocancel ...) are the same calls under another number.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/time.h>
#include <sys/filedesc.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/resource.h>
#include <sys/resourcevar.h>
#include <sys/signalvar.h>
#include <sys/smp.h>
#include <sys/socket.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/capsicum.h>
#include <sys/dirent.h>
#include <sys/limits.h>
#include <sys/_termios.h>
#include <sys/ttycom.h>
#include <sys/tty.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <bsm/audit_kevents.h>
#include <ufs/ufs/quota.h>
#include <ufs/ufs/inode.h>
#include <ufs/ufs/extattr.h>
#include <ufs/ufs/ufsmount.h>
#include <ufs/ffs/fs.h>
#include <ufs/ffs/ffs_extern.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "darwin_fsevents.h"
#include "net_xnu.h"

/* ---- ioctl: the termios structure of Darwin has 64 bit flags; the rest goes to FreeBSD ---- */

static void
termios_to_darwin(const struct termios *t, struct darwin_termios *d)
{
	memset(d, 0, sizeof(*d));
	d->c_iflag = t->c_iflag;
	d->c_oflag = t->c_oflag;
	d->c_cflag = t->c_cflag;
	d->c_lflag = t->c_lflag;
	memcpy(d->c_cc, t->c_cc, sizeof(d->c_cc) < sizeof(t->c_cc) ? sizeof(d->c_cc) : sizeof(t->c_cc));
	d->c_ispeed = t->c_ispeed;
	d->c_ospeed = t->c_ospeed;
}

static void
termios_from_darwin(const struct darwin_termios *d, struct termios *t)
{
	memset(t, 0, sizeof(*t));
	t->c_iflag = (tcflag_t)d->c_iflag;
	t->c_oflag = (tcflag_t)d->c_oflag;
	t->c_cflag = (tcflag_t)d->c_cflag;
	t->c_lflag = (tcflag_t)d->c_lflag;
	memcpy(t->c_cc, d->c_cc, sizeof(t->c_cc) < sizeof(d->c_cc) ? sizeof(t->c_cc) : sizeof(d->c_cc));
	t->c_ispeed = (speed_t)d->c_ispeed;
	t->c_ospeed = (speed_t)d->c_ospeed;
}

static int
darwin_ioctl(struct thread *td, struct darwin_args *uap)
{
	u_long com = (u_long)uap->a[1] & 0xffffffff;
	int fd = (int)uap->a[0], error;
	struct darwin_termios dt;
	struct termios t;
	u_long fcom;

	if (darwin_debug >= 1 && (com & 0xffff00) == 0x187300)
		printf("darwinator: %s[%d]: ioctl %#lx on fd %d\n", td->td_proc->p_comm, td->td_proc->p_pid, com, fd);
	switch (com) {
	case DARWIN_FSEVENTS_CLONE: {		/* FSEVENTS_CLONE (/dev/fsevents): {event list, number of events, queue depth, int *fd}: a clone to read the events from (fsevents.c) */
		struct file *fp;
		cap_rights_t rights;
		bool is_fse;

		/* only the descriptor of /dev/fsevents (a /dev/null here: see darwin_open) takes it */
		if (getvnode(td, fd, cap_rights_init_one(&rights, CAP_IOCTL), &fp) != 0)
			return (ENOTTY);
		is_fse = fp->f_vnode->v_type == VCHR && fp->f_vnode->v_rdev != NULL && strcmp(devtoname(fp->f_vnode->v_rdev), "null") == 0;
		fdrop(fp, td);
		if (!is_fse)
			return (ENOTTY);
		return (darwin_fsevents_clone(td, (void *)uap->a[2]));
	}
	case DARWIN_TIOCPTYGRANT:		/* grantpt(3): devfs already gives the slave to the owner of the master */
	case DARWIN_TIOCPTYUNLK:		/* unlockpt(3): a FreeBSD slave is never locked */
		return (0);
	case DARWIN_TIOCPTYGNAME: {		/* ptsname(3): the slave's path, 128 bytes; FreeBSD names it /dev/pts/N */
		char name[128];
		int unit;

		if ((error = kern_ioctl(td, fd, TIOCGPTN, (caddr_t)&unit)) != 0)
			return (error);
		memset(name, 0, sizeof(name));
		snprintf(name, sizeof(name), "/dev/pts/%d", unit);
		return (copyout(name, (void *)uap->a[2], sizeof(name)));
	}
	case DARWIN_TIOCGETA:
		error = kern_ioctl(td, fd, TIOCGETA, (caddr_t)&t);
		if (error == 0) {
			termios_to_darwin(&t, &dt);
			error = copyout(&dt, (void *)uap->a[2], sizeof(dt));
		}
		return (error);
	case DARWIN_TIOCSETA:
	case DARWIN_TIOCSETAW:
	case DARWIN_TIOCSETAF:
		error = copyin((void *)uap->a[2], &dt, sizeof(dt));
		if (error != 0)
			return (error);
		termios_from_darwin(&dt, &t);
		fcom = com == DARWIN_TIOCSETA ? TIOCSETA : com == DARWIN_TIOCSETAW ? TIOCSETAW : TIOCSETAF;
		return (kern_ioctl(td, fd, fcom, (caddr_t)&t));
	default: {
		bool handled;

		/* the interface requests ('i') carry the size of XNU's structures: net_xnu_ioctl.c */
		error = nxnu_ioctl(td, fd, com, (void *)uap->a[2], &handled);
		if (handled)
			return (error);
		error = nxnu_bpf_ioctl(td, fd, com, (void *)uap->a[2], &handled);	/* /dev/bpf: net_xnu_bpf.c */
		if (handled)
			return (error);
		/* the other request numbers are built the same way on both systems (IOC_IN/OUT, size, group, number) */
		return (sys_ioctl(td, (struct ioctl_args *)uap));
	}
	}
}

/* ---- pipe: the two descriptors come back in rax and rdx ---- */

static int
darwin_pipe(struct thread *td, struct darwin_args *uap)
{
	int fds[2], error;

	error = kern_pipe(td, fds, 0, NULL, NULL);
	if (error == 0) {
		td->td_retval[0] = fds[0];
		td->td_retval[1] = fds[1];
	}
	return (error);
}

/* ---- getdirentries64(fd, buf, size, *position): Darwin's struct dirent (64 bit inode) ---- */

static int
darwin_getdirentries64(struct thread *td, struct darwin_args *uap)
{
	size_t size = (size_t)uap->a[2], got, off = 0, o = 0;
	char *kbuf, *dbuf;
	off_t base = 0;
	ssize_t resid = 0;
	dev_t memfs_dev;
	int error;

	if (size < sizeof(struct darwin_dirent_head) + 4)
		return (EINVAL);
	if (size > 65536)
		size = 65536;
	if (darwin_debug >= 1) {
		struct file *dfp;
		cap_rights_t drights;

		if (getvnode(td, (int)uap->a[0], cap_rights_init_one(&drights, CAP_FSTAT), &dfp) == 0) {
			char *fp2 = NULL, *free2 = NULL;
			struct vnode *dvp = dfp->f_vnode;

			vref(dvp);
			if (vn_fullpath(dvp, &fp2, &free2) == 0 && fp2 != NULL)
				printf("darwinator: %s[%d]: getdirentries64 %s\n", td->td_proc->p_comm, td->td_proc->p_pid, fp2);
			vrele(dvp);
			if (free2 != NULL) free(free2, M_TEMP);
			fdrop(dfp, td);
		}
	}
	kbuf = malloc(size, M_DARWIN, M_WAITOK);
	dbuf = malloc(size, M_DARWIN, M_WAITOK | M_ZERO);
	error = kern_getdirentries(td, (int)uap->a[0], kbuf, size, &base, &resid, UIO_SYSSPACE);
	if (error != 0)
		goto out;
	got = size - resid;
	{	/* the directory's file system: the ids of a tmpfs / nullfs directory's entries are the ones stat and getattrlist give (darwin_file_id), else TNode asks fsgetpath for the raw inode (2 = "/") */
		struct file *dfp2;
		cap_rights_t dr2;

		memfs_dev = NODEV;
		if (getvnode(td, (int)uap->a[0], cap_rights_init_one(&dr2, CAP_FSTAT), &dfp2) == 0) {
			struct stat dsb;

			if (kern_fstat(td, (int)uap->a[0], &dsb) == 0)
				memfs_dev = dsb.st_dev;
			fdrop(dfp2, td);
		}
	}
	while (off + offsetof(struct dirent, d_name) <= got) {
		struct dirent *de = (struct dirent *)(kbuf + off);
		struct darwin_dirent_head *dd = (struct darwin_dirent_head *)(dbuf + o);
		size_t namlen = de->d_namlen, reclen;

		if (de->d_reclen == 0)
			break;
		reclen = roundup2(DARWIN_DIRENT_NAME + namlen + 1, 4);
		if (o + reclen > size)
			break;
		if (memfs_dev != NODEV) {
			struct stat fk;

			memset(&fk, 0, sizeof(fk));
			fk.st_dev = memfs_dev;
			fk.st_ino = de->d_fileno;
			dd->d_ino = darwin_file_id(&fk);
		} else
			dd->d_ino = de->d_fileno;
		dd->d_seekoff = de->d_off;
		dd->d_reclen = reclen;
		dd->d_namlen = namlen;
		dd->d_type = de->d_type;
		memcpy(dbuf + o + DARWIN_DIRENT_NAME, de->d_name, namlen);
		dbuf[o + DARWIN_DIRENT_NAME + namlen] = 0;
		o += reclen;
		off += de->d_reclen;
	}
	error = copyout(dbuf, (void *)uap->a[1], o);
	if (error == 0 && uap->a[3] != 0)
		error = copyout(&base, (void *)uap->a[3], sizeof(base));
	if (error == 0)
		td->td_retval[0] = o;
out:
	free(kbuf, M_DARWIN);
	free(dbuf, M_DARWIN);
	return (error);
}

/* ---- statfs64, fstatfs64 ---- */

/* a ufs/zfs file system of this system is shown as the two APFS volumes of a Mac (system "/" and data "/System/Volumes/Data"): vol 1 system, 2 data, 0 as it is */
extern int darwin_two_volumes;

static void
darwin_apfsify(struct darwin_statfs64 *d, int vol)
{
	if (vol == 0 || strcmp(d->f_fstypename, "devfs") == 0 || strcmp(d->f_fstypename, "msdosfs") == 0)
		return;
	strlcpy(d->f_fstypename, "apfs", sizeof(d->f_fstypename));
	d->f_type = 26; d->f_fssubtype = 1;
	/* the volumes of a Mac (macOS 12+ with a sealed system): 1 system "/", 2 data, 3 Preboot, 4 VM, 5 Update, 6 Update/mnt1 */
	static const struct { uint32_t fsid, flags; const char *on, *from; } v[] = {
		{ 0, 0, 0, 0 },
		{ 16777231, 0x4480d001, "/", "/dev/disk3s4s1" },
		{ 16777225, 0x4909000, "/System/Volumes/Data", "/dev/disk3s1" },
		{ 16777226, 0x4909000, "/System/Volumes/Preboot", "/dev/disk3s2" },
		{ 16777229, 0x14909004, "/System/Volumes/VM", "/dev/disk3s6" },
		{ 16777230, 0x4909000, "/System/Volumes/Update", "/dev/disk3s5" },
		{ 16777228, 0x4909000, "/System/Volumes/Update/mnt1", "/dev/disk3s4" },
	};

	if (vol < 1 || vol > 6) vol = 2;
	d->f_fsid[0] = vol == 1 && !darwin_two_volumes ? 16777225 : v[vol].fsid; d->f_fsid[1] = 26;
	d->f_flags = v[vol].flags;
	d->f_reserved[0] = vol == 2 ? 1 : 0;		/* f_flags_ext: MNT_EXT_ROOT_DATA_VOL on the data volume ("root data"): CarbonCore then says "/" for its mount point */
	strlcpy(d->f_mntonname, v[vol].on, sizeof(d->f_mntonname));
	strlcpy(d->f_mntfromname, v[vol].from, sizeof(d->f_mntfromname));
}

static bool
darwin_path_on_system_volume(const char *path)
{
	return (strcmp(path, "/") == 0 || strncmp(path, "/System", 7) == 0 || strncmp(path, "/usr", 4) == 0 || strncmp(path, "/bin", 4) == 0 || strncmp(path, "/sbin", 5) == 0);
}

/* the volume of a Mac that a path is on: 1 system, 2 data, 3 Preboot, 4 VM, 5 Update, 6 Update/mnt1 */
static int
darwin_vol_of_path(const char *path)
{
	if (strncmp(path, "/System/Volumes/Preboot", 23) == 0) return (3);
	if (strncmp(path, "/System/Volumes/VM", 18) == 0) return (4);
	if (strncmp(path, "/System/Volumes/Update/mnt1", 27) == 0) return (6);
	if (strncmp(path, "/System/Volumes/Update", 22) == 0) return (5);
	if (strncmp(path, "/System/Volumes/Data", 20) == 0) return (2);
	return (darwin_path_on_system_volume(path) ? 1 : 2);
}

int
darwin_statfs_out_vol(const struct statfs *s, void *ubuf, int vol)
{
	struct darwin_statfs64 *d;
	int error;

	d = malloc(sizeof(*d), M_DARWIN, M_WAITOK | M_ZERO);
	d->f_bsize = s->f_bsize;
	d->f_iosize = s->f_iosize;
	d->f_blocks = s->f_blocks;
	d->f_bfree = s->f_bfree;
	d->f_bavail = s->f_bavail;
	d->f_files = s->f_files;
	d->f_ffree = s->f_ffree;
	d->f_fsid[0] = s->f_fsid.val[0];
	d->f_fsid[1] = s->f_fsid.val[1];
	d->f_owner = s->f_owner;
	d->f_type = s->f_type;
	d->f_flags = (uint32_t)(s->f_flags & 0xffffffff);	/* MNT_RDONLY, MNT_NOSUID ... have the low values of Darwin's */
	strlcpy(d->f_fstypename, s->f_fstypename, sizeof(d->f_fstypename));
	strlcpy(d->f_mntonname, s->f_mntonname, sizeof(d->f_mntonname));
	strlcpy(d->f_mntfromname, s->f_mntfromname, sizeof(d->f_mntfromname));
	if (strcmp(s->f_fstypename, "devfs") == 0) {
		d->f_fsid[1] = 19;	/* a Mac's fsid of devfs is {x, 0x13}: the second word is the file system type */
		d->f_type = 19;
		d->f_flags = 0x04101000;	/* a Mac's devfs: "devfs on /dev (devfs, local, nobrowse)", flags 0x4101000 */
		/* in a chroot FreeBSD reports the devfs of the root with its path outside: the process sees it on /dev, as getattrlist says */
		struct pwd *pwd = pwd_hold(curthread);

		if (pwd->pwd_rdir != rootvnode)
			strlcpy(d->f_mntonname, "/dev", sizeof(d->f_mntonname));
		pwd_drop(pwd);
	}
	if (vol == 0 && darwin_mount_foreign(s)) {	/* a volume of its own: fsid[0] is the device that stat and getattrlist give for its files, as on a Mac */
		struct stat rsb;

		if (kern_statat(curthread, 0, AT_FDCWD, s->f_mntonname, UIO_SYSSPACE, &rsb) == 0)
			d->f_fsid[0] = darwin_from_dev(rsb.st_dev);
	}
	darwin_apfsify(d, vol);
	if (darwin_debug >= 2)
		printf("darwinator: %s[%d]: statfs out: %s on %s fsid %d,%d type %s\n", curproc->p_comm, curproc->p_pid, d->f_mntfromname, d->f_mntonname, d->f_fsid[0], d->f_fsid[1], d->f_fstypename);
	error = copyout(d, ubuf, sizeof(*d));
	free(d, M_DARWIN);
	return (error);
}

int
darwin_statfs_out(const struct statfs *s, void *ubuf)
{
	return (darwin_statfs_out_vol(s, ubuf, 0));
}

/* statfs/fstatfs (157, 158): the old struct statfs of the real Mac (tools/macprobe/probe3): short otype, oflags; 8 byte bsize iosize blocks bfree bavail files ffree at 8..63;
 * fsid 64, owner 72, type (short) 78, flags (8 bytes) 80, fstypename[15] 104, mntonname[90] 119, mntfromname[90] 209; 304 bytes are written */
static int
darwin_statfs_old_out(const struct statfs *s, void *ubuf)
{
	char b[304];
	uint64_t v;
	uint32_t w;
	uint16_t h;

	memset(b, 0, sizeof(b));
#define	P64(off, val)	do { v = (uint64_t)(val); memcpy(b + (off), &v, 8); } while (0)
	P64(8, s->f_bsize); P64(16, s->f_iosize); P64(24, s->f_blocks); P64(32, s->f_bfree);
	P64(40, s->f_bavail); P64(48, s->f_files); P64(56, s->f_ffree);
	P64(80, s->f_flags & 0xffffffff);
#undef P64
	w = s->f_fsid.val[0]; memcpy(b + 64, &w, 4);
	w = s->f_fsid.val[1]; memcpy(b + 68, &w, 4);
	w = s->f_owner; memcpy(b + 72, &w, 4);
	h = (uint16_t)s->f_type; memcpy(b + 78, &h, 2);
	strlcpy(b + 104, s->f_fstypename, 15);
	strlcpy(b + 119, s->f_mntonname, 90);
	strlcpy(b + 209, s->f_mntfromname, 90);
	return (copyout(b, ubuf, sizeof(b)));
}

static int
darwin_statfs_old(struct thread *td, struct darwin_args *uap)
{
	struct statfs *s = malloc(sizeof(*s), M_DARWIN, M_WAITOK | M_ZERO);
	int error = kern_statfs(td, (const char *)uap->a[0], UIO_USERSPACE, s);

	if (error == 0)
		error = darwin_statfs_old_out(s, (void *)uap->a[1]);
	free(s, M_DARWIN);
	return (error);
}

static int
darwin_fstatfs_old(struct thread *td, struct darwin_args *uap)
{
	struct statfs *s = malloc(sizeof(*s), M_DARWIN, M_WAITOK | M_ZERO);
	int error = kern_fstatfs(td, (int)uap->a[0], s);

	if (error == 0)
		error = darwin_statfs_old_out(s, (void *)uap->a[1]);
	free(s, M_DARWIN);
	return (error);
}

static int
darwin_statfs64(struct thread *td, struct darwin_args *uap)
{
	struct statfs *s = malloc(sizeof(*s), M_DARWIN, M_WAITOK | M_ZERO);
	int error = kern_statfs(td, (const char *)uap->a[0], UIO_USERSPACE, s);
	char path[MAXPATHLEN];

	if (error == 0 && copyinstr((const char *)uap->a[0], path, sizeof(path), NULL) != 0)
		strlcpy(path, "/", sizeof(path));
	if (error == 0)
		error = darwin_statfs_out_vol(s, (void *)uap->a[1], darwin_mount_foreign(s) ? 0 : darwin_vol_of_path(path));
	free(s, M_DARWIN);
	return (error);
}

static int
darwin_fstatfs64(struct thread *td, struct darwin_args *uap)
{
	struct statfs *s = malloc(sizeof(*s), M_DARWIN, M_WAITOK | M_ZERO);
	int error = kern_fstatfs(td, (int)uap->a[0], s);
	int vol = 2;

	if (error == 0) {		/* the path of the vnode tells the volume */
		struct file *fp;
		cap_rights_t rights;

		if (getvnode(td, (int)uap->a[0], cap_rights_init_one(&rights, CAP_FSTAT), &fp) == 0) {
			char *fullpath = NULL, *freepath = NULL;
			struct vnode *vp = fp->f_vnode;

			vref(vp);
			if (vn_fullpath(vp, &fullpath, &freepath) == 0 && fullpath != NULL)
				vol = darwin_vol_of_path(fullpath);
			vrele(vp);
			if (freepath != NULL)
				free(freepath, M_TEMP);
			fdrop(fp, td);
		}
		error = darwin_statfs_out_vol(s, (void *)uap->a[1], darwin_mount_foreign(s) ? 0 : vol);
	}
	free(s, M_DARWIN);
	return (error);
}

/*
 * A file the caller has open, found by the ids stat gives: its path, on any file system (0), else ENOENT.  No file system is asked for a vnode by
 * number.  dyld asks for the path of the shared cache file it has just opened and stat'ed (FileIdTuple::getPath) and writes it into the cache's
 * dynamic data; CoreSymbolication (swift-inspect) opens the cache of another process by that path.
 */
static int
darwin_path_of_open_file(struct thread *td, uint32_t fsid, uint64_t ino, char *buf, size_t len)
{
	struct file *fp;
	struct stat sb;
	char *full, *freep;
	int fd, last = td->td_proc->p_fd->fd_nfiles, error = ENOENT;

	for (fd = 0; fd < last && error == ENOENT; fd++) {
		if (fget_unlocked(td, fd, &cap_no_rights, &fp) != 0)
			continue;
		if (fp->f_type == DTYPE_VNODE && fo_stat(fp, &sb, td->td_ucred) == 0 && darwin_file_id(&sb) == ino && (uint32_t)darwin_from_dev(sb.st_dev) == fsid) {
			freep = NULL;
			if (vn_fullpath(fp->f_vnode, &full, &freep) == 0 && strlcpy(buf, full, len) < len)
				error = 0;
			free(freep, M_TEMP);
		}
		fdrop(fp, td);
	}
	return (error);
}

/* ---- fsgetpath(buf, bufsize, *fsid, objid): the path of a file by its file id (the one that getattrlist and stat give); the root file system has them all ---- */
int
darwin_path_of_id(struct thread *td, uint32_t fsid0, uint64_t id, char *kp, size_t len)
{
	struct mount *mp = rootvnode->v_mount;
	struct vnode *vp;
	char *fullpath = NULL, *freepath = NULL;
	int error;

	error = darwin_idpath_lookup(td, fsid0, id, kp, len);	/* an id that getattrlist handed out: its path, on any file system */
	if (error == ENOENT)
		error = darwin_path_of_open_file(td, fsid0, id, kp, len);
	if (error != ENOENT)
		return (error);
	if (strcmp(mp->mnt_vfc->vfc_name, "cd9660") == 0)		/* the root of the ISO: its VGET takes the number as a block offset and hands back garbage vnodes whose path walk never ends (vn_fullpath spun in the kernel, the process could not be killed) */
		return (ENOENT);
	/* only the root volume is looked up by number: an id of another volume (the msdos cache disk, say) is not an inode here, and ffs_vget of a number that is not in use
	 * hands back a vnode whose path walk never ends (dyldcheck on a UFS root hung the boot, unkillable) */
	if (fsid0 != 0 && fsid0 != 16777225 && fsid0 != 16777231)
		return (ENOENT);
	/* UFS hands a vnode out for any number: one past the file system reads wild and one that is free leaves a vnode of no type in the cache (a later allocation of the
	 * number finds it).  Ask the cylinder group map first. */
	if (strcmp(mp->mnt_vfc->vfc_name, "ufs") == 0) {
		struct ufsmount *ump = VFSTOUFS(mp);

		if (id < UFS_ROOTINO || ffs_checkfreefile(ump->um_fs, ump->um_devvp, (ino_t)id) != 0)
			return (ENOENT);
	}
	if ((error = VFS_VGET(mp, (ino_t)id, LK_SHARED, &vp)) != 0)
		return (error == EOPNOTSUPP ? ENOTSUP : (error == ENOENT || error == ESTALE ? ENOENT : error));
	if (vp->v_type == VNON || vp->v_type == VBAD) {	/* not a file: the number was free */
		vgone(vp);
		vput(vp);
		return (ENOENT);
	}
	VOP_UNLOCK(vp);		/* vn_fullpath takes vnode locks itself: it must not be called with one held */
	error = vn_fullpath(vp, &fullpath, &freepath);
	vrele(vp);
	if (error == 0 && strlcpy(kp, fullpath, len) >= len)
		error = ERANGE;
	if (freepath != NULL)
		free(freepath, M_TEMP);
	return (error);
}

static int
darwin_fsgetpath(struct thread *td, struct darwin_args *uap)
{
	size_t bufsize = (size_t)uap->a[1], l;
	uint32_t fsid[2] = { 0, 0 };
	char *kp;
	int error;

	if (bufsize == 0)
		return (EINVAL);
	if (uap->a[2] == 0 || copyin((void *)uap->a[2], fsid, sizeof(fsid)) != 0)
		fsid[0] = 0;
	kp = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	error = darwin_path_of_id(td, fsid[0], (uint64_t)uap->a[3], kp, MAXPATHLEN);
	if (error == 0) {
		l = strlen(kp) + 1;
		error = l > bufsize ? ERANGE : copyout(kp, (void *)uap->a[0], l);
		if (error == 0)
			td->td_retval[0] = l;
	}
	free(kp, M_DARWIN);
	return (error);
}

/* ---- sigprocmask(how, *set, *oset): Darwin's sigset_t is 32 bits ---- */

int
darwin_sigprocmask(struct thread *td, struct darwin_args *uap)
{
	sigset_t set, oset, *setp = NULL;
	uint32_t m, om = 0;
	int error, i, how = (int)uap->a[0];

	if (uap->a[1] != 0) {
		error = copyin((void *)uap->a[1], &m, sizeof(m));
		if (error != 0)
			return (error);
		SIGEMPTYSET(set);
		for (i = 1; i <= 32; i++)
			if (m & (1U << (i - 1)))
				SIGADDSET(set, i);
		setp = &set;
		switch (how) {
		case 1: how = SIG_BLOCK; break;		/* the same numbers, spelled out for the reader */
		case 2: how = SIG_UNBLOCK; break;
		case 3: how = SIG_SETMASK; break;
		default: return (EINVAL);
		}
	}
	error = kern_sigprocmask(td, how, setp, &oset, 0);
	if (error != 0)
		return (error);
	if (uap->a[2] != 0) {
		for (i = 1; i <= 32; i++)
			if (SIGISMEMBER(oset, i))
				om |= 1U << (i - 1);
		error = copyout(&om, (void *)uap->a[2], sizeof(om));
	}
	return (error);
}

/* ---- getrlimit / setrlimit: the resources 0..8 are the same; Darwin's RLIMIT_AS is 5 (RSS here).
 * Darwin's libc (the UNIX03 variants, which every program gets) adds _RLIMIT_POSIX_FLAG (0x1000) to the resource and XNU takes it away
 * (`which & ~_RLIMIT_POSIX_FLAG`): refused here before, getrlimit(RLIMIT_NOFILE) failed, sysconf(_SC_STREAM_MAX) was -1 and every fopen()
 * of a Mac program failed with EMFILE.  With the flag, XNU's setrlimit refuses an RLIMIT_NOFILE soft limit above maxfilesperproc (UNIX03). ---- */
#define	DARWIN_RLIMIT_POSIX_FLAG	0x1000

static int
darwin_getrlimit(struct thread *td, struct darwin_args *uap)
{
	struct rlimit rl;
	u_int which = (u_int)uap->a[0] & ~DARWIN_RLIMIT_POSIX_FLAG;

	if (which > 8)
		return (EINVAL);
	lim_rlimit(td, (int)which, &rl);
	return (copyout(&rl, (void *)uap->a[1], sizeof(rl)));
}

static int
darwin_setrlimit(struct thread *td, struct darwin_args *uap)
{
	struct rlimit rl;
	int error;
	u_int which = (u_int)uap->a[0] & ~DARWIN_RLIMIT_POSIX_FLAG;

	if (which > 8)
		return (EINVAL);
	error = copyin((void *)uap->a[1], &rl, sizeof(rl));
	if (error != 0)
		return (error);
	if (((u_int)uap->a[0] & DARWIN_RLIMIT_POSIX_FLAG) != 0 && which == RLIMIT_NOFILE && rl.rlim_cur > (rlim_t)maxfilesperproc)
		return (EINVAL);
	return (kern_setrlimit(td, which, &rl));
}

/* ---- msync: Darwin's MS_SYNC is 0x10 (FreeBSD's is 0) ---- */

static int
darwin_msync(struct thread *td, struct darwin_args *uap)
{
	struct msync_args ma;
	int d = (int)uap->a[2], f = 0;

	if (d & DARWIN_MS_ASYNC)	f |= MS_ASYNC;
	if (d & DARWIN_MS_INVALIDATE)	f |= MS_INVALIDATE;
	ma.addr = (void *)uap->a[0];
	ma.len = (size_t)uap->a[1];
	ma.flags = f;
	return (sys_msync(td, &ma));
}

/* ---- madvise: Darwin's advice values from 6 on are not FreeBSD's (6 ZERO_WIRED_PAGES, 7 FREE_REUSABLE, 8 FREE_REUSE, 9 CAN_REUSE, 10 PAGEOUT; FreeBSD has NOSYNC, AUTOSYNC, NOCORE, CORE,
 * PROTECT there).  The "reusable" advice only says that the pages may be taken back when the system needs them: nothing has to happen (the contents stay), and a FreeBSD NOCORE made out of it
 * split the map entry of AttributeGraph's table into a piece per 32 KB (mach_vm_remap of it then had 32 sources).  0 to 5 (NORMAL, RANDOM, SEQUENTIAL, WILLNEED, DONTNEED, FREE) are the same. ---- */

static int
darwin_madvise(struct thread *td, struct darwin_args *uap)
{
	struct madvise_args ma;
	int adv = (int)uap->a[2];

	if (adv >= 6 && adv <= 10)
		return (0);
	ma.addr = (void *)uap->a[0];
	ma.len = (size_t)uap->a[1];
	ma.behav = adv;
	return (sys_madvise(td, &ma));
}

/* ---- sockets: AF_INET6 is 30 on Darwin and 28 here; SO_NOSIGPIPE and MSG_NOSIGNAL have other values ---- */

static int
darwin_domain(int d)
{
	return (d == DARWIN_AF_INET6 ? AF_INET6 : d);
}

static int
darwin_socket(struct thread *td, struct darwin_args *uap)
{
	int error;

	if ((int)uap->a[0] == NXNU_AF_SYSTEM)			/* kernel event and control sockets of XNU (net_xnu_kev.c) */
		return (nxnu_socket_system(td, (int)uap->a[1], (int)uap->a[2]));
	error = kern_socket(td, darwin_domain((int)uap->a[0]), (int)uap->a[1], (int)uap->a[2]);

	if (error == 0 && (int)uap->a[0] == PF_ROUTE)		/* its read and write talk the messages of XNU (net_xnu_rtsock.c) */
		nxnu_rt_attach(td, td->td_retval[0]);
	return (error);
}

static int
darwin_socketpair(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;

	a.a[0] = darwin_domain((int)a.a[0]);
	return (sys_socketpair(td, (struct socketpair_args *)&a));
}

int
darwin_msgflags_pub(int d)
{
	return (d & ~DARWIN_MSG_NOSIGNAL) | ((d & DARWIN_MSG_NOSIGNAL) ? MSG_NOSIGNAL : 0);
}

static int
darwin_msgflags(int d)
{
	return ((d & ~DARWIN_MSG_NOSIGNAL) | ((d & DARWIN_MSG_NOSIGNAL) ? MSG_NOSIGNAL : 0));
}

static int
darwin_sendto(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;

	a.a[3] = darwin_msgflags((int)a.a[3]);
	return (sys_sendto(td, (struct sendto_args *)&a));
}

/* select(nd, in, ou, ex, timeval *): Darwin's timeval has a 32 bit tv_usec and four bytes of padding after it that are not zero (what a program computes a time-out in): read as FreeBSD's
 * 64 bit tv_usec the call failed with EINVAL, and Apple's ping (select loop, "n < 0: must be EINTR, continue") spun */
static int
darwin_select(struct thread *td, struct darwin_args *uap)
{
	struct { int64_t sec; int32_t usec; int32_t pad; } dtv;
	struct timeval tv, *tvp = NULL;
	int error;

	if (uap->a[4] != 0) {
		if ((error = copyin((void *)uap->a[4], &dtv, sizeof(dtv))) != 0)
			return (error);
		tv.tv_sec = dtv.sec;
		tv.tv_usec = dtv.usec;
		tvp = &tv;
	}
	return (kern_select(td, (int)uap->a[0], (fd_set *)uap->a[1], (fd_set *)uap->a[2], (fd_set *)uap->a[3], tvp, sizeof(long) * 8));
}

static int
darwin_setsockopt(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;
	int res;

	if (nxnu_sockopt(td, &a, true, &res) == 0)		/* net_xnu_sockopt.c */
		return (res);
	if ((int)a.a[1] == SOL_SOCKET && (int)a.a[2] == DARWIN_SO_NOSIGPIPE)
		a.a[2] = SO_NOSIGPIPE;
	return (sys_setsockopt(td, (struct setsockopt_args *)&a));
}

/* SOL_LOCAL of Darwin: LOCAL_PEERCRED is FreeBSD's number too; LOCAL_PEERPID and LOCAL_PEEREPID are FreeBSD's LOCAL_CREDS options, so the process is taken from its xucred */
#define	DARWIN_LOCAL_PEERPID	2
#define	DARWIN_LOCAL_PEEREPID	3

/* 1: the request was answered (*res), 0: not one of these */
static int
darwin_peer_pid(struct thread *td, struct darwin_args *uap, int *res)
{
	struct xucred xu;
	socklen_t len, xl = sizeof(xu), dl = sizeof(int);
	int domain, pid;

	/* level 0 is IPPROTO_IP too */
	if ((int)uap->a[1] != 0 || ((int)uap->a[2] != DARWIN_LOCAL_PEERPID && (int)uap->a[2] != DARWIN_LOCAL_PEEREPID) ||
	    kern_getsockopt(td, (int)uap->a[0], SOL_SOCKET, SO_DOMAIN, &domain, UIO_SYSSPACE, &dl) != 0 || domain != AF_LOCAL)
		return (0);
	*res = copyin((void *)uap->a[4], &len, sizeof(len));
	if (*res == 0 && len < sizeof(pid))
		*res = EINVAL;
	if (*res == 0)
		*res = kern_getsockopt(td, (int)uap->a[0], 0, LOCAL_PEERCRED, &xu, UIO_SYSSPACE, &xl);
	if (*res == 0) {
		pid = xu.cr_pid;
		len = sizeof(pid);
		*res = copyout(&pid, (void *)uap->a[3], sizeof(pid));
		if (*res == 0)
			*res = copyout(&len, (void *)uap->a[4], sizeof(len));
	}
	return (1);
}

static int
darwin_getsockopt(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;
	int res;

	if (darwin_peer_pid(td, uap, &res))
		return (res);
	if (nxnu_sockopt(td, &a, false, &res) == 0)
		return (res);
	if ((int)a.a[1] == SOL_SOCKET && (int)a.a[2] == DARWIN_SO_NOSIGPIPE)
		a.a[2] = SO_NOSIGPIPE;
	return (sys_getsockopt(td, (struct getsockopt_args *)&a));
}

/* ---- the entries ---- */

/* ai_flags of a session (XNU <bsm/audit_session.h>): the session of a user has the screen and a terminal (AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS | HAS_TTY), so authd and
 * securityd may show their password windows for it; root's session is the system's (AU_SESSION_FLAG_IS_ROOT).  One session per user: an ssh login of a user counts
 * as the same session, unlike on a Mac, where it has no graphic access. */
static uint64_t
darwin_session_flags(int32_t asid)
{
	return (asid == DARWIN_ASID_BASE ? 0x1 : 0x10 | 0x20);
}

/* getaudit_addr(auditinfo_addr_t *, length) (357): the audit session of the process; LaunchServices and the window server name sessions with the id.  There is no audit session here: one id for each user (100000 + uid), no mask, no terminal. */
static int
darwin_getaudit_addr(struct thread *td, struct darwin_args *uap)
{
	uint8_t ai[48];

	if (uap->a[1] < sizeof(ai))
		return (EOVERFLOW);
	memset(ai, 0, sizeof(ai));
	*(uint32_t *)(ai + 36) = DARWIN_ASID_BASE + td->td_ucred->cr_ruid;		/* ai_asid */
	*(uint32_t *)(ai + 0) = darwin_auid_of_asid(*(int32_t *)(ai + 36));		/* ai_auid: the user of the session, AU_DEFAUDITID for root's */
	*(uint64_t *)(ai + 40) = darwin_session_flags(*(int32_t *)(ai + 36));		/* ai_flags */
	td->td_retval[0] = 0;
	return (copyout(ai, (void *)uap->a[0], sizeof(ai)));
}

/* auditon(cmd, data, length) (351 in XNU's numbering; 350 is audit): A_GETSINFO_ADDR (32) is answered: A_GETSINFO_ADDR (32), what authd asks for the owner of a session: the auditinfo_addr_t of the session in ai_asid (offset 36), the answer fills ai_auid (the user
 * of a session of a user; AU_DEFAUDITID for the session of root) and leaves the rest as it is, so the rights of a session owner (is-root, session-owner rules) are the ones of the logged in user and not of root.
 * Every other command keeps the answer that audit_session_join (351) had here before (launchservicesd's call): success, the session id of the process in the return value. */
#define	DARWIN_A_GETSINFO_ADDR	32
static int
darwin_auditon(struct thread *td __unused, struct darwin_args *uap)
{
	uint8_t ai[48];
	int error;

	if ((int)uap->a[0] != DARWIN_A_GETSINFO_ADDR) {
		td->td_retval[0] = DARWIN_ASID_BASE + td->td_ucred->cr_ruid;
		return (0);
	}
	if (uap->a[2] < sizeof(ai))
		return (EOVERFLOW);
	error = copyin((void *)uap->a[1], ai, sizeof(ai));
	if (error != 0)
		return (error);
	*(uint32_t *)(ai + 0) = darwin_auid_of_asid(*(int32_t *)(ai + 36));
	*(uint64_t *)(ai + 40) = darwin_session_flags(*(int32_t *)(ai + 36));
	td->td_retval[0] = 0;
	return (copyout(ai, (void *)uap->a[1], sizeof(ai)));
}

/* audit_session_join(port) (429): the session of the port becomes the one of the process, and the id comes back; there is one session per user here (100000 + uid, the id of getaudit_addr). */
static int
darwin_audit_session_join(struct thread *td, struct darwin_args *uap __unused)
{
	td->td_retval[0] = DARWIN_ASID_BASE + td->td_ucred->cr_ruid;
	return (0);
}

/* gettimeofday(tv, tz, mach_absolute_time *): the third argument of Darwin's libsystem_kernel (__gettimeofday_with_mach), which mach_get_times needs: the time of the uptime clock at the moment of the call */
static int
darwin_gettimeofday(struct thread *td, struct darwin_args *uap)
{
	struct gettimeofday_args ga = { .tp = (struct timeval *)uap->a[0], .tzp = (struct timezone *)uap->a[1] };
	int error = sys_gettimeofday(td, &ga);

	if (error == 0 && uap->a[2] != 0) {
		uint64_t t = darwin_mach_abs();

		error = copyout(&t, (void *)uap->a[2], sizeof(t));
	}
	td->td_retval[0] = 0;
	return (error);
}

static int
darwin_rename(struct thread *td, struct darwin_args *uap)
{
	int error = kern_renameat(td, AT_FDCWD, (const char *)uap->a[0], AT_FDCWD, (const char *)uap->a[1], UIO_USERSPACE);

	if (error == 0)
		darwin_name_prime(td, AT_FDCWD, (const char *)uap->a[1]);
	return (error);
}

static const struct {
	int		num, nargs;
	sy_call_t	*fn;
	int		auevent;
	const char	*name;
} darwin_more[] = {
#define	E(num, nargs, fn, ev, name)	{ (num), (nargs), (sy_call_t *)(fn), (ev), (name) }
	E(499, 4, darwin_work_interval_ctl,	AUE_NULL,		"work_interval_ctl"),
	E(357, 2, darwin_getaudit_addr,	AUE_NULL,		"getaudit_addr"),
	E(351, 3, darwin_auditon,		AUE_NULL,		"auditon"),
	E(429, 1, darwin_audit_session_join,	AUE_NULL,		"audit_session_join"),
	E(116, 3, darwin_gettimeofday,	AUE_GETTIMEOFDAY,	"gettimeofday"),
	/* processes and ids */
	E(2,   0, sys_fork,		AUE_FORK,		"fork"),
	E(7,   4, sys_wait4,		AUE_WAIT4,		"wait4"),
	E(59,  3, sys_execve,		AUE_EXECVE,		"execve"),
	E(23,  1, sys_setuid,		AUE_SETUID,		"setuid"),
	E(79,  2, sys_getgroups,	AUE_GETGROUPS,		"getgroups"),
	E(81,  0, sys_getpgrp,		AUE_GETPGRP,		"getpgrp"),
	E(82,  2, sys_setpgid,		AUE_SETPGRP,		"setpgid"),
	E(96,  3, sys_setpriority,	AUE_SETPRIORITY,	"setpriority"),
	E(100, 2, sys_getpriority,	AUE_GETPRIORITY,	"getpriority"),
	E(117, 2, sys_getrusage,	AUE_GETRUSAGE,		"getrusage"),
	E(126, 2, sys_setreuid,		AUE_SETREUID,		"setreuid"),
	E(127, 2, sys_setregid,		AUE_SETREGID,		"setregid"),
	E(147, 0, sys_setsid,		AUE_SETSID,		"setsid"),
	E(151, 1, sys_getpgid,		AUE_GETPGID,		"getpgid"),
	E(181, 1, sys_setgid,		AUE_SETGID,		"setgid"),
	E(182, 1, sys_setegid,		AUE_SETEGID,		"setegid"),
	E(183, 1, sys_seteuid,		AUE_SETEUID,		"seteuid"),
	E(310, 1, sys_getsid,		AUE_GETSID,		"getsid"),
	E(194, 2, darwin_getrlimit,	AUE_GETRLIMIT,		"getrlimit"),
	E(195, 2, darwin_setrlimit,	AUE_SETRLIMIT,		"setrlimit"),
	E(89,  0, sys_getdtablesize,	AUE_GETDTABLESIZE,	"getdtablesize"),
	/* files */
	E(9,   2, sys_link,		AUE_LINK,		"link"),
	E(13,  1, sys_fchdir,		AUE_FCHDIR,		"fchdir"),
	E(15,  2, sys_chmod,		AUE_CHMOD,		"chmod"),
	E(16,  3, sys_chown,		AUE_CHOWN,		"chown"),
	E(34,  2, sys_chflags,		AUE_CHFLAGS,		"chflags"),
	E(35,  2, sys_fchflags,		AUE_FCHFLAGS,		"fchflags"),
	E(36,  0, sys_sync,		AUE_SYNC,		"sync"),
	E(42,  0, darwin_pipe,		AUE_PIPE,		"pipe"),
	E(57,  2, darwin_qtn_symlink,	AUE_SYMLINK,		"symlink"),
	E(58,  3, sys_readlink,		AUE_READLINK,		"readlink"),
	E(123, 3, sys_fchown,		AUE_FCHOWN,		"fchown"),
	E(124, 2, sys_fchmod,		AUE_FCHMOD,		"fchmod"),
	E(128, 2, darwin_rename,		AUE_RENAME,		"rename"),
	E(131, 2, sys_flock,		AUE_FLOCK,		"flock"),
	E(132, 2, darwin_qtn_mkfifo,	AUE_MKFIFO,		"mkfifo"),
	E(200, 2, sys_truncate,		AUE_TRUNCATE,		"truncate"),
	E(92,  3, darwin_fcntl,		AUE_FCNTL,		"fcntl"),
	E(54,  3, darwin_ioctl,		AUE_IOCTL,		"ioctl"),
	E(344, 4, darwin_getdirentries64, AUE_GETDIRENTRIES,	"getdirentries64"),
	E(345, 2, darwin_statfs64,	AUE_STATFS,		"statfs64"),
	E(346, 2, darwin_fstatfs64,	AUE_FSTATFS,		"fstatfs64"),
	E(427, 4, darwin_fsgetpath,	AUE_NULL,		"fsgetpath"),
	E(157, 2, darwin_statfs_old,	AUE_STATFS,		"statfs"),
	E(158, 2, darwin_fstatfs_old,	AUE_FSTATFS,		"fstatfs"),
	/* memory, signals, waiting */
	E(65,  3, darwin_msync,		AUE_MSYNC,		"msync"),
	E(75,  3, darwin_madvise,	AUE_MADVISE,		"madvise"),
	E(203, 2, sys_mlock,		AUE_MLOCK,		"mlock"),
	E(204, 2, sys_munlock,		AUE_MUNLOCK,		"munlock"),
	E(48,  3, darwin_sigprocmask,	AUE_SIGPROCMASK,	"sigprocmask"),
	E(329, 3, darwin_sigprocmask,	AUE_SIGPROCMASK,	"pthread_sigmask"),
	E(93,  5, darwin_select,	AUE_SELECT,		"select"),
	E(230, 3, sys_poll,		AUE_POLL,		"poll"),
	/* sockets */
	E(97,  3, darwin_socket,	AUE_SOCKET,		"socket"),
	E(98,  3, sys_connect,		AUE_CONNECT,		"connect"),
	E(104, 3, sys_bind,		AUE_BIND,		"bind"),
	E(106, 2, sys_listen,		AUE_LISTEN,		"listen"),
	E(30,  3, sys_accept,		AUE_ACCEPT,		"accept"),
	E(29,  6, sys_recvfrom,		AUE_RECVFROM,		"recvfrom"),
	E(31,  3, sys_getpeername,	AUE_GETPEERNAME,	"getpeername"),
	E(32,  3, sys_getsockname,	AUE_GETSOCKNAME,	"getsockname"),
	E(133, 6, darwin_sendto,	AUE_SENDTO,		"sendto"),
	E(134, 2, sys_shutdown,		AUE_SHUTDOWN,		"shutdown"),
	E(135, 4, darwin_socketpair,	AUE_SOCKETPAIR,		"socketpair"),
	E(105, 5, darwin_setsockopt,	AUE_SETSOCKOPT,		"setsockopt"),
	E(118, 5, darwin_getsockopt,	AUE_GETSOCKOPT,		"getsockopt"),
	/* sysctl */
	E(202, 6, darwin_sysctl,	AUE_SYSCTL,		"sysctl"),
	E(274, 6, darwin_sysctlbyname,	AUE_SYSCTL,		"sysctlbyname"),
	/* what libSystem calls under the *_nocancel names (the same calls, a cancellation point less) */
	E(396, 3, sys_read,		AUE_READ,		"read_nocancel"),
	E(397, 3, darwin_sys_write,		AUE_WRITE,		"write_nocancel"),
	E(399, 1, sys_close,		AUE_CLOSE,		"close_nocancel"),
	E(400, 4, sys_wait4,		AUE_WAIT4,		"wait4_nocancel"),
	E(403, 6, sys_recvfrom,		AUE_RECVFROM,		"recvfrom_nocancel"),
	E(404, 3, sys_accept,		AUE_ACCEPT,		"accept_nocancel"),
	E(405, 3, darwin_msync,		AUE_MSYNC,		"msync_nocancel"),
	E(406, 3, darwin_fcntl,		AUE_FCNTL,		"fcntl_nocancel"),
	E(407, 5, darwin_select,	AUE_SELECT,		"select_nocancel"),
	E(408, 1, sys_fsync,		AUE_FSYNC,		"fsync_nocancel"),
	E(409, 3, sys_connect,		AUE_CONNECT,		"connect_nocancel"),
	E(411, 3, sys_readv,		AUE_READV,		"readv_nocancel"),
	E(412, 3, darwin_sys_writev,		AUE_WRITEV,		"writev_nocancel"),
	E(413, 6, darwin_sendto,	AUE_SENDTO,		"sendto_nocancel"),
	E(414, 4, sys_pread,		AUE_PREAD,		"pread_nocancel"),
	E(415, 4, darwin_sys_pwrite,		AUE_PWRITE,		"pwrite_nocancel"),
	E(417, 3, sys_poll,		AUE_POLL,		"poll_nocancel"),
#undef E
};

void
darwin_more_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_more); i++) {
		int n = darwin_more[i].num;

		if (darwin_sysent[n].sy_call != NULL)
			continue;			/* the base table has it */
		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_more[i].nargs, .sy_call = darwin_more[i].fn,
		    .sy_auevent = darwin_more[i].auevent, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_more[i].name;
	}
	darwin_event_syscalls_init();		/* syscalls_event.c: replaces some of the above */
	darwin_posix_syscalls_init();		/* syscalls_posix.c */
	darwin_sync_syscalls_init();		/* syscalls_sync.c */
	darwin_apfs_syscalls_init();		/* syscalls_apfs.c */
	darwin_compat_syscalls_init();		/* syscalls_compat.c */
	darwin_necp_syscalls_init();		/* syscalls_necp.c */
	necp_policy_syscalls_init();		/* syscalls_necp_policy.c */
	darwin_spawn_syscalls_init();		/* syscalls_spawn.c */
	darwin_sem_syscalls_init();		/* syscalls_sem.c */
	darwin_misc_syscalls_init();		/* syscalls_misc.c */
	darwin_dyld_syscalls_init();		/* syscalls_dyld.c: replaces the shared_region_check_np of syscalls_posix.c */
	darwin_proc_syscalls_init();		/* syscalls_proc.c */
	darwin_ipc_syscalls_init();		/* mach_ipc.c */
	darwin_fsevents_init();			/* fsevents.c: wraps the calls that change files (last: it wraps whatever the tables above installed) */
}

/* open_nocancel (398) is the open of syscalls.c: filled by darwin_syscalls_init */
