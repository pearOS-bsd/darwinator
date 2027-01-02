/*
 * The BSD class, continued: kqueue/kevent/kevent64 (Darwin's event structures and filter numbers), the signal calls
 * (sigaction with its trampoline argument, sigaltstack, sigsuspend, sigpending), itimers, getfsstat64, mknod (the
 * device numbers of Darwin) and the AF_INET6 socket addresses (family 30 on Darwin, 28 here).
 *
 * Signals: a handler is called by FreeBSD's signal trampoline (the page the kernel maps for the process), with
 * the arguments the Darwin handler expects: (sig, siginfo*, ucontext*).  The siginfo has the same fields at the same
 * places up to si_addr; the ucontext is FreeBSD's, not Darwin's.  The trampoline address of Darwin's sigaction
 * (sa_tramp) is not used: the trampoline of the kernel returns with FreeBSD's sigreturn, which darwin_fetch_syscall_args
 * lets through.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/dirent.h>
#include <sys/unistd.h>
#include <sys/event.h>
#include <sys/selinfo.h>
#include <sys/eventvar.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/sysctl.h>
#include <sys/filedesc.h>
#include <sys/capsicum.h>
#include <sys/vnode.h>
#include <sys/lock.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/sx.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/signalvar.h>
#include <sys/socket.h>
#include <sys/mbuf.h>
#include <sys/domain.h>
#include <sys/protosw.h>
#include <sys/socketvar.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "net_xnu.h"
#include "darwin_abi.h"

/* ---- mknod: dev_t of Darwin is major << 24 | minor (24 bits) ---- */

dev_t
darwin_to_dev(int32_t d)
{
	return (makedev((d >> 24) & 0xff, d & 0xffffff));
}

/* Mounts that are this system's own construction and do not exist on a Mac, where those directories are plain directories of the system or data volume: the nullfs
 * overlays of the live image (a Mac has no nullfs mounts of its users), its tmpfs overlays at the places of the system (/tmp, /var, the home directories ...), FreeBSD's
 * Linux compatibility mounts and the boot partitions.  Every other mount is a volume of its own, as on a Mac (a tmpfs, a disk, a FAT stick ... show in getfsstat,
 * with their own fsid and device; measured on macOS 26.7.2). */
bool
darwin_mount_overlay(const struct statfs *f)
{
	static const char *const places[] = { "/tmp", "/tmp/big", "/var", "/root", "/Volumes", "/Library/Caches", "/Users/Shared", "/Users/root" };
	const char *on = f->f_mntonname;
	size_t i;

	if (strcmp(f->f_fstypename, "nullfs") == 0 || strncmp(on, "/compat/", 8) == 0)
		return (true);
	if (strcmp(f->f_fstypename, "msdosfs") == 0)		/* the EFI partition and the disk with the Mac's files */
		return (strncmp(on, "/boot", 5) == 0 || strncmp(on, "/System/Volumes", 15) == 0);
	if (strcmp(f->f_fstypename, "tmpfs") != 0)
		return (false);
	for (i = 0; i < nitems(places); i++)
		if (strcmp(on, places[i]) == 0)
			return (true);
	if (strncmp(on, "/System/", 8) == 0 || strncmp(on, "/usr/", 5) == 0)
		return (true);
	return ((strncmp(on, "/Users/", 7) == 0 && strchr(on + 7, '/') == NULL) || (strncmp(on, "/home/", 6) == 0 && strchr(on + 6, '/') == NULL));
}

/* a volume of its own for a Darwin program: not the root, not devfs, not an overlay */
bool
darwin_mount_foreign(const struct statfs *f)
{
	return (strcmp(f->f_mntonname, "/") != 0 && strcmp(f->f_fstypename, "devfs") != 0 && !darwin_mount_overlay(f));
}

/* the root directory of a pseudo file system (devfs, procfs ...) numbers itself 2 like a volume root, but no volume record exists for it */
static bool
darwin_dev_is_pseudo(dev_t d)
{
	struct mount *mp;
	bool r = false;

	mtx_lock(&mountlist_mtx);
	TAILQ_FOREACH(mp, &mountlist, mnt_list) {
		const char *t = mp->mnt_stat.f_fstypename;

		if ((uint32_t)mp->mnt_stat.f_fsid.val[0] == (uint32_t)d && (strstr(t, "procfs") != NULL || strcmp(t, "devfs") == 0 || strcmp(t, "fdescfs") == 0 || strcmp(t, "linsysfs") == 0)) {
			r = true;
			break;
		}
	}
	mtx_unlock(&mountlist_mtx);
	return (r);
}

/* a tmpfs mount (home, /tmp, /var ... on the ISO) is part of the data volume for a Darwin program, as the statfs of its paths says (darwin_vol_of_path: the data volume):
 * st_dev of its files must be the data volume's number too, else the volume of a path is unknown (FileIDTreeGetVRefNumForDevice answered -35 and the open panel's view service died in TNode::GetPath) */
static bool
darwin_dev_is_tmpfs(dev_t d)
{
	struct mount *mp;
	bool r = false;

	mtx_lock(&mountlist_mtx);
	TAILQ_FOREACH(mp, &mountlist, mnt_list) {
		if ((uint32_t)mp->mnt_stat.f_fsid.val[0] == (uint32_t)d && (strcmp(mp->mnt_stat.f_fstypename, "tmpfs") == 0 || strcmp(mp->mnt_stat.f_fstypename, "nullfs") == 0) && darwin_mount_overlay(&mp->mnt_stat)) {	/* nullfs: /System/Library, /usr/lib ... are nullfs mounts here and a nullfs vnode's st_dev is the mount's own (the open panel's service looped on /System/Library: no volume for the device) */
			r = true;
			break;
		}
	}
	mtx_unlock(&mountlist_mtx);
	return (r);
}

/* The file id a Darwin program sees.  File ids are unique per volume on a Mac; every tmpfs mount shows as the data volume here, and each of them numbers its root 2 (and its
 * files from a small number): the ids of two mounts collided (fsgetpath(2) of the home directory gave "/", the open panel's view service built the paths "/Desktop" and
 * "/Documents" and died).  A tmpfs file's id gets the mount's number in bits 24..31 (bit 31 set), also for stat, getattrlist and the id -> path table. */
static dev_t darwin_root_dev = NODEV;
static ino_t darwin_root_raw_ino;

/* the root directory of the root file system as FreeBSD numbers it (on the ISO: the offset of its directory record, 270225408), NODEV before it is known */
static void
darwin_root_known(void)
{
	struct stat rsb;

	if (darwin_root_dev == NODEV && kern_statat(curthread, 0, AT_FDCWD, "/", UIO_SYSSPACE, &rsb) == 0) {
		darwin_root_raw_ino = rsb.st_ino;
		darwin_root_dev = rsb.st_dev;
	}
}

/* The file id of the root of a volume is 2 on a Mac (stat("/").st_ino == 2, FSRef object id 2, the URL file:///.file/id=<volume>.2/): CarbonCore, FileIDTree and the TNode code of
 * DesktopServicesPriv know "id 2 = the volume's root node".  The open panel's view service was handed `.file/id=6571367.270225408/` for "/" (the ISO's root record), made a volume
 * node without a record and died in TNode::GetPermissions.  The raw number is still answered by fsgetpath (darwin_idpath_lookup) for ids handed out before. */
uint64_t
darwin_file_id(const struct stat *sb)
{
	darwin_root_known();
	if (darwin_root_dev != NODEV && sb->st_dev == darwin_root_dev && sb->st_ino == darwin_root_raw_ino)
		return (2);
	if (darwin_dev_is_tmpfs(sb->st_dev) || (sb->st_ino == 2 && darwin_root_dev != NODEV && sb->st_dev != darwin_root_dev && darwin_dev_is_pseudo(sb->st_dev)))	/* the root of another mount (devfs /dev, procfs ...) numbers itself 2 too: that is the id of the volume's root, the open panel's node for /dev ('.file/id=<volume>.2/dev/') had no volume */
		return (0x80000000u | (((uint32_t)sb->st_dev & 0x7f) << 24) | ((uint32_t)sb->st_ino & 0xffffff));
	return (sb->st_ino);
}

/* the device of the root file system is what a Mac says for its data volume (16777225 = 0x1000009), the number that the fsid of the statfs of that volume has: CarbonCore finds the volume of a file by it */
int32_t
darwin_from_dev(dev_t d)
{
	static dev_t root_dev = NODEV;
	static bool root_known;

	if (darwin_dev_is_tmpfs(d))
		return (16777225);
	/* devfs and the other pseudo file systems: statfs and getattrlist give their fsid as it is, and on a Mac st_dev is that same number (CoreFoundation finds the volume of
	 * a file by it: for /dev kCFURLVolumeURLKey failed, and the open panel's service died in TNode::GetPermissions on a node without a volume) */
	if (darwin_dev_is_pseudo(d))
		return ((int32_t)d);

	if (!root_known) {
		struct stat sb;

		if (kern_statat(curthread, 0, AT_FDCWD, "/", UIO_SYSSPACE, &sb) == 0) {
			root_dev = sb.st_dev;
			root_known = true;
		}
	}
	if (root_known && d == root_dev)
		return (16777225);
	{	/* the data volume: pearOS mounts its root again at /System/Volumes/Data (nullfs), where a Mac mounts the data volume; its files are on the same volume as
		 * those of "/" (CarbonCore keys a volume by this number: a different one left _NSURLVolumeIDKey nil and LaunchServices could not register a bundle) */
		static dev_t data_dev = NODEV; static int data_checked; static bool data_once;
		if (data_dev == NODEV && (!data_once || (int)(ticks - data_checked) >= hz)) {	/* (ticks starts near INT_MAX and wraps: a first check from 0 never came) */
			data_once = true;
			struct stat sb;

			data_checked = ticks;
			{
				int se = root_known ? kern_statat(curthread, 0, AT_FDCWD, "/System/Volumes/Data", UIO_SYSSPACE, &sb) : -1;

				if (se == 0 && sb.st_dev != root_dev)
					data_dev = sb.st_dev;
				if (darwin_debug >= 1)
					printf("darwinator: data volume check: error %d dev %#jx (root %#jx)\n", se, se == 0 ? (uintmax_t)sb.st_dev : 0, (uintmax_t)root_dev);
			}
		}
		if (data_dev != NODEV && d == data_dev)
			return (16777225);
	}
	return ((int32_t)((major(d) & 0xff) << 24 | (minor(d) & 0xffffff)));
}

static int
darwin_mknod(struct thread *td, struct darwin_args *uap)
{
	return (kern_mknodat(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, (int)uap->a[1],
	    darwin_to_dev((int32_t)uap->a[2])));
}

/* ---- getfsstat64(buf, bufsize, flags): the count, or the structures that fit ---- */

SYSCTL_DECL(_kern_darwinator);
int darwin_wl_stale_check = 1;
/* the check of a thread request against the queue's state and the change of the request are one step (XNU does both under the workloop's lock): a delete checked while the queue was idle
 * and applied after another thread had enqueued it again took away the new request (the Metal completion queue: ENQUEUED, no thread, the program without drawables) */
static struct sx wl_tr_sx;
SX_SYSINIT(darwin_wl_tr, &wl_tr_sx, "darwin wl thread requests");
void darwin_trlog(struct thread *td, char op, int64_t id, uint64_t qs, uint64_t mask, uint64_t val);
#define	DA_CMNEXT_SUPPORTED	0x7fcu		/* ATTR_CMNEXT_: relpath 4, privatesize 8, linkid 0x10, nofirmlinkpath 0x20, realdevid 0x40, realfsid 0x80, cloneid 0x100, ext flags 0x200, recursive gencount 0x400 */
int darwin_two_volumes = 1;
SYSCTL_INT(_kern_darwinator, OID_AUTO, two_volumes, CTLFLAG_RW, &darwin_two_volumes, 0, "getfsstat shows the root as a system and a data volume");

/* mounts a Mac program must not see (darwin_mount_overlay): the root mounted again at /System/Volumes/Data is one of them (the data volume is listed from the root instead;
 * coreservicesd took each /compat mount for a volume with the root's UUID, and the last one replaced the data volume in its FileIDTree) */
static bool
darwin_mount_hidden(const struct statfs *f)
{
	return (darwin_mount_overlay(f));
}

static int
darwin_getfsstat64(struct thread *td, struct darwin_args *uap)
{
	struct statfs *sb = NULL;
	size_t count = 0, maxn = 0, i;
	int error, mode = (int)uap->a[2];
	char *ubuf = (char *)uap->a[0];

	if (ubuf != NULL && (int)uap->a[1] > 0)
		maxn = (size_t)(int)uap->a[1] / sizeof(struct darwin_statfs64);
	if (ubuf == NULL) {
		error = kern_getfsstat(td, &sb, 0, &count, UIO_SYSSPACE, mode == 1 ? MNT_WAIT : MNT_NOWAIT);
		if (error == 0 && count > 0 && darwin_two_volumes) {		/* the msdosfs mounts (the EFI partition) are left out: a Mac has none */
			size_t n2 = 0, k, drop = 0;
			struct statfs *sb2 = NULL;

			if (kern_getfsstat(td, &sb2, count * sizeof(struct statfs), &n2, UIO_SYSSPACE, MNT_NOWAIT) == 0) {
				for (k = 0; k < n2; k++)
					if (darwin_mount_hidden(&sb2[k])) drop++;
				free(sb2, M_STATFS);
			}
			count -= drop;
		}
		if (error == 0)
			td->td_retval[0] = count + (darwin_two_volumes == 2 ? 1 : darwin_two_volumes ? 5 : 0);		/* the root is six volumes (two with two_volumes=2: system and data) */
		return (error);
	}
	error = kern_getfsstat(td, &sb, (darwin_two_volumes ? maxn + 16 : maxn) * sizeof(struct statfs), &count, UIO_SYSSPACE,       /* room for the msdosfs mounts too (they are dropped below): a buffer of maxn-1 entries cut off the last real mounts whenever an msdosfs mount (the cache disk) came before them, the count of the first pass then never matched and dyld looped on getfsstat64 */
	    mode == 1 ? MNT_WAIT : MNT_NOWAIT);
	if (error == 0) {
		size_t j = 0;

		for (i = 0; i < count && error == 0; i++) {
			int two = strcmp(sb[i].f_mntonname, "/") == 0;       /* the root volume, whatever its file system: ufs, zfs, or cd9660 on the ISO (the second pass then gave one entry fewer than the count and dyld looped on getfsstat64) */

			if (j >= maxn)
				break;
			if (darwin_two_volumes && darwin_mount_hidden(&sb[i]))
				continue;
			error = darwin_statfs_out_vol(&sb[i], ubuf + j++ * sizeof(struct darwin_statfs64), two ? 1 : 0);
			if (two && darwin_two_volumes) {		/* the other volumes of the container, in the order of a Mac: Preboot, VM, Update, Data, Update/mnt1 */
				static const int order[] = { 3, 4, 5, 2, 6 }, order2[] = { 2 };
				const int *ord = darwin_two_volumes == 2 ? order2 : order;
				size_t k, nord = darwin_two_volumes == 2 ? nitems(order2) : nitems(order);

				for (k = 0; k < nord && error == 0 && j < maxn; k++)
					error = darwin_statfs_out_vol(&sb[i], ubuf + j++ * sizeof(struct darwin_statfs64), ord[k]);
			}
		}
		if (error == 0)
			td->td_retval[0] = j;
	}
	if (sb != NULL)
		free(sb, M_STATFS);
	return (error);
}

/* ---- kqueue, kevent, kevent64 ---- */

/* Darwin: struct kevent is 32 bytes, kevent64_s is 48 (two more extension words) */
struct dkev {
	uint64_t	ident;
	int16_t		filter;
	uint16_t	flags;
	uint32_t	fflags;
	int64_t		data;
	uint64_t	udata;
	uint64_t	ext[4];		/* kevent64 only (ext[1..3] only from kevent_qos: address, mask and expected value of the state of a workloop) */
};

struct dkev_arg {
	char	*in, *out;		/* the user arrays, advanced as the kernel takes and gives events */
	size_t	size;			/* 32 or 48 */
	bool	errors_only;		/* KEVENT_FLAG_ERROR_EVENTS: the changes are receipted, and only the receipts that report an error come back */
	int	nout;			/* the events that were really given in that mode */
	struct { uint64_t ident, udata; int16_t filter; uint16_t flags; } chg[64];	/* the changes of this call as they were given: an error comes back with the flags of its change (libdispatch looks for EV_DELETE in it before it touches the udata of a note that it has freed already) */
	int nchg;
	struct { uint64_t fake, ident, udata, eaddr, emask, state; uint32_t qos, fflags; uint16_t flags; } est[16];	/* thread requests of workloops refused as stale (XNU: ESTALE): the placeholder change and the change it stands for; state is what the queue holds now (XNU writes it into ext[3]) */
	int nest;
	uint64_t dout, davail;		/* kevent_qos: the buffer in which the events of Mach ports bring their messages, and what is left of it */
};


/* Darwin's filters: -10 is EVFILT_USER (FreeBSD -11), -8 (Mach ports) and -12 (VM) have no counterpart */
static int
filter_from_darwin(int f)
{
	switch (f) {
	case -1: case -2: case -3: case -4: case -5: case -6: case -7: case -9:
		return (f);
	case -10:
		return (EVFILT_USER);
	case -13:
		return (EVFILT_WRITE);		/* EVFILT_SOCK: see darwin_kev_copyin */
	case -8:
		return (EVFILT_EMPTY);		/* EVFILT_MACHPORT: the slot is taken by mach_ipc.c */
	case -12: case -14:
		return (EVFILT_USER);		/* EVFILT_VM, EVFILT_MEMORYSTATUS: memory pressure never comes here; see darwin_kev_copyin */
	default:
		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: kevent filter %d is not implemented\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, f);
		return (0x7000);		/* unknown to the kernel: the change comes back as an EV_ERROR event */
	}
}

#define	DARWIN_EVFILT_SOCK_TAG	0x534f434bU	/* "SOCK": an EVFILT_WRITE that stands for an EVFILT_SOCK note */

static int
filter_to_darwin(int f)
{
	return (f == EVFILT_USER ? -10 : f == EVFILT_EMPTY ? -8 : f);
}

static uint32_t
timer_fflags_from_darwin(uint32_t f)
{
	uint32_t r = f & ~0x7;		/* NOTE_SECONDS 1 is the same; Darwin's USECONDS 2 and NSECONDS 4 are 4 and 8 here */

	if (f & 1) r |= NOTE_SECONDS;
	if (f & 2) r |= NOTE_USECONDS;
	if (f & 4) r |= NOTE_NSECONDS;
	return (r);
}


/*
 * The synchronisation of workloops (dispatch_sync on a busy workloop): a waiter makes EVFILT_WORKLOOP with NOTE_WL_SYNC_WAIT and its thread id as the ident, and the kernel keeps it until the owner wakes it
 * (NOTE_WL_SYNC_WAKE with the thread id of the waiter) or the waiter is ended (EV_DELETE with NOTE_WL_END_OWNERSHIP; ENOENT when it never waited).  A wake that comes first is kept (a "fake" waiter)
 * and the wait that follows returns at once.  The ownership of the workloop itself is not tracked: libdispatch keeps that state in userland.
 */
#define	NOTE_WL_SYNC_WAIT	0x4
#define	NOTE_WL_SYNC_WAKE	0x8
#define	NOTE_WL_END_OWNERSHIP	0x20
#define	SW_N	1024
/* A waiter (or owner) is one knote of XNU: it belongs to the workloop (the queue, udata of the change) of one process, and its ident is a thread port name.  Port names are only unique inside a process
 * (the main thread has the same name in every one), so the three together are the key.  Keyed by the ident alone, a wake that one process left for its thread ended the wait of another process: that thread
 * went on as the owner of a queue that somebody else held, and libdispatch released the queue while it was still enqueued ("release of a locked queue"/corrupt state, in any client at a busy moment). */
static struct { bool used; pid_t pid; uint64_t wl, tid; int state; } sw_tab[SW_N];		/* state: 0 waiting, 1 woken (it has not run yet), 2 a wake that came first, 3 owner (woken and running), 4 cancelled */
static struct mtx sw_mtx;
MTX_SYSINIT(darwin_sw_mtx, &sw_mtx, "darwin wl sync", MTX_DEF);

/* returns 0, or ENOENT for an end that finds no waiter */
int darwin_wl_trace;
SYSCTL_INT(_kern_darwinator, OID_AUTO, wl_trace, CTLFLAG_RW, &darwin_wl_trace, 0, "log the workloop synchronisation (NOTE_WL_SYNC_WAIT/WAKE, END_OWNERSHIP)");

static int
darwin_wl_dump_sysctl(SYSCTL_HANDLER_ARGS)
{
	int v = 0, e, i, n = 0;

	e = sysctl_handle_int(oidp, &v, 0, req);
	if (e != 0 || req->newptr == NULL)
		return (e);
	mtx_lock(&sw_mtx);
	for (i = 0; i < SW_N; i++)
		if (sw_tab[i].used) {
			n++;
			printf("darwinator: wl entry %d: pid %d wl %#lx ident %#lx state %d\n", i, sw_tab[i].pid, (u_long)sw_tab[i].wl, (u_long)sw_tab[i].tid, sw_tab[i].state);
		}
	mtx_unlock(&sw_mtx);
	printf("darwinator: wl table: %d entries\n", n);
	darwin_wq_dump_all();
	return (0);
}
SYSCTL_PROC(_kern_darwinator, OID_AUTO, wl_dump, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, darwin_wl_dump_sysctl, "I", "write: print the table of workloop waiters");

static int
darwin_wl_sync(uint64_t tid, uint32_t fflags, uint16_t flags, uint64_t value, uint64_t udata)
{
	int i, free_i = -1, error = 0;
	pid_t pid = curthread->td_proc->p_pid;

	if (darwin_wl_trace && (fflags & NOTE_WL_SYNC_WAIT) != 0 && udata != 0) {		/* the queue of the wait (udata): its first words, where dq_state is */
		uint64_t q[12] = { 0 };

		if (copyin((void *)(uintptr_t)udata, q, sizeof q) == 0)
			printf("darwinator: wl queue %#lx: %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx\n", (u_long)udata, q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7], q[8], q[9]);
	}
	mtx_lock(&sw_mtx);
	if (darwin_wl_trace)
		printf("darwinator: %s[%d] tid %d: wl sync ident %#lx fflags %#x flags %#x value %#lx\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, curthread->td_tid, (u_long)tid, fflags, flags, (u_long)value);
	for (i = 0; i < SW_N; i++) {
		if (sw_tab[i].used && sw_tab[i].tid == tid && sw_tab[i].wl == udata && sw_tab[i].pid == pid)
			break;
		if (!sw_tab[i].used && free_i < 0)
			free_i = i;
	}
	if (i == SW_N)
		i = -1;
	if ((fflags & 0x100) != 0 && (fflags & NOTE_WL_SYNC_WAKE) != 0 && (flags & EV_DELETE) == 0) {
		/* NOTE_WL_IGNORE_ESTALE | DISCOVER_OWNER | SYNC_WAKE with the owner of the queue as the ident (libdispatch: _dispatch_event_loop_wait_for_ownership, before the wait): the waiter tells the kernel
		 * who owns the queue.  It wakes nobody; it makes the knote of the owner, which the end of its ownership (EV_DELETE) finds later (without it that end is ENOENT and libdispatch stops).
		 * Taken as a wake it woke an owner that was waiting for something else. */
		if (i < 0 && free_i >= 0) { sw_tab[free_i].used = true; sw_tab[free_i].pid = pid; sw_tab[free_i].wl = udata; sw_tab[free_i].tid = tid; sw_tab[free_i].state = 3; }
	} else if ((flags & EV_DELETE) != 0 && (fflags & NOTE_WL_SYNC_WAKE) != 0) {		/* the end: the knote of the waiter (or of the owner that it became) goes */
		if (value != 0) {		/* the owner ends its ownership (it passes the state of the queue that it knew; a waiter that is cancelled passes 0) */
			if (i >= 0 && sw_tab[i].state != 0) sw_tab[i].used = false;
		} else if (i < 0)
			error = (fflags & 0x20) != 0 ? 0 : ENOENT;	/* END_OWNERSHIP of a thread that owns the queue without a wait of its own: nothing to remove, no error */
		else if (sw_tab[i].state == 0) { sw_tab[i].state = 4; wakeup(sw_tab); }	/* cancelled while it waits: it goes out without ownership */
		else sw_tab[i].used = false;
	} else if ((fflags & NOTE_WL_SYNC_WAKE) != 0) {					/* a wake: the waiter goes on and its knote stays until the end; with no waiter yet the wake is kept */
		if (i >= 0 && sw_tab[i].state == 0) { sw_tab[i].state = 1; wakeup(sw_tab); }
		else if (i >= 0 && sw_tab[i].state == 3) sw_tab[i].state = 2;		/* a knote that is left from an ownership, and the wake is for the wait that comes next: kept (a wake that is ignored here is lost, the wait never ends) */
		else if (i < 0 && free_i >= 0) { sw_tab[free_i].used = true; sw_tab[free_i].pid = pid; sw_tab[free_i].wl = udata; sw_tab[free_i].tid = tid; sw_tab[free_i].state = 2; }
	} else if ((fflags & NOTE_WL_SYNC_WAIT) != 0) {					/* the wait */
		if (i >= 0 && sw_tab[i].state == 2) sw_tab[i].state = 3;			/* the wake came first: owner now */
		else if (free_i >= 0 || i >= 0) {
			if (i < 0) { i = free_i; sw_tab[i].used = true; sw_tab[i].pid = pid; sw_tab[i].wl = udata; sw_tab[i].tid = tid; }
			sw_tab[i].state = 0;
			while (sw_tab[i].state == 0 && sw_tab[i].used) {
				int e = msleep(sw_tab, &sw_mtx, PCATCH, "wlsync", hz / 4);

				if (darwin_wl_trace)
					printf("darwinator: %s[%d] tid %d: wl wait ident %#lx slept: %d state %d\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, curthread->td_tid, (u_long)tid, e, sw_tab[i].state);
				if (e == EINTR || e == ERESTART) {
					/* the wait is left only for a reason that is real: a signal for the thread, or the process that stops or ends (kevent_id then returns EINTR; libdispatch asks again).
					 * Any other interruption of the sleep (it comes with nothing pending) is not one: a success would let libdispatch run on with a queue that somebody else owns, EINTR makes it abort. */
					struct proc *p = curthread->td_proc;
					bool real = SIGPENDING(curthread) || (p->p_flag & (P_WEXIT | P_SINGLE_EXIT | P_STOPPED_SIG | P_STOPPED_SINGLE | P_STOPPED_TRACE)) != 0;

					if (darwin_debug >= 1)
						printf("darwinator: %s[%d]: workloop wait interrupted (%d), %s: pflag %#x tdflags %#x\n", p->p_comm, p->p_pid, e, real ? "real" : "spurious", p->p_flag, curthread->td_flags);
					if (real) {
						error = EINTR;
						break;
					}
				}
			}
			if (sw_tab[i].state == 1) sw_tab[i].state = 3;			/* woken: the knote of the owner stays */
			else sw_tab[i].used = false;					/* cancelled or interrupted */
		}
	}
	mtx_unlock(&sw_mtx);
	if (error != 0)
		printf("darwinator: %s[%d] tid %d: wl sync ident %#lx fflags %#x flags %#x value %#lx: error %d (entry %d)\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, curthread->td_tid, (u_long)tid, fflags, flags, (u_long)value, error, i);
	return (error);
}

/* the knotes of a process go with it (a wake that was kept must not meet the next process with this pid) */
void
darwin_wl_sync_exit(struct proc *p)
{
	int i;

	mtx_lock(&sw_mtx);
	for (i = 0; i < SW_N; i++)
		if (sw_tab[i].used && sw_tab[i].pid == p->p_pid)
			sw_tab[i].used = false;
	mtx_unlock(&sw_mtx);
}

static int
darwin_kev_copyin(void *argp, struct kevent *kevp, int count)
{
	struct dkev_arg *a = argp;
	struct dkev d;
	int i, error;

	for (i = 0; i < count; i++) {
		uint64_t wl_estale = 0;		/* this change is a stale thread request that gets ESTALE back */
		uint32_t qos = 0;

		memset(&d, 0, sizeof(d));
		if (a->size == 72) {			/* kevent_qos_s: ident 0, filter 8, flags 10, qos 12, udata 16, fflags 24, xflags 28, data 32, ext[4] 40 */
			char raw[72];

			if ((error = copyin(a->in, raw, 72)) != 0)
				return (error);
			memcpy(&d.ident, raw, 8); memcpy(&d.filter, raw + 8, 2); memcpy(&d.flags, raw + 10, 2); memcpy(&d.udata, raw + 16, 8);
			memcpy(&d.fflags, raw + 24, 4); memcpy(&d.data, raw + 32, 8); memcpy(d.ext, raw + 40, 32);
			memcpy(&qos, raw + 12, 4);
		} else if ((error = copyin(a->in, &d, a->size)) != 0)
			return (error);
		a->in += a->size;
		if (darwin_wl_trace && (d.filter == -10 || (d.ident >> 32) == 0x57fffffe))
			printf("darwinator: chg filter %d ident %#lx flags %#x fflags %#x data %ld\n", d.filter, (u_long)d.ident, d.flags, d.fflags, (long)d.data);
		memset(&kevp[i], 0, sizeof(kevp[i]));
		kevp[i].ident = d.ident;
		kevp[i].filter = filter_from_darwin(d.filter);
		kevp[i].flags = d.flags & 0xff;		/* EV_UDATA_SPECIFIC (0x100) has no counterpart; 0x100 here means something else */
		if (a->errors_only)
			kevp[i].flags |= EV_RECEIPT;
		kevp[i].fflags = kevp[i].filter == EVFILT_TIMER ? timer_fflags_from_darwin(d.fflags) : d.fflags;
		kevp[i].data = d.data;
		if (kevp[i].filter == EVFILT_TIMER) {
			/* Darwin's timer: the unit of data is SECONDS 1, USECONDS 2, NSECONDS 4, MACHTIME 0x100 (nanoseconds here) or milliseconds; ABSOLUTE (0x8) says that data is a deadline: in the uptime
			 * clock (mach_absolute_time) with MACHTIME, else on the wall clock (libdispatch's DISPATCH_CLOCK_WALL: nanoseconds since the epoch); LEEWAY, CRITICAL, BACKGROUND and
			 * MACH_CONTINUOUS_TIME (0x10, 0x20, 0x40, 0x80) are hints.  FreeBSD's kqueue gets a time from now in nanoseconds. */
			struct timespec nowts;
			int64_t now, unit, rel;

			unit = (d.fflags & 0x100) ? 1 : (d.fflags & 1) ? 1000000000LL : (d.fflags & 2) ? 1000LL : (d.fflags & 4) ? 1 : 1000000LL;
			if ((d.fflags & 0x8) != 0) {
				if ((d.fflags & 0x100) != 0)
					now = darwin_mach_abs();
				else {
					nanotime(&nowts);
					now = (int64_t)nowts.tv_sec * 1000000000LL + nowts.tv_nsec;
				}
				rel = d.data * unit - now;
			} else
				rel = d.data * unit;
			kevp[i].fflags = NOTE_NSECONDS;
			kevp[i].data = rel > 0 ? rel : 1;
			{
				static int shown;

				if (darwin_debug >= 1 && shown < 600) {
					shown++;
					printf("darwinator: %s[%d]: timer change: ident %#lx flags %#x fflags %#x data %ld -> in %ld ns\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)d.ident, d.flags, d.fflags, (long)d.data, (long)kevp[i].data);
				}
			}
		}
		if (darwin_necp_trace >= 2 && d.filter != -8 && d.filter != -17)
			printf("darwinator: %s[%d]: kevent change: ident %#lx filter %d flags %#x fflags %#x data %ld\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)d.ident, d.filter, d.flags, d.fflags, (long)d.data);
		kevp[i].udata = (void *)d.udata;
		if (a->nchg < (int)nitems(a->chg)) {
			a->chg[a->nchg].ident = kevp[i].ident; a->chg[a->nchg].udata = d.udata; a->chg[a->nchg].filter = kevp[i].filter; a->chg[a->nchg].flags = d.flags;
			a->nchg++;
		}
		kevp[i].ext[0] = d.ext[0];
		kevp[i].ext[1] = d.ext[1];
		if (d.filter == -17 && (d.fflags & 0x1) != 0 && ((d.flags & EV_DELETE) != 0 || (d.flags & EV_DISABLE) == 0))			/* NOTE_WL_THREAD_REQUEST: a thread for the workloop (or back with EV_DELETE); with EV_DISABLE (and NOTE_WL_UPDATE_QOS) it is only an update of the QoS of a request that exists */
		{
			/* XNU checks the state of the queue (ext: address of dq_state, mask, expected value) before it takes a request: when the queue has been taken by a thread already the request is stale */
			uint64_t qs = 0;
			sx_xlock(&wl_tr_sx);
			/* XNU (filt_wlupdate) checks the state for the deletes too: libdispatch's ASYNC_LEAVE (EV_DELETE without NOTE_WL_IGNORE_ESTALE) expects ESTALE when the queue was enqueued again since, and then
			 * asks again; deleting anyway took away the new request of a queue that had work (dq_state ENQUEUED | DIRTY, no thread ever came: the Metal completion queue of a CAMetalLayer program stopped) */
			bool stale = darwin_wl_stale_check && d.ext[1] != 0 && d.ext[2] != 0 && copyin((void *)(uintptr_t)d.ext[1], &qs, 8) == 0 && (qs & d.ext[2] & ~0x700000000ULL) != (d.ext[3] & d.ext[2] & ~0x700000000ULL);	/* (the QoS bits are not part of staleness: a queue that got an override is still the one that the request was made for; dropping it lost the request and the sync waiters of the queue waited for ever) */

			if (darwin_debug >= 2)
				printf("darwinator: wl request %s %#lx fflags %#x flags %#x: ext addr %#lx mask %#lx want %#lx state %#lx\n", (d.flags & EV_DELETE) ? "delete" : "add", (u_long)d.ident, d.fflags, d.flags, (u_long)d.ext[1], (u_long)d.ext[2], (u_long)d.ext[3], (u_long)qs);
			if (stale && darwin_debug >= 2)
				printf("darwinator: stale thread request for the workloop %#lx: state %#lx mask %#lx want %#lx\n", (u_long)d.ident, (u_long)qs, (u_long)d.ext[2], (u_long)d.ext[3]);
			darwin_trlog(curthread, (d.flags & EV_DELETE) ? (stale ? 'd' : 'D') : (stale ? 'a' : 'A'), (int64_t)d.ident, qs, d.ext[2], d.ext[3]);
			if (!stale)
				darwin_wq_request(curthread, (int64_t)d.ident, d.udata, 0, (d.flags & EV_DELETE) == 0, d.ext[1], d.ext[2], d.ext[3]);
			else if ((d.fflags & 0x100 /* NOTE_WL_IGNORE_ESTALE */) == 0 && a->nest < (int)nitems(a->est)) {	/* the error comes back: a delete of a placeholder that is not there, turned into ESTALE on the way out */
				wl_estale = 0x57fffffd00000000ULL | (uint64_t)a->nest;
				a->est[a->nest].fake = wl_estale; a->est[a->nest].ident = d.ident; a->est[a->nest].udata = d.udata; a->est[a->nest].flags = d.flags;
				a->est[a->nest].fflags = d.fflags; a->est[a->nest].qos = qos;
				a->est[a->nest].eaddr = d.ext[1]; a->est[a->nest].emask = d.ext[2]; a->est[a->nest].state = qs;
				a->nest++;
			}
			sx_xunlock(&wl_tr_sx);
		}
		if (d.filter == -17 && (d.fflags & (NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE)) != 0) {		/* the synchronisation of a workloop: done here (it may sleep); the kqueue gets a change that has no effect */
			int serr = darwin_wl_sync(d.ident, d.fflags, d.flags, d.ext[1], d.udata);

			if (serr == EINTR)
				return (EINTR);

			kevp[i].filter = EVFILT_USER;
			kevp[i].ident = serr == 0 ? 0x57ffffff00000000ULL : 0x57fffffe00000000ULL;
			kevp[i].flags = (serr == 0 ? EV_ADD | EV_DISABLE : EV_DELETE) | (a->errors_only ? EV_RECEIPT : 0);	/* ENOENT: deleting what is not there gives it back as the error */
			kevp[i].fflags = 0;
			kevp[i].data = 0;
		} else
		if (d.filter == -17 && wl_estale != 0) {
			kevp[i].filter = EVFILT_USER;
			kevp[i].ident = wl_estale;
			kevp[i].flags = EV_DELETE | (a->errors_only ? EV_RECEIPT : 0);
			kevp[i].fflags = 0;
			kevp[i].data = 0;
		} else
		if (d.filter == -17) {			/* EVFILT_WORKLOOP: the requests on a workloop (thread request, ownership) mean nothing here; a disabled EVFILT_USER takes their place, so that adds and deletes balance */
			kevp[i].filter = EVFILT_USER;
			kevp[i].ident = 0x57ffffff00000000ULL;			/* always the same disabled knote: an add that is repeated changes nothing and a delete never finds nothing */
			kevp[i].flags = EV_ADD | EV_DISABLE | (a->errors_only ? EV_RECEIPT : 0);
			kevp[i].fflags = 0;
			kevp[i].data = 0;
		}
		if (d.filter == -12 || d.filter == -14) {	/* accepted and silent: a disabled EVFILT_USER takes the place (libdispatch crashes on the error of a memory pressure source) */
			kevp[i].filter = EVFILT_USER;
			kevp[i].ident = 0x57ffffff00000000ULL;
			kevp[i].flags = EV_ADD | EV_DISABLE | (a->errors_only ? EV_RECEIPT : 0);
			kevp[i].fflags = 0;
			kevp[i].data = 0;
		}
		if (d.filter == -13) {			/* EVFILT_SOCK (connection events; Network.framework registers it on every socket and waits for NOTE_CONNECTED): done with an EVFILT_WRITE that fires once, tagged in ext[3] so that darwin_kev_copyout turns it back (NOTE_CONNECTED); NOTE_CONNRESET, READCLOSED, DISCONNECTED... are seen by the EVFILT_READ the program has as well */
			kevp[i].filter = EVFILT_WRITE;
			kevp[i].ident = d.ident;
			kevp[i].flags = (d.flags & (EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE | EV_RECEIPT)) | ((d.flags & EV_ADD) != 0 ? EV_ONESHOT : 0);
			kevp[i].fflags = 0;
			kevp[i].data = 0;
			kevp[i].ext[3] = DARWIN_EVFILT_SOCK_TAG;
		}
		if (d.filter == -8) {			/* EVFILT_MACHPORT: the port, found now, goes with the change; the options of the receive in ext[3] */
			kevp[i].ext[3] = d.fflags;
			kevp[i].fflags = 0;
			if (d.flags & EV_ADD) {
				void *port = darwin_mach_port_for_event(curthread, (uint32_t)d.ident);

				if (darwin_debug >= 1)
					printf("darwinator: %s[%d]: EVFILT_MACHPORT add for name %#lx: %s (options %#x, flags %#x, udata %#lx)\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)d.ident, port ? "found" : "no receive right with this name", d.fflags, d.flags, (u_long)d.udata);
				if (port == NULL)
					printf("darwinator: %s[%d]: EVFILT_MACHPORT add for name %#lx: NO receive right\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)d.ident);
				if (port == NULL)
					kevp[i].filter = 0x7000;	/* no such port (or no receive right): the change comes back as an error */
				else
					kevp[i].ext[2] = (uint64_t)(uintptr_t)port;
			}
		}
	}
	return (0);
}

static int
darwin_kev_copyout(void *argp, struct kevent *kevp, int count)
{
	struct dkev_arg *a = argp;
	struct dkev d;
	int i, error;

	for (i = 0; i < count; i++) {
		if (a->errors_only && (kevp[i].flags & EV_ERROR) != 0 && kevp[i].data == 0)
			continue;		/* a change that went well: a Mac says nothing */
		if (darwin_debug >= 1 && (kevp[i].flags & EV_ERROR) != 0)
			printf("darwinator: %s[%d]: kevent error event: ident %#lx filter %d flags %#x fflags %#x data %ld udata %p\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)kevp[i].ident, kevp[i].filter, kevp[i].flags, kevp[i].fflags, (long)kevp[i].data, kevp[i].udata);
		if (darwin_debug >= 1 && (kevp[i].flags & EV_ONESHOT) != 0 && kevp[i].filter != EVFILT_EMPTY)
			printf("darwinator: %s[%d]: one-shot event out: ident %#lx filter %d flags %#x fflags %#x data %ld udata %p\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)kevp[i].ident, filter_to_darwin(kevp[i].filter), kevp[i].flags, kevp[i].fflags, (long)kevp[i].data, kevp[i].udata);
		uint32_t qos = 0;
		size_t extlen = 16;			/* ext[2] and ext[3] are given back for an ESTALE only */

		memset(&d, 0, sizeof(d));
		d.ident = kevp[i].ident;
		d.filter = filter_to_darwin(kevp[i].filter);
		d.flags = kevp[i].flags;
		d.fflags = kevp[i].fflags;
		d.data = kevp[i].data;
		d.udata = (uint64_t)kevp[i].udata;
		d.ext[0] = kevp[i].ext[0];
		d.ext[1] = kevp[i].ext[1];
		if (kevp[i].filter == EVFILT_WRITE && kevp[i].ext[3] == DARWIN_EVFILT_SOCK_TAG && (kevp[i].flags & EV_ERROR) == 0) {	/* the socket is connected (or has failed to: the next read says so) */
			d.filter = -13; d.fflags = 0x800 /* NOTE_CONNECTED */; d.data = 0; d.ext[0] = d.ext[1] = 0;
		}
		if ((kevp[i].flags & EV_ERROR) != 0 && kevp[i].filter == EVFILT_USER && (kevp[i].ident >> 32) == 0x57fffffdULL) {	/* a stale thread request of a workloop: ESTALE on the change as it was given */
			int q;

			for (q = 0; q < a->nest; q++)
				if (a->est[q].fake == kevp[i].ident) {
					/* XNU gives the change back as it was, with the state that it found in ext[3]: libdispatch's handler of the error (_dispatch_kevent_workloop_drain_error)
					 * takes an ESTALE only with NOTE_WL_THREAD_REQUEST in fflags and the address and mask in ext[1] and ext[2] (else: "Unexpected error from kevent"), and decides from ext[3] what to do */
					d.ident = a->est[q].ident; d.filter = -17; d.flags = a->est[q].flags | EV_ERROR; d.data = 70 /* ESTALE */; d.udata = a->est[q].udata;
					d.fflags = a->est[q].fflags; qos = a->est[q].qos;
					d.ext[0] = 0; d.ext[1] = a->est[q].eaddr; d.ext[2] = a->est[q].emask; d.ext[3] = a->est[q].state;
					extlen = 32;
					break;
				}
		} else
		if ((kevp[i].flags & EV_ERROR) != 0) {		/* an error: the flags of the change that failed, with EV_ERROR (as XNU gives it) */
			int q;

			for (q = 0; q < a->nchg; q++)
				if (a->chg[q].ident == kevp[i].ident && a->chg[q].filter == kevp[i].filter && a->chg[q].udata == (uint64_t)kevp[i].udata) {
					d.flags = a->chg[q].flags | EV_ERROR;
					break;
				}
			if (kevp[i].data == ENOENT && (d.flags & EV_DELETE) != 0) {	/* a delete of a note that is gone already (a port that died takes its notes with it): libdispatch aborts ("Unregistration failed") on the error, the Mac says nothing */
				if (a->errors_only)
					continue;
				d.data = 0;
			}
		}
		if (kevp[i].filter == EVFILT_PROC)		/* the same for a process watched with NOTE_EXIT (libxpc and libnotify watch their daemons): a one-shot event without EV_UDATA_SPECIFIC makes libdispatch delete the note again (\"Unregistration failed\": every client of a daemon that exited died with it) */
			d.flags |= 0x0100;
		if (kevp[i].filter == EVFILT_EMPTY)		/* EVFILT_MACHPORT: the notes are made with EV_UDATA_SPECIFIC by libdispatch (the flag has no counterpart here, so it is not kept): an event comes back with it, else libdispatch takes a one-shot note as one without it and deletes it again (ENOENT crashed it) */
			d.flags |= 0x0100;
		if (kevp[i].filter == EVFILT_EMPTY && (kevp[i].flags & EV_EOF) != 0)		/* a port that died: EV_VANISHED | EV_DELETE, as XNU gives it */
			d.flags = (d.flags & ~(uint16_t)EV_EOF) | 0x0200 /* EV_VANISHED */ | EV_DELETE;
		if (kevp[i].filter == EVFILT_EMPTY) {		/* EVFILT_MACHPORT: with MACH_RCV_MSG the message comes with the event (ext[0]: where, ext[1]: its size, fflags: the result of the receive) */
			uint32_t opt = (uint32_t)kevp[i].ext[3], got = 0;
			uint64_t buf = kevp[i].ext[0];
			uint32_t bsz = (uint32_t)kevp[i].ext[1];
			bool fromdout = false;
			int kr;

			d.fflags = 0;
			d.ext[0] = d.ext[1] = 0;
			if ((opt & 0x2) != 0 && (kevp[i].flags & EV_EOF) == 0) {
				if (buf == 0) { buf = a->dout; bsz = (uint32_t)MIN(a->davail, (uint64_t)0x7fffffff); fromdout = true; }
				kr = buf != 0 ? darwin_mach_event_receive(curthread, (uint32_t)kevp[i].ident, opt, buf, bsz, &got) : 0x10004004;
				d.fflags = (uint32_t)kr;
				d.ext[0] = buf; d.ext[1] = got;
				if (kr == 0 && fromdout) {
					uint64_t adv = ((uint64_t)got + 7) & ~7ULL;

					a->dout += adv; a->davail -= MIN(adv, a->davail);
				}
			}
		}
		if (darwin_debug >= 2 || (darwin_debug >= 1 && d.filter == -8))
			printf("darwinator: %s[%d]: event out: ident %#lx filter %d flags %#x fflags %#x data %#lx udata %#lx ext %#lx %#lx\n", curthread->td_proc->p_comm, curthread->td_proc->p_pid, (u_long)d.ident, d.filter, d.flags, d.fflags, (u_long)d.data, (u_long)d.udata, (u_long)d.ext[0], (u_long)d.ext[1]);
		if (a->size == 72) {
			char raw[72];

			memset(raw, 0, sizeof(raw));
			memcpy(raw, &d.ident, 8); memcpy(raw + 8, &d.filter, 2); memcpy(raw + 10, &d.flags, 2); memcpy(raw + 16, &d.udata, 8);
			memcpy(raw + 12, &qos, 4);
			memcpy(raw + 24, &d.fflags, 4); memcpy(raw + 32, &d.data, 8); memcpy(raw + 40, d.ext, extlen);
			error = copyout(raw, a->out, 72);
		} else
			error = copyout(&d, a->out, a->size);
		if (error != 0)
			return (error);
		a->out += a->size;
		a->nout++;
	}
	return (0);
}

static int
darwin_kevent_common(struct thread *td, int kq, char *chg, int nchg, char *evt, int nevt, const void *utimeout,
    size_t size)
{
	struct dkev_arg a = { .in = chg, .out = evt, .size = size };
	struct kevent_copyops ops = { .arg = &a, .k_copyout = darwin_kev_copyout, .k_copyin = darwin_kev_copyin,
	    .kevent_size = sizeof(struct kevent) };
	struct timespec ts, *tsp = NULL;
	int error;

	if (utimeout != NULL) {
		error = copyin(utimeout, &ts, sizeof(ts));
		if (error != 0)
			return (error);
		tsp = &ts;
	}
	return (kern_kevent(td, kq, nchg, nevt, &ops, tsp));
}

static int
darwin_kevent(struct thread *td, struct darwin_args *uap)
{
	return (darwin_kevent_common(td, (int)uap->a[0], (char *)uap->a[1], (int)uap->a[2], (char *)uap->a[3],
	    (int)uap->a[4], (const void *)uap->a[5], 32));
}

static int
darwin_kevent64(struct thread *td, struct darwin_args *uap)
{
	return (darwin_kevent_common(td, (int)uap->a[0], (char *)uap->a[1], (int)uap->a[2], (char *)uap->a[3],
	    (int)uap->a[4], (const void *)uap->a[6], 48));
}


/* kevent_qos(fd, changelist, nchanges, eventlist, nevents, data_out, data_available, flags) and kevent_id(id, ... same): the events are 72 bytes; fd -1 and the ids of workloops are
 * kqueues of the process that are made when first used (a descriptor that the program does not know of).  There is no timeout: KEVENT_FLAG_IMMEDIATE (1) asks not to wait. */
/*
 * The kqueues of a process, by id (-1: the one of the workqueue; any other number: the address of a workloop that libdispatch made).  Each process has its own table without a limit: it was one table
 * of 1024 slots for the whole system, and a session of the desktop (every app and daemon makes a kqueue for each workloop that it ever used, CoreImage and AppKit make many) filled it up: kevent_id
 * then failed with EMFILE and libdispatch aborted ("Unexpected error from kevent", errno 24: the Cocoa Finder died of SIGILL at _dispatch_kq_poll once in half an hour).  The kqueue of an id is made
 * once: a thread that finds another one making it waits for it (it was made after the lock was dropped, so two threads that used a new id at the same time each made one, the second replaced the
 * first, and the knotes of the first went into a kqueue that nobody knew any more: a source that stood for one of them never fired).
 */
struct kqent {
	LIST_ENTRY(kqent) link;
	int64_t	id;
	int	fd;		/* -1: being made by a thread */
	int	use;		/* the threads in a call that uses fd, and those that wait for it to be made */
	bool	dead;		/* making it failed: left the table, freed by the last that waits */
};
#define	KQ_BUCKETS	64
struct kqproc {
	LIST_ENTRY(kqproc) link;
	struct proc *p;
	pid_t	pid;
	int	n;
	LIST_HEAD(, kqent) b[KQ_BUCKETS];
};
static LIST_HEAD(, kqproc) kq_procs = LIST_HEAD_INITIALIZER(kq_procs);
static struct mtx kq_mtx;
MTX_SYSINIT(darwin_kq, &kq_mtx, "darwin kq", MTX_DEF);
static MALLOC_DEFINE(M_DARWIN_KQ, "darwin_kq", "darwinator kqueues of workloops");

static struct kqproc *
kqp_find(struct proc *p, bool create)
{
	struct kqproc *kp;
	int i;

	LIST_FOREACH(kp, &kq_procs, link)
		if (kp->p == p && kp->pid == p->p_pid)
			return (kp);
	if (!create)
		return (NULL);
	if ((kp = malloc(sizeof(*kp), M_DARWIN_KQ, M_NOWAIT | M_ZERO)) == NULL)
		return (NULL);
	kp->p = p; kp->pid = p->p_pid;
	for (i = 0; i < KQ_BUCKETS; i++)
		LIST_INIT(&kp->b[i]);
	LIST_INSERT_HEAD(&kq_procs, kp, link);
	return (kp);
}

static struct kqent *
kqe_find(struct kqproc *kp, int64_t id)
{
	struct kqent *e;

	LIST_FOREACH(e, &kp->b[((uint64_t)id >> 4) % KQ_BUCKETS], link)
		if (e->id == id)
			return (e);
	return (NULL);
}

/* the kqueue of the id, made when it is first used; with the call that uses fd counted in e->use (kq_done ends it).  ENOMEM is what libdispatch retries. */
static int
kq_for(struct thread *td, int64_t id, struct kqent **ep)
{
	struct proc *p = td->td_proc;
	struct kqproc *kp;
	struct kqent *e;
	struct kqueue_args ka;
	int error;

	mtx_lock(&kq_mtx);
	for (;;) {
		if ((kp = kqp_find(p, true)) == NULL) {
			mtx_unlock(&kq_mtx);
			return (ENOMEM);
		}
		if ((e = kqe_find(kp, id)) == NULL)
			break;
		e->use++;
		if (e->fd >= 0) {
			*ep = e;
			mtx_unlock(&kq_mtx);
			return (0);
		}
		(void)msleep(e, &kq_mtx, 0, "darwkq", 0);		/* another thread is making it */
		e->use--;
		if (e->dead && e->use == 0)
			free(e, M_DARWIN_KQ);
	}
	if ((e = malloc(sizeof(*e), M_DARWIN_KQ, M_NOWAIT | M_ZERO)) == NULL) {
		mtx_unlock(&kq_mtx);
		return (ENOMEM);
	}
	e->id = id; e->fd = -1;
	LIST_INSERT_HEAD(&kp->b[((uint64_t)id >> 4) % KQ_BUCKETS], e, link);
	kp->n++;
	mtx_unlock(&kq_mtx);
	error = sys_kqueue(td, &ka);
	mtx_lock(&kq_mtx);
	if (error == 0) {
		e->fd = td->td_retval[0];
		e->use++;
		*ep = e;
	} else {
		LIST_REMOVE(e, link);
		kp->n--;
		e->dead = true;
	}
	wakeup(e);
	if (error != 0 && e->use == 0)
		free(e, M_DARWIN_KQ);
	mtx_unlock(&kq_mtx);
	return (error);
}

static void
kq_done(struct kqent *e)
{
	mtx_lock(&kq_mtx);
	e->use--;
	mtx_unlock(&kq_mtx);
}

/* the process is gone: its kqueues (closed by the exit) are forgotten */
void
darwin_kq_exit(struct proc *p)
{
	struct kqproc *kp;
	struct kqent *e;
	int i;

	mtx_lock(&kq_mtx);
	if ((kp = kqp_find(p, false)) != NULL) {
		LIST_REMOVE(kp, link);
		for (i = 0; i < KQ_BUCKETS; i++)
			while ((e = LIST_FIRST(&kp->b[i])) != NULL) {
				LIST_REMOVE(e, link);
				free(e, M_DARWIN_KQ);
			}
		free(kp, M_DARWIN_KQ);
	}
	mtx_unlock(&kq_mtx);
}

static int
darwin_kevent_qos_common(struct thread *td, struct darwin_args *uap, bool byid)
{
	int fd = byid ? 0 : (int)uap->a[0], error;
	struct kqent *ke = NULL;
	uint32_t flags = (uint32_t)uap->a[7];
	struct timespec zero = { 0, 0 };
	struct dkev_arg a = { .in = (char *)uap->a[1], .out = (char *)uap->a[3], .size = 72 };
	uint64_t davail0 = 0;
	int nev;
	struct kevent_copyops ops = { .arg = &a, .k_copyout = darwin_kev_copyout, .k_copyin = darwin_kev_copyin, .kevent_size = sizeof(struct kevent) };

	if (darwin_debug >= 2) {
		int16_t f0 = 0, fl0 = 0;
		uint32_t ff0 = 0;
		uint64_t id0 = 0;
		int c;

		for (c = 0; c < (int)uap->a[2] && c < 4; c++) {
			(void)copyin(a.in + c * 72 + 8, &f0, sizeof(f0));
			(void)copyin(a.in + c * 72 + 10, &fl0, sizeof(fl0));
			(void)copyin(a.in + c * 72 + 24, &ff0, sizeof(ff0));
			(void)copyin(a.in + c * 72, &id0, sizeof(id0));
			printf("darwinator: %s[%d]: kevent_%s(%#lx, nchanges %d, nevents %d, flags %#x): change %d: ident %#lx filter %d flags %#x fflags %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, byid ? "id" : "qos", (u_long)uap->a[0], (int)uap->a[2], (int)uap->a[4], flags, c, (u_long)id0, f0, fl0, ff0);
		}
	}
	if (byid || fd == -1) {
		if ((error = kq_for(td, byid ? (int64_t)uap->a[0] : -1, &ke)) != 0) {
			if (error != ENOMEM || darwin_debug >= 1)
				printf("darwinator: %s[%d]: kevent_%s: no kqueue for the id %#lx: %d\n", td->td_proc->p_comm, td->td_proc->p_pid, byid ? "id" : "qos", (u_long)uap->a[0], error);
			return (error);
		}
		fd = ke->fd;
	}
	if (uap->a[5] != 0 && uap->a[6] != 0 && copyin((void *)uap->a[6], &davail0, sizeof(davail0)) == 0) {
		a.dout = uap->a[5]; a.davail = davail0;
	}
	/* KEVENT_FLAG_ERROR_EVENTS (2): the list only takes the errors of the changes, no events; and the events of the kqueue of the workqueue (fd -1) go to the threads of the pool only, never to a caller */
	a.errors_only = (flags & 2) != 0;
	nev = (!byid && (int)uap->a[0] == -1 && !a.errors_only) ? 0 : (int)uap->a[4];
	if (a.errors_only)
		nev = MAX(nev, (int)uap->a[2]);		/* room for a receipt of each change; the calls that bring only errors do not wait */
	error = kern_kevent(td, fd, (int)uap->a[2], nev, &ops, (flags & 1) || a.errors_only ? &zero : NULL);
	if (ke != NULL)
		kq_done(ke);
	if (error == 0 && a.errors_only)
		td->td_retval[0] = a.nout;
	if (a.dout != 0 && a.davail != davail0)
		(void)copyout(&a.davail, (void *)uap->a[6], sizeof(a.davail));
	if (error == 0 && (byid || (int)uap->a[0] == -1) && (int)uap->a[2] > 0)
		darwin_wq_note(td);		/* sources were added to the kqueue of the workqueue: a thread of the pool has to look at it */
	if (error != 0 && (darwin_debug >= 1 || error != EINTR))
		printf("darwinator: %s[%d]: kevent_%s(%d, nchanges %d, nevents %d, flags %#x) failed: %d\n", td->td_proc->p_comm, td->td_proc->p_pid, byid ? "id" : "qos", fd, (int)uap->a[2], (int)uap->a[4], flags, error);
	return (error);
}

/* the events of the kqueue of the workqueue for a thread of the pool: its changes (kevent list) are applied, up to nout events come back in the memory at out (on the stack of the thread), the messages of the Mach ports in the buffer at dout */
int
darwin_wq_kevent(struct thread *td, int64_t kqid, uint64_t in, int nin, uint64_t out, int nout, uint64_t dout, uint64_t *davail, int *count)
{
	struct timespec zero = { 0, 0 };
	struct dkev_arg a = { .in = (char *)in, .out = (char *)out, .size = 72, .dout = dout, .davail = *davail };
	struct kevent_copyops ops = { .arg = &a, .k_copyout = darwin_kev_copyout, .k_copyin = darwin_kev_copyin, .kevent_size = sizeof(struct kevent) };
	struct kqent *ke;
	int error;

	*count = 0;
	if ((error = kq_for(td, kqid, &ke)) != 0)
		return (error);
	if (nin > 0 && nout == 0) {
		/* The return of a thread that brings changes only (WQOPS_THREAD_KEVENT_RETURN: libdispatch's deferred EV_DELETE / EV_ENABLE of the notes it served, and its thread requests).
		 * FreeBSD's kqueue_kevent ends the whole list at the first change that fails when there is no room for an error event (it returns the errno): the changes after it were never
		 * made.  A note whose EV_DELETE was dropped so stays in the kqueue with the udata of a unote that libdispatch frees right after (it frees it once it has handed the delete over),
		 * and the next event of that note (a change of the watched folder) writes into freed memory.  XNU gives every change its turn and has no use for the errors here: the list
		 * is taken in the receipt mode (every change gets its receipt, only errors come back, the ones of notes that are gone already are not even that), the receipts go over the changes
		 * that were read already (the position that they are written at never passes the one that is read) */
		a.errors_only = true;
		a.out = (char *)in;
		nout = nin;
	}
	error = kern_kevent(td, ke->fd, nin, nout, &ops, &zero);
	kq_done(ke);
	if (error == 0)
		*count = a.errors_only ? a.nout : td->td_retval[0];	/* (in the receipt mode td_retval is the number of receipts, not of events: a.nout is the errors that were written over the changes) */
	*davail = a.davail;
	return (error);
}

/* The ids of the workloops (kqueues made with kevent_id) of the process that have events now, for the threads of the pool that look for them: up to max, starting after *cursor (so that a
 * process with more than max of them gets all looked at in turn).  Without all, a kqueue with no event pending (the count that its lock protects, read here without it: a change that
 * comes just now is seen by the next look, the threads of the pool poll) is passed over: a process has hundreds of workloops (the Finder, NotificationCenter, ControlCenter) and
 * the threads looked at all of them every few milliseconds.  The caller asks for all of them now and then. */
int
darwin_wq_kq_ids(struct thread *td, int64_t *ids, int max, uint32_t *cursor, bool all)
{
	struct kqproc *kp;
	struct kqent *e;
	int i, n = 0;
	uint32_t pos = 0, start = *cursor;

	mtx_lock(&kq_mtx);
	if ((kp = kqp_find(td->td_proc, false)) == NULL) {
		mtx_unlock(&kq_mtx);
		return (0);
	}
	/* two passes over the table: the entries from the cursor on, then the ones before it */
	for (i = 0; i < 2 && n < max; i++) {
		int b;

		pos = 0;
		for (b = 0; b < KQ_BUCKETS && n < max; b++)
			LIST_FOREACH(e, &kp->b[b], link) {
				bool in_range = i == 0 ? pos >= start : pos < start;

				pos++;
				if (!in_range || e->fd < 0 || e->id == -1)
					continue;
				if (!all) {
					struct file *fp;

					if (fget_unlocked(td, e->fd, &cap_no_rights, &fp) != 0)
						continue;
					if (fp->f_type == DTYPE_KQUEUE && ((struct kqueue *)fp->f_data)->kq_count == 0) {
						fdrop(fp, td);
						continue;
					}
					fdrop(fp, td);
				}
				if (n < max) {
					ids[n++] = e->id;
					*cursor = pos;
				}
				if (n >= max)
					break;
			}
	}
	if (n < max)
		*cursor = 0;
	mtx_unlock(&kq_mtx);
	return (n);
}

static int darwin_kevent_qos(struct thread *td, struct darwin_args *uap) { return (darwin_kevent_qos_common(td, uap, false)); }
static int darwin_kevent_id(struct thread *td, struct darwin_args *uap) { return (darwin_kevent_qos_common(td, uap, true)); }

/* ---- signals ---- */

struct darwin_sigaction {	/* what the sigaction call takes: with the trampoline */
	uint64_t	handler;
	uint64_t	tramp;
	uint32_t	mask;
	int32_t		flags;
};

struct darwin_osigaction {	/* what it gives back */
	uint64_t	handler;
	uint32_t	mask;
	int32_t		flags;
};

static void
mask_from_darwin(uint32_t m, sigset_t *set)
{
	int i;

	SIGEMPTYSET(*set);
	for (i = 1; i <= 32; i++)
		if (m & (1U << (i - 1)))
			SIGADDSET(*set, i);
}

static uint32_t
mask_to_darwin(const sigset_t *set)
{
	uint32_t m = 0;
	int i;

	for (i = 1; i <= 32; i++)
		if (SIGISMEMBER(*set, i))
			m |= 1U << (i - 1);
	return (m);
}

static int
darwin_sigaction(struct thread *td, struct darwin_args *uap)
{
	struct darwin_sigaction dn;
	struct darwin_osigaction dold;
	struct sigaction nact, oact, *np = NULL;
	int error, sig = (int)uap->a[0];

	if (sig <= 0 || sig > 32)
		return (EINVAL);
	if (uap->a[1] != 0) {
		error = copyin((void *)uap->a[1], &dn, sizeof(dn));
		if (error != 0)
			return (error);
		memset(&nact, 0, sizeof(nact));
		nact.sa_handler = (void (*)(int))dn.handler;
		nact.sa_flags = dn.flags & 0xff;	/* SA_ONSTACK ... SA_SIGINFO have the same values; Darwin's SA_USERTRAMP and SA_64REGSET (0x100, 0x200) are internal */
		mask_from_darwin(dn.mask, &nact.sa_mask);
		np = &nact;
	}
	error = kern_sigaction(td, sig, np, &oact, 0);
	if (error != 0)
		return (error);
#ifdef __amd64__
	if (sig == SIGBUS && np != NULL)
		darwin_bus_catch(td->td_proc);
	if (np != NULL && nact.sa_handler == SIG_DFL)
		darwin_exc_rearm(td->td_proc);
#endif
	if (oact.sa_handler == (void (*)(int))DARWIN_EXC_CATCHER) {	/* ours, not the program's: it has the default */
		oact.sa_handler = SIG_DFL;
		oact.sa_flags = 0;
		SIGEMPTYSET(oact.sa_mask);
	}
	if (uap->a[2] != 0) {
		dold.handler = (uint64_t)oact.sa_handler;
		dold.mask = mask_to_darwin(&oact.sa_mask);
		dold.flags = oact.sa_flags & 0xff;
		error = copyout(&dold, (void *)uap->a[2], sizeof(dold));
	}
	return (error);
}

static int
darwin_sigsuspend(struct thread *td, struct darwin_args *uap)	/* the mask is the argument itself (32 bits) */
{
	sigset_t set;

	int error;
	static int shown;

	mask_from_darwin((uint32_t)uap->a[0], &set);
	error = kern_sigsuspend(td, set);
	if (darwin_debug >= 1 && shown < 12) {
		shown++;
		printf("darwinator: %s[%d]: sigsuspend(mask %#x) returned %d, pending %#x %#x %#x %#x, thread mask %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, (uint32_t)uap->a[0], error,
		    td->td_siglist.__bits[0], td->td_proc->p_siglist.__bits[0], td->td_sigmask.__bits[0], td->td_proc->p_sigacts->ps_sigignore.__bits[0], td->td_sigmask.__bits[0]);
	}
	return (error);
}

static int
darwin_sigpending(struct thread *td, struct darwin_args *uap)
{
	sigset_t pending;
	uint32_t m;
	struct proc *p = td->td_proc;

	PROC_LOCK(p);
	pending = td->td_siglist;
	SIGSETOR(pending, p->p_siglist);
	PROC_UNLOCK(p);
	m = mask_to_darwin(&pending);
	return (copyout(&m, (void *)uap->a[0], sizeof(m)));
}

/* ---- itimers: the structures are the same ---- */

static int
darwin_setitimer(struct thread *td, struct darwin_args *uap)
{
	struct itimerval nv, ov;
	int error;

	if (uap->a[1] == 0)
		return (EFAULT);
	error = copyin((void *)uap->a[1], &nv, sizeof(nv));
	if (error != 0)
		return (error);
	/* Darwin's timeval has a 32 bit tv_usec and four bytes of padding after it (not zero in what alarm() builds): FreeBSD's is 64 bits, and a garbage upper half made the call fail with EINVAL */
	nv.it_interval.tv_usec = (int32_t)nv.it_interval.tv_usec;
	nv.it_value.tv_usec = (int32_t)nv.it_value.tv_usec;
	error = kern_setitimer(td, (u_int)uap->a[0], &nv, &ov);
	if (error == 0 && uap->a[2] != 0)
		error = copyout(&ov, (void *)uap->a[2], sizeof(ov));
	return (error);
}

static int
darwin_getitimer(struct thread *td, struct darwin_args *uap)
{
	struct itimerval v;
	int error = kern_getitimer(td, (u_int)uap->a[0], &v);

	return (error != 0 ? error : copyout(&v, (void *)uap->a[1], sizeof(v)));
}

/* ---- AF_INET6: the family byte of a socket address is 30 on Darwin, 28 here ---- */

static int
darwin_sockaddr_in(struct thread *td, struct darwin_args *uap, struct sockaddr **sa)
{
	struct sockaddr *s;
	int error;

	error = getsockaddr(&s, (const struct sockaddr *)uap->a[1], (size_t)uap->a[2]);
	if (error != 0)
		return (error);
	if (s->sa_family == DARWIN_AF_INET6)
		s->sa_family = AF_INET6;
	*sa = s;
	return (0);
}

static int
darwin_bind(struct thread *td, struct darwin_args *uap)
{
	struct sockaddr *sa;
	int error = darwin_sockaddr_in(td, uap, &sa);

	if (error != 0)
		return (error);
	error = kern_bindat(td, AT_FDCWD, (int)uap->a[0], sa);
	free(sa, M_SONAME);
	return (error);
}

/*
 * A non-blocking TCP connect that is refused while connect() still runs (the loopback interface handles the reset at once): FreeBSD answers ECONNREFUSED, XNU
 * always answers EINPROGRESS and leaves the refusal on the socket (2000 of 2000 on macOS 26.7.2 hardware; FreeBSD 14 refused 211 of 2000 at once).
 */
static int
darwin_connect_later(struct thread *td, int fd, int error)
{
	struct file *fp;
	struct socket *so;
	cap_rights_t rights;

	if (error != ECONNREFUSED || getsock(td, fd, cap_rights_init_one(&rights, CAP_CONNECT), &fp) != 0)
		return (error);
	so = fp->f_data;
	if ((fp->f_flag & FNONBLOCK) != 0 && so->so_type == SOCK_STREAM &&
	    (so->so_proto->pr_domain->dom_family == AF_INET || so->so_proto->pr_domain->dom_family == AF_INET6)) {
		SOCK_LOCK(so);
		so->so_error = error;
		SOCK_UNLOCK(so);
		sorwakeup(so);
		sowwakeup(so);
		error = EINPROGRESS;
	}
	fdrop(fp, td);
	return (error);
}

static int
darwin_connect(struct thread *td, struct darwin_args *uap)
{
	struct sockaddr *sa;
	int error;

	if (nxnu_is_agent(td, (int)uap->a[0]))
		return (nxnu_agent_connect(td, (int)uap->a[0], (const void *)uap->a[1], (uint32_t)uap->a[2]));
	if ((error = darwin_sockaddr_in(td, uap, &sa)) != 0)
		return (error);
	if ((error = darwin_necp_socket_check(td, (int)uap->a[0], sa)) != 0) {
		free(sa, M_SONAME);
		return (error);
	}
	error = darwin_connect_later(td, (int)uap->a[0], kern_connectat(td, AT_FDCWD, (int)uap->a[0], sa));
	free(sa, M_SONAME);
	return (error);
}

/*
 * connectx (447)(socket, endpoints, associd, flags, iov, iovcnt, *len, *connid) and disconnectx (448)(socket, associd, connid): Network.framework connects with it.  The endpoints
 * are { srcif (u32), srcaddr, srcaddrlen, dstaddr, dstaddrlen }; the source address is bound first, the data of the vectors is written after a connect that finished (a connect
 * that is still in progress sends none: *len is 0).  There is one connection per socket, its id is 1.
 */
static int
darwin_connectx(struct thread *td, struct darwin_args *uap)
{
	struct { uint32_t srcif, pad0; uint64_t src; uint32_t srclen, pad1; uint64_t dst; uint32_t dstlen, pad2; } ep;
	struct sockaddr *sa;
	int fd = (int)uap->a[0], error;
	uint32_t iovcnt = (uint32_t)uap->a[5];
	uint64_t lenp = uap->a[6], connp = uap->a[7];

	if (uap->a[1] == 0 || copyin((void *)uap->a[1], &ep, sizeof(ep)) != 0)
		return (EFAULT);
	if (ep.src != 0 && ep.srclen != 0) {
		if ((error = getsockaddr(&sa, (const struct sockaddr *)ep.src, ep.srclen)) != 0)
			return (error);
		if (sa->sa_family == DARWIN_AF_INET6)
			sa->sa_family = AF_INET6;
		error = kern_bindat(td, AT_FDCWD, fd, sa);
		free(sa, M_SONAME);
		if (error != 0)
			return (error);
	}
	if (ep.dst == 0 || ep.dstlen == 0)
		return (EINVAL);
	if ((error = getsockaddr(&sa, (const struct sockaddr *)ep.dst, ep.dstlen)) != 0)
		return (error);
	if (sa->sa_family == DARWIN_AF_INET6)
		sa->sa_family = AF_INET6;
	if ((error = darwin_necp_socket_check(td, fd, sa)) == 0)
		error = darwin_connect_later(td, fd, kern_connectat(td, AT_FDCWD, fd, sa));
	free(sa, M_SONAME);
	if (error == EINPROGRESS) {
		uint64_t zero = 0;

		if (lenp != 0)
			(void)copyout(&zero, (void *)lenp, sizeof(zero));
	} else if (error == 0 && iovcnt > 0 && uap->a[4] != 0) {
		struct uio *auio;
		size_t done = 0;

		if (copyinuio((const struct iovec *)uap->a[4], iovcnt, &auio) == 0) {
			if (kern_writev(td, fd, auio) == 0)
				done = td->td_retval[0];
			free(auio, M_IOV);
		}
		if (lenp != 0) {
			uint64_t v = done;

			(void)copyout(&v, (void *)lenp, sizeof(v));
		}
	}
	if ((error == 0 || error == EINPROGRESS) && connp != 0) {
		uint32_t id = 1;

		(void)copyout(&id, (void *)connp, sizeof(id));
	}
	td->td_retval[0] = 0;
	return (error);
}

static int
darwin_disconnectx(struct thread *td, struct darwin_args *uap)
{
	return (kern_shutdown(td, (int)uap->a[0], SHUT_RDWR));
}

/* after a call that gave an address back (accept, getsockname, getpeername, recvfrom): family 28 -> 30 */
static void
darwin_fix_family_out(void *uaddr, void *ulen)
{
	uint32_t len;
	uint8_t fam;

	if (uaddr == NULL || ulen == NULL || copyin(ulen, &len, sizeof(len)) != 0 || len < 2)
		return;
	if (copyin((char *)uaddr + 1, &fam, 1) == 0 && fam == AF_INET6) {
		fam = DARWIN_AF_INET6;
		(void)copyout(&fam, (char *)uaddr + 1, 1);
	}
}

static int
darwin_accept(struct thread *td, struct darwin_args *uap)
{
	int error = sys_accept(td, (struct accept_args *)uap);

	if (error == 0)
		darwin_fix_family_out((void *)uap->a[1], (void *)uap->a[2]);
	return (error);
}

static int
darwin_getsockname(struct thread *td, struct darwin_args *uap)
{
	int error = sys_getsockname(td, (struct getsockname_args *)uap);

	if (error == 0)
		darwin_fix_family_out((void *)uap->a[1], (void *)uap->a[2]);
	return (error);
}

static int
darwin_getpeername(struct thread *td, struct darwin_args *uap)
{
	int error = sys_getpeername(td, (struct getpeername_args *)uap);

	if (error == 0)
		darwin_fix_family_out((void *)uap->a[1], (void *)uap->a[2]);
	return (error);
}

static int
darwin_recvfrom(struct thread *td, struct darwin_args *uap)
{
	int error;

	if (nxnu_is_kev(td, (int)uap->a[0]) || nxnu_is_agent(td, (int)uap->a[0]) || nxnu_is_utun(td, (int)uap->a[0]))		/* a kernel event socket (net_xnu_kev.c) or the agent control */
		return (nxnu_kev_recv(td, (int)uap->a[0], (void *)uap->a[1], (size_t)uap->a[2]));
	error = sys_recvfrom(td, (struct recvfrom_args *)uap);

	if (error == 0)
		darwin_fix_family_out((void *)uap->a[4], (void *)uap->a[5]);
	return (error);
}


/* ---- getattrlist(path, attrlist, buffer, size, options): the common and file attributes that come from stat ---- */

struct darwin_attrlist {
	uint16_t	bitmapcount, reserved;
	uint32_t	commonattr, volattr, dirattr, fileattr, forkattr;
};

#define	DA_CMN_NAME		0x00000001
#define	DA_CMN_DEVID		0x00000002
#define	DA_CMN_FSID		0x00000004
#define	DA_CMN_OBJTYPE		0x00000008
#define	DA_CMN_OBJTAG		0x00000010
#define	DA_CMN_OBJID		0x00000020
#define	DA_CMN_PAROBJID		0x00000080
#define	DA_CMN_SCRIPT		0x00000100
#define	DA_CMN_CRTIME		0x00000200
#define	DA_CMN_MODTIME		0x00000400
#define	DA_CMN_CHGTIME		0x00000800
#define	DA_CMN_ACCTIME		0x00001000
#define	DA_CMN_BKUPTIME		0x00002000	/* the backup time: APFS keeps none, a Mac answers 0 */
#define	DA_CMN_FNDRINFO		0x00004000
#define	DA_CMN_OWNERID		0x00008000
#define	DA_CMN_GRPID		0x00010000
#define	DA_CMN_ACCESSMASK	0x00020000
#define	DA_CMN_FLAGS		0x00040000
#define	DA_CMN_FILEID		0x02000000
#define	DA_CMN_SUPPORTED	(DA_CMN_NAME | DA_CMN_DEVID | DA_CMN_FSID | DA_CMN_OBJTYPE | DA_CMN_OBJTAG | DA_CMN_OBJID | DA_CMN_PAROBJID | DA_CMN_SCRIPT | DA_CMN_FNDRINFO | DA_CMN_PARENTID | \
	DA_CMN_CRTIME | DA_CMN_MODTIME | DA_CMN_CHGTIME | DA_CMN_ACCTIME | DA_CMN_BKUPTIME | DA_CMN_OWNERID | DA_CMN_GRPID | \
	DA_CMN_ACCESSMASK | DA_CMN_FLAGS | DA_CMN_FILEID)
#define	DA_CMN_OBJPERMID	0x00000040
#define	DA_CMN_EXTSEC		0x00400000
#define	DA_CMN_UUID		0x00800000
#define	DA_CMN_GRPUUID		0x01000000
#define	DA_CMN_GENCOUNT		0x00080000
#define	DA_CMN_DOCID		0x00100000
#define	DA_CMN_USERACCESS	0x00200000
#define	DA_CMN_PARENTID		0x04000000
#define	DA_CMN_FULLPATH		0x08000000
#define	DA_CMN_ADDEDTIME	0x10000000
#define	DA_CMN_ERROR		0x20000000
#define	DA_CMN_DATAPROT		0x40000000
#define	DA_CMN_RETURNED		0x80000000
#define	DA_CMN_SUPPORTED_EXT	(DA_CMN_SUPPORTED | DA_CMN_OBJPERMID | DA_CMN_EXTSEC | DA_CMN_UUID | DA_CMN_GRPUUID | DA_CMN_GENCOUNT | DA_CMN_DOCID | DA_CMN_USERACCESS | DA_CMN_PARENTID | DA_CMN_FULLPATH | DA_CMN_ADDEDTIME | DA_CMN_ERROR | DA_CMN_DATAPROT | DA_CMN_RETURNED)
#define	DA_DIR_SUPPORTED	0x0000003f	/* link count, entry count, mount status, alloc size, io block size, data length */
#define	DA_FILE_LINKCOUNT	0x00000001
#define	DA_FILE_TOTALSIZE	0x00000002
#define	DA_FILE_ALLOCSIZE	0x00000004
#define	DA_FILE_IOBLOCKSIZE	0x00000008
#define	DA_FILE_DEVTYPE		0x00000020
#define	DA_FILE_DATALENGTH	0x00000200
#define	DA_FILE_DATAALLOCSIZE	0x00000400
#define	DA_FILE_SUPPORTED	(DA_FILE_DEVTYPE | DA_FILE_LINKCOUNT | DA_FILE_TOTALSIZE | DA_FILE_ALLOCSIZE | DA_FILE_IOBLOCKSIZE | \
	DA_FILE_DATALENGTH | DA_FILE_DATAALLOCSIZE)

/* the attributes of a volume (ATTR_VOL_*): LaunchServices tells the volume of a file by its UUID, and drops what it cannot place.  The UUIDs are those of a Mac's
 * system volume (what is under /System, /usr, /bin, /sbin and the root) and data volume (the rest), so that a LaunchServices database made on a Mac fits */
#define	DA_VOL_FSTYPE		0x00000001
#define	DA_VOL_SIGNATURE	0x00000002
#define	DA_VOL_SIZE		0x00000004
#define	DA_VOL_SPACEFREE	0x00000008
#define	DA_VOL_SPACEAVAIL	0x00000010
#define	DA_VOL_MINALLOC		0x00000020
#define	DA_VOL_ALLOCCLUMP	0x00000040
#define	DA_VOL_IOBLOCKSIZE	0x00000080
#define	DA_VOL_MOUNTPOINT	0x00001000
#define	DA_VOL_NAME		0x00002000
#define	DA_VOL_MOUNTFLAGS	0x00004000
#define	DA_VOL_MOUNTEDDEVICE	0x00008000
#define	DA_VOL_ENCODINGSUSED	0x00010000
#define	DA_VOL_CAPABILITIES	0x00020000
#define	DA_VOL_UUID		0x00040000
#define	DA_VOL_ATTRIBUTES	0x40000000
#define	DA_VOL_OBJCOUNT		0x00000100
#define	DA_VOL_FILECOUNT	0x00000200
#define	DA_VOL_DIRCOUNT		0x00000400
#define	DA_VOL_MAXOBJCOUNT	0x00000800
#define	DA_VOL_80000		0x00080000	/* a u32 the Mac gives (0 for the system volume, 1 for the data volume) */
#define	DA_VOL_FSTYPENAME	0x00100000
#define	DA_VOL_FSSUBTYPE	0x00200000
#define	DA_VOL_400000		0x00400000	/* a u32, 0 on a Mac */
#define	DA_VOL_SPACEUSED	0x00800000
#define	DA_VOL_QUOTA		0x10000000
#define	DA_VOL_RESERVED		0x20000000
#define	DA_VOL_INFO		0x80000000
#define	DA_VOL_SUPPORTED	(DA_VOL_INFO | DA_VOL_OBJCOUNT | DA_VOL_FILECOUNT | DA_VOL_DIRCOUNT | DA_VOL_FSTYPE | DA_VOL_SIGNATURE | DA_VOL_MINALLOC | DA_VOL_ALLOCCLUMP | DA_VOL_MOUNTFLAGS | DA_VOL_MOUNTEDDEVICE | DA_VOL_ENCODINGSUSED | DA_VOL_SIZE | DA_VOL_SPACEFREE | DA_VOL_SPACEAVAIL | DA_VOL_IOBLOCKSIZE | DA_VOL_MOUNTPOINT | DA_VOL_NAME | DA_VOL_CAPABILITIES | DA_VOL_UUID | DA_VOL_ATTRIBUTES | DA_VOL_MAXOBJCOUNT | DA_VOL_80000 | DA_VOL_FSTYPENAME | DA_VOL_FSSUBTYPE | DA_VOL_400000 | DA_VOL_SPACEUSED | DA_VOL_QUOTA | DA_VOL_RESERVED)

/* the volumes of the container of a Mac that has a sealed system: 1 system, 2 data, 3 Preboot, 4 VM, 5 Update, 6 Update/mnt1 (the values of a Mac VM) */
static const struct { const char *on, *name, *dev; uint8_t uuid[16]; uint32_t flags; } da_vols[] = {
	{ 0, 0, 0, { 0 }, 0 },
	{ "/", "Untitled", "/dev/disk3s4s1", { 0x2B, 0x58, 0x8F, 0x62, 0x3F, 0x2E, 0x49, 0x10, 0xAC, 0xDC, 0xB6, 0xC1, 0x03, 0x76, 0x68, 0xEB }, 0x4480d001 },
	{ "/System/Volumes/Data", "Untitled - Data", "/dev/disk3s1", { 0xFF, 0xB5, 0x71, 0x33, 0x80, 0x43, 0x40, 0x2E, 0xB8, 0xA2, 0x2F, 0xE7, 0x03, 0xF2, 0x07, 0x68 }, 0x4909000 },
	{ "/System/Volumes/Preboot", "Preboot", "/dev/disk3s2", { 0xF7, 0x9C, 0x77, 0xB2, 0x1E, 0x80, 0x4C, 0x02, 0x87, 0x85, 0x0B, 0x99, 0x7A, 0xE7, 0x88, 0x8A }, 0x4909000 },
	{ "/System/Volumes/VM", "VM", "/dev/disk3s6", { 0x91, 0xAC, 0xE9, 0x1F, 0xEB, 0xBB, 0x46, 0x18, 0xBD, 0x00, 0x5A, 0xB3, 0xFB, 0x85, 0x10, 0x37 }, 0x14909004 },
	{ "/System/Volumes/Update", "Update", "/dev/disk3s5", { 0x83, 0xD4, 0xE6, 0xC1, 0xA2, 0xF2, 0x4B, 0xE7, 0x97, 0xAF, 0x21, 0xBA, 0x27, 0xD1, 0x20, 0x65 }, 0x4909000 },
	{ "/System/Volumes/Update/mnt1", "Untitled", "/dev/disk3s4", { 0x10, 0x09, 0x14, 0x7C, 0xD2, 0x05, 0x45, 0x99, 0xA9, 0x07, 0xA2, 0xDE, 0x53, 0x0D, 0xE0, 0x89 }, 0x4909000 },
};

static const uint32_t da_fsid[7] = { 0, 16777231, 16777225, 16777226, 16777229, 16777230, 16777228 };

static int da_mntpoint(const char *path);	/* below da_vols */
static int
da_is_root(const char *path)		/* "/", "/..", "/./.." ...: the root */
{
	const char *q = path;

	if (path[0] != '/') return (0);
	while (*q != '\0') {
		if (*q == '/') { q++; continue; }
		if (q[0] == '.' && (q[1] == '/' || q[1] == '\0')) { q++; continue; }
		if (q[0] == '.' && q[1] == '.' && (q[2] == '/' || q[2] == '\0')) { q += 2; continue; }
		return (0);
	}
	return (1);
}

static bool
da_is_devpath(const char *path)		/* /dev and below: devfs, a volume of its own on a Mac (type 19, fsid of its own), not part of the data volume */
{
	return (strncmp(path, "/dev", 4) == 0 && (path[4] == 0 || path[4] == '/'));
}

static int
da_vol_of_path(const char *path)
{
	if (da_is_root(path)) return (1);
	if (strncmp(path, "/System/Volumes/Preboot", 23) == 0) return (3);
	if (strncmp(path, "/System/Volumes/VM", 18) == 0) return (4);
	if (strncmp(path, "/System/Volumes/Update/mnt1", 27) == 0) return (6);
	if (strncmp(path, "/System/Volumes/Update", 22) == 0) return (5);
	if (strncmp(path, "/System/Volumes/Data", 20) == 0) return (2);
	return (strcmp(path, "/") == 0 || strncmp(path, "/System", 7) == 0 || strncmp(path, "/usr", 4) == 0 || strncmp(path, "/bin", 4) == 0 || strncmp(path, "/sbin", 5) == 0 ? 1 : 2);
}

/* The path as the volume shows it (xnu reports the "no firmlink" path of an event): a file of the data volume is under /System/Volumes/Data, the
 * system volume ("/", /System, /usr, /bin, /sbin) and the other volumes of the container are not.  With kern.darwinator.two_volumes=0 the root is one
 * volume and the path stays as it is.  Returns the length of OUT, 0 when PATH is not changed. */
size_t
darwin_volume_path(const char *path, char *out, size_t outlen)
{
	if (!darwin_two_volumes || da_vol_of_path(path) != 2 || strncmp(path, "/System/Volumes/Data", 20) == 0)
		return (0);
	return (snprintf(out, outlen, "/System/Volumes/Data%s", path));
}

static bool
da_on_system_volume(const char *path)
{
	return (strcmp(path, "/") == 0 || strncmp(path, "/System", 7) == 0 || strncmp(path, "/usr", 4) == 0 || strncmp(path, "/bin", 4) == 0 || strncmp(path, "/sbin", 5) == 0);
}

SYSCTL_INT(_kern_darwinator, OID_AUTO, wl_stale_check, CTLFLAG_RW, &darwin_wl_stale_check, 0, "drop the thread requests of workloops whose state changed (as XNU: ESTALE); 0: off");
/* the inode of the parent directory of a path (2 for the root, as on a Mac) */
static uint64_t
da_parent_ino(struct thread *td, const char *path)
{
	char pp[MAXPATHLEN];
	struct stat psb;
	char *sl;

	if (path[0] != '/' || strcmp(path, "/") == 0)
		return (2);			/* a Mac says 2 (its own id) for the parent of the root */
	strlcpy(pp, path, sizeof(pp));
	sl = strrchr(pp, '/');
	if (sl == pp) pp[1] = 0; else if (sl != NULL) *sl = 0;
	if (kern_statat(td, 0, AT_FDCWD, pp, UIO_SYSSPACE, &psb) != 0)
		return (2);
	return (darwin_file_id(&psb));
}

/*
 * The paths of the file ids this module handed out.  On a Mac fsgetpath(fsid, id) finds any file of an APFS volume by its id, and CFURL builds the
 * path components of bookmark data with it, walking up from a file through ATTR_CMN_PARENTID.  FreeBSD can find a vnode by number only on some
 * file systems (VFS_VGET), and on the ISO's cd9660 root the number is the offset of a directory record: VGET hands back vnodes whose path walk
 * never ends.  So every absolute path whose id (or whose parent's id) getattrlist returns is kept here, and fsgetpath answers from this table first
 * (the entry is checked again with stat: the id must still be that of the path).  A ring of DA_IDPATHS entries; the newest entry for an id wins.
 */
#define	DA_IDPATHS	1024
static struct { uint64_t ino; char *path; } da_idpaths[DA_IDPATHS];
static u_int da_idpath_next;
static struct mtx da_idpath_mtx;
MTX_SYSINIT(da_idpath, &da_idpath_mtx, "darwinator id paths", MTX_DEF);

static void
da_idpath_add(uint64_t ino, const char *path)
{
	char *copy, *old = NULL;
	size_t l;
	u_int i;

	if (path[0] != '/' || ino == 0)
		return;
	mtx_lock(&da_idpath_mtx);
	for (i = 0; i < DA_IDPATHS; i++)
		if (da_idpaths[i].ino == ino && da_idpaths[i].path != NULL && strcmp(da_idpaths[i].path, path) == 0) {
			mtx_unlock(&da_idpath_mtx);
			return;				/* known already */
		}
	mtx_unlock(&da_idpath_mtx);
	l = strlen(path) + 1;
	copy = malloc(l, M_DARWIN, M_WAITOK);
	memcpy(copy, path, l);
	mtx_lock(&da_idpath_mtx);
	i = da_idpath_next++ % DA_IDPATHS;
	old = da_idpaths[i].path;
	da_idpaths[i].ino = ino;
	da_idpaths[i].path = copy;
	mtx_unlock(&da_idpath_mtx);
	free(old, M_DARWIN);
}

/*
 * The path of a file id handed out before, still that file's (0), or ENOENT.  Ids are per volume (on a Mac) and here several file systems
 * number their root 2, so an entry of the volume `fsid` wins over any other one.  Every entry with the id is tried, newest first: a stale one
 * (a volume that was unmounted, a file that is gone) must not hide an older one that is still right.  When a test volume had left the newest
 * entry of id 2 behind, fsgetpath(2) failed for "/" from then on, and CFURL recursed without end while it walked up a file reference URL.
 */
int
darwin_idpath_lookup(struct thread *td, uint32_t fsid, uint64_t ino, char *buf, size_t len)
{
	struct stat sb;
	u_int k, i;
	uint32_t vol;
	uint64_t eid;
	char *cand;
	int error = ENOENT;

	/* id 2 is the root of a volume; "/" is what a Mac's parent id of the root must give back, whatever its number is here */
	darwin_root_known();
	if ((ino == 2 || (darwin_root_dev != NODEV && ino == darwin_root_raw_ino)) && (fsid == 16777225 || fsid == 16777231) && len >= 2) {	/* the raw number of the root: the id handed out before the root was 2 */
		strlcpy(buf, "/", len);
		return (0);
	}
	cand = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	for (k = 0; k < DA_IDPATHS; k++) {
		mtx_lock(&da_idpath_mtx);
		i = (da_idpath_next - 1 - k) % DA_IDPATHS;	/* newest first */
		eid = da_idpaths[i].ino;
		/* the open panel's service asks fsgetpath for the low 24 bits of a tmpfs / nullfs id (669 for 0x8e00029d): accept it for a tagged id with those bits */
		if (da_idpaths[i].path == NULL || (eid != ino && !(ino < 0x1000000 && (eid & 0x80000000) != 0 && (eid & 0xffffff) == ino))) {
			mtx_unlock(&da_idpath_mtx);
			continue;
		}
		strlcpy(cand, da_idpaths[i].path, MAXPATHLEN);
		mtx_unlock(&da_idpath_mtx);
		if (ino == 2 && strcmp(cand, "/") == 0) {	/* the id a Mac gives to the parent of the root: no file here has it */
			vol = 16777225;
		} else {
			if (kern_statat(td, 0, AT_FDCWD, cand, UIO_SYSSPACE, &sb) != 0 || darwin_file_id(&sb) != eid)
				continue;
			vol = darwin_from_dev(sb.st_dev);
			if (vol == 16777225 && da_vol_of_path(cand) >= 3)
				vol = da_fsid[da_vol_of_path(cand)];	/* as ATTR_CMN_FSID says it */
		}
		if (error != 0 || vol == fsid) {
			if (strlen(cand) >= len)
				continue;
			strlcpy(buf, cand, len);
			error = 0;
			if (vol == fsid)
				break;
		}
	}
	free(cand, M_DARWIN);
	return (error);
}

static void
da_idpath_parent(struct thread *td, const char *path)	/* keeps the parent of a path under the id da_parent_ino gives it */
{
	char pp[MAXPATHLEN], *sl;

	if (path[0] != '/')
		return;
	if (strcmp(path, "/") == 0) {
		da_idpath_add(2, "/");
		return;
	}
	strlcpy(pp, path, sizeof(pp));
	sl = strrchr(pp, '/');
	if (sl == pp) pp[1] = 0; else if (sl != NULL) *sl = 0;
	da_idpath_add(da_parent_ino(td, path), pp);
}

static int
da_mntpoint(const char *path)		/* the path is the root of a volume of the table */
{
	int i;

	if (da_is_root(path)) return (1);
	for (i = 2; i <= 6; i++)
		if (strcmp(path, da_vols[i].on) == 0) return (1);
	return (0);
}

/* ATTR_DIR_ENTRYCOUNT: every entry of the directory but "." and ".." (files and links too; macOS 26.7.2).  Read at the vnode: the answer does not need read permission */
static uint32_t
da_entry_count(struct thread *td, const char *path, const struct stat *sb)
{
	struct nameidata nd;
	struct uio uio;
	struct iovec iov;
	char *buf;
	uint32_t n = 0;
	int eof = 0, error;

	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF, UIO_SYSSPACE, path);
	if (namei(&nd) != 0)
		return (sb->st_nlink > 2 ? sb->st_nlink - 2 : 0);
	NDFREE_PNBUF(&nd);
	if (nd.ni_vp->v_type != VDIR) {
		vput(nd.ni_vp);
		return (0);
	}
	buf = malloc(PAGE_SIZE, M_DARWIN, M_WAITOK);
	uio.uio_offset = 0;
	do {
		size_t off, got;

		iov.iov_base = buf; iov.iov_len = PAGE_SIZE;
		uio.uio_iov = &iov; uio.uio_iovcnt = 1; uio.uio_resid = PAGE_SIZE;
		uio.uio_segflg = UIO_SYSSPACE; uio.uio_rw = UIO_READ; uio.uio_td = td;
		error = VOP_READDIR(nd.ni_vp, &uio, td->td_ucred, &eof, NULL, NULL);
		got = PAGE_SIZE - uio.uio_resid;
		for (off = 0; error == 0 && off + offsetof(struct dirent, d_name) <= got; ) {
			const struct dirent *de = (const struct dirent *)(buf + off);

			if (de->d_reclen == 0)
				break;
			off += de->d_reclen;
			if (de->d_fileno != 0 && de->d_type != DT_WHT && !(de->d_name[0] == '.' && (de->d_namlen == 1 || (de->d_namlen == 2 && de->d_name[1] == '.'))))
				n++;
		}
		if (got == 0)
			break;
	} while (error == 0 && !eof);
	free(buf, M_DARWIN);
	vput(nd.ni_vp);
	return (n);
}

/*
 * The interface capabilities (bsd/sys/attr.h) that depend on the file system: RENAME_SWAP and RENAME_EXCL in tmpfs, UFS and ZFS (the PEAROS
 * kernel), CLONE in ZFS.  SEARCHFS and SNAPSHOT are not implemented anywhere.
 */
static void
da_vol_caps(struct thread *td, const char *path, char *word)
{
	struct statfs *fs = malloc(sizeof(*fs), M_DARWIN, M_WAITOK);
	uint32_t caps;
	bool zfs = false, swap = false, excl = false;

	if (kern_statfs(td, path, UIO_SYSSPACE, fs) == 0) {
		const char *t = fs->f_fstypename;

		zfs = strcmp(t, "zfs") == 0;
		excl = darwin_has_rename_flags() && (zfs || strcmp(t, "ufs") == 0 || strcmp(t, "tmpfs") == 0 || strcmp(t, "nullfs") == 0);
		/* UFS with soft updates (and so a nullfs, whose lower volume may be one) does not exchange names */
		swap = excl && strcmp(t, "nullfs") != 0 && !(strcmp(t, "ufs") == 0 && (fs->f_flags & MNT_SOFTDEP) != 0);
	}
	free(fs, M_DARWIN);
	memcpy(&caps, word, 4);
	caps &= ~(0x00000001u /* SEARCHFS */ | 0x00010000u /* CLONE */ | 0x00020000u /* SNAPSHOT */ | 0x00040000u /* RENAME_SWAP */ | 0x00080000u /* RENAME_EXCL */);
	if (zfs)
		caps |= 0x00010000u;
	if (swap)
		caps |= 0x00040000u;
	if (excl)
		caps |= 0x00080000u;
	memcpy(word, &caps, 4);
}

static int
attr_fill(struct thread *td, struct darwin_args *uap, const struct stat *sbp, const char *path, size_t *outlen)	/* *outlen (if asked): the length of the whole record, for getattrlistbulk */
{
	struct darwin_attrlist al;
	struct stat sb = *sbp;
	char *out, *p;
	const char *name;
	size_t bufsize = (size_t)uap->a[3], len, namelen, copy;
	uint32_t cmn, file, objtype;
	int error, fndreq;
	struct statfs *fs = NULL;		/* the file system of a path on a volume of its own, else NULL */

	error = copyin((void *)uap->a[1], &al, sizeof(al));
	if (error != 0)
		return (error);
	cmn = al.commonattr;
	file = al.fileattr;
	if (darwin_debug >= 1 && (uap->a[4] & 0x20))
		printf("darwinator: %s[%d]: getattrlist %s extended: options %#lx common %#x vol %#x dir %#x file %#x fork %#x bufsize %lu\n", td->td_proc->p_comm, td->td_proc->p_pid, path, (u_long)uap->a[4], al.commonattr, al.volattr, al.dirattr, al.fileattr, al.forkattr, (u_long)uap->a[3]);
	if (cmn & DA_CMN_RETURNED) {			/* the caller takes what there is: the attributes that are not known are left out and the set that came back says which they are */
		cmn &= DA_CMN_SUPPORTED_EXT & ~DA_CMN_ERROR;		/* ATTR_CMN_ERROR is returned only for an attribute that failed (not when all is well) */
		al.volattr &= DA_VOL_SUPPORTED;
		al.dirattr = S_ISDIR(sb.st_mode) ? (al.dirattr & DA_DIR_SUPPORTED) : 0;
		file = S_ISDIR(sb.st_mode) ? 0 : (file & DA_FILE_SUPPORTED);
		al.forkattr = (uap->a[4] & 0x20) ? (al.forkattr & DA_CMNEXT_SUPPORTED) : 0;		/* FSOPT_ATTR_CMN_EXTENDED */
	}
	/* directory attributes asked of a FILE are not an error on a Mac: they are left out (measured on macOS 26.7.2, tools: getattrlist("/System/Library/Caches/com.apple.IntlDataCache.le", ATTR_CMN_OBJTYPE, dir LINKCOUNT)
	 * answers 0 with the object type only; CarbonCore's FSGetCatalogInfo asks for both kinds of "/" at once and failed with -1401 here).  The same for file attributes asked of a DIRECTORY is NOT done:
	 * the Mac answers 0 there too, but HIToolbox's TISFileInterrogator, with that answer for /System, /Library, "Input Methods" (getattrlist cmn 60600aa dir 5 file 1 NOFOLLOW, extended), takes the
	 * path that scans the input method folders and ignores com.apple.IntlDataCache.le (243 sources, no palette: Edit > Emoji & Symbols finds no Character Palette); with EINVAL, as before 5acba4e,
	 * it uses the cache (318 sources, as on the Mac).  What the Mac's TIS compares with the cache there is not known (bisect of 2026-12-20: tests/c/syscalls.c, docs INPUT-METHODS.md). */
	if ((al.volattr & DA_VOL_NAME) && da_is_devpath(path)) {	/* devfs has no volume name: EINVAL on a Mac, and left out of the set that comes back when the caller asks for it (macOS 26.7.2) */
		if (!(cmn & DA_CMN_RETURNED))
			return (EINVAL);
		al.volattr &= ~DA_VOL_NAME;
	}
	if (!S_ISDIR(sb.st_mode) && !(al.dirattr & ~DA_DIR_SUPPORTED)) al.dirattr = 0;
	fndreq = (cmn & DA_CMN_RETURNED) && (cmn & DA_CMN_FNDRINFO);	/* (APFS gives no Finder info here: the Mac leaves it out of the set that comes back, but the 32 bytes are there, zero) */
	if (fndreq) cmn &= ~DA_CMN_FNDRINFO;
	if ((cmn & ~DA_CMN_SUPPORTED_EXT) || (al.volattr & ~DA_VOL_SUPPORTED) || ((al.dirattr & ~DA_DIR_SUPPORTED) || (al.dirattr && !S_ISDIR(sb.st_mode) && !(cmn & DA_CMN_RETURNED))) || (al.forkattr & ~((uap->a[4] & 0x20) ? DA_CMNEXT_SUPPORTED : 0u)) || (file & ~DA_FILE_SUPPORTED)) {
		if (darwin_debug >= 1)
			printf("darwinator: %s[%d]: getattrlist %s: attributes not supported: common %#x (of which %#x), volume %#x, dir %#x, file %#x, fork %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, path, cmn, cmn & ~DA_CMN_SUPPORTED, al.volattr, al.dirattr, file, al.forkattr);
		return (EINVAL);
	}
	if ((cmn & DA_CMN_DATAPROT) && !(cmn & DA_CMN_RETURNED) && da_is_devpath(path))
		return (EINVAL);			/* devfs has no protection classes */
	if (al.volattr != 0 && file != 0 && !(cmn & DA_CMN_RETURNED))	/* (a Mac takes volume attributes without ATTR_VOL_INFO too: IsPairedBootVolume asks for ATTR_VOL_CAPABILITIES alone) */
		return (EINVAL);
	if (S_ISDIR(sb.st_mode) && file != 0 && !(cmn & DA_CMN_RETURNED))
		return (EINVAL);			/* file attributes of a directory */
	/* a path on a volume of its own: its file system, asked only when the device is not the root's or an overlay's */
	darwin_root_known();
	if (sb.st_dev != darwin_root_dev && !darwin_dev_is_tmpfs(sb.st_dev) && !da_is_devpath(path)) {
		fs = malloc(sizeof(*fs), M_DARWIN, M_WAITOK);
		if (kern_statfs(td, path, UIO_SYSSPACE, fs) != 0 || !darwin_mount_foreign(fs)) {
			free(fs, M_DARWIN);
			fs = NULL;
		}
	}
	if (al.bitmapcount != 5)
		return (EINVAL);
	name = strrchr(path, '/');
	name = (name != NULL && name[1] != '\0') ? name + 1 : path;
	if (da_is_root(path)) name = "Untitled";	/* the root (also "/.."): the name of the volume, as on a Mac */
	namelen = strlen(name) + 1;
	out = malloc(4 + 512 + MAXPATHLEN + roundup2(namelen, 4) + 8, M_DARWIN, M_WAITOK | M_ZERO);
	p = out + 4;				/* the length comes first */
#define	PUT32(v)	do { uint32_t t_ = (uint32_t)(v); memcpy(p, &t_, 4); p += 4; } while (0)
#define	PUT64(v)	do { uint64_t t_ = (uint64_t)(v); memcpy(p, &t_, 8); p += 8; } while (0)
#define	PUTTS(ts)	do { PUT64((ts).tv_sec); PUT64((ts).tv_nsec); } while (0)
	switch (sb.st_mode & S_IFMT) {
	case S_IFREG: objtype = 1; break;
	case S_IFDIR: objtype = 2; break;
	case S_IFBLK: objtype = 3; break;
	case S_IFCHR: objtype = 4; break;
	case S_IFLNK: objtype = 5; break;
	case S_IFSOCK: objtype = 6; break;
	default: objtype = 7; break;		/* FIFO */
	}
	{
		char *nameref = NULL;

		char *pathref = NULL, *vmpref = NULL, *vnmref = NULL, *vmdref = NULL, *relref = NULL, *nfref = NULL, *vfnref = NULL, *esref = NULL;
		int vidx = 2;

		if (cmn & DA_CMN_RETURNED) {	/* attribute_set_t: what is in the buffer */
			PUT32(cmn & ~((cmn & DA_CMN_DATAPROT) && da_is_devpath(path) ? DA_CMN_DATAPROT : 0)); PUT32(al.volattr); PUT32(al.dirattr); PUT32(file); PUT32(al.forkattr);
		}
		if (cmn & DA_CMN_NAME) { nameref = p; p += 8; }		/* attrreference: offset (from itself), length */
		if (cmn & DA_CMN_DEVID)		PUT32(darwin_from_dev(sb.st_dev) == 16777225 && da_vol_of_path(path) >= 3 ? da_fsid[da_vol_of_path(path)] : darwin_from_dev(sb.st_dev));
		if (cmn & DA_CMN_FSID) {		/* the fsid of the volume as statfs says it (the pair must be the same, CarbonCore keys its volumes by it) */
			if (darwin_from_dev(sb.st_dev) == 16777225) { PUT32(da_vol_of_path(path) >= 3 ? da_fsid[da_vol_of_path(path)] : 16777225); PUT32(26); }	/* a Mac says the data volume (or Preboot) for the files of the system volume too; only statfs says 16777231 */
			else if (da_is_devpath(path)) {		/* devfs: the fsid statfs / getfsstat say and its type 19 (a Mac: {a1573aa4, 0x13}) */
				struct statfs *dsf = malloc(sizeof(*dsf), M_DARWIN, M_WAITOK);

				PUT32(kern_statfs(td, "/dev", UIO_SYSSPACE, dsf) == 0 ? (uint32_t)dsf->f_fsid.val[0] : (uint32_t)darwin_from_dev(sb.st_dev)); PUT32(19);
				free(dsf, M_DARWIN);
			}
			else { PUT32(darwin_from_dev(sb.st_dev)); PUT32(fs != NULL ? fs->f_fsid.val[1] : 0); }
		}
		if (cmn & DA_CMN_OBJTYPE)	PUT32(objtype);
		if (cmn & DA_CMN_OBJTAG)	PUT32(0);
		if (cmn & DA_CMN_OBJID)		{ PUT32(darwin_file_id(&sb)); PUT32(sb.st_gen); }
		if (cmn & DA_CMN_OBJPERMID)	{ PUT32(darwin_file_id(&sb)); PUT32(sb.st_gen); }	/* the Mac's value is the OBJID, both words (measured on macOS 26.7.2: /usr/bin/true has OBJID and OBJPERMANENTID 693299/268435455, /etc/hosts 2236180/0) */
		if (cmn & (DA_CMN_OBJID | DA_CMN_FILEID))	da_idpath_add(darwin_file_id(&sb), path);	/* for fsgetpath */
		if (cmn & (DA_CMN_PAROBJID | DA_CMN_PARENTID))	da_idpath_parent(td, path);
		if (cmn & DA_CMN_PAROBJID)	{ PUT32((uint32_t)da_parent_ino(td, path)); PUT32(0); }		/* the parent: as PARENTID, not looked up */
		if (cmn & DA_CMN_SCRIPT)	PUT32(0);			/* the text encoding: MacRoman */
		if (cmn & DA_CMN_CRTIME)	PUTTS(sb.st_mtim);		/* the files of a Mac's system were made as they are: the creation time is the modification time (a copy keeps the second, not the birth) */
		if (cmn & DA_CMN_MODTIME)	PUTTS(sb.st_mtim);
		if (cmn & DA_CMN_CHGTIME)	PUTTS(sb.st_ctim);
		if (cmn & DA_CMN_ACCTIME)	PUTTS(sb.st_atim);
		if (cmn & DA_CMN_BKUPTIME)	{ PUT64(0); PUT64(0); }		/* (CarbonCore's FSGetVolumeInfo asks for it with the volume attributes: without it the whole call was EINVAL, -50) */
		if (cmn & DA_CMN_FNDRINFO)	{ memset(p, 0, 32); p += 32; }		/* the Finder info: 32 bytes, nothing set */
		if (cmn & DA_CMN_OWNERID)	PUT32(sb.st_uid);
		if (cmn & DA_CMN_GRPID)		PUT32(sb.st_gid);
		if (cmn & DA_CMN_ACCESSMASK)	PUT32(sb.st_mode);
		if (cmn & DA_CMN_FLAGS)		PUT32(sb.st_flags | darwin_nspace_flags(&sb) | darwin_rootless_flags(td, -1, AT_FDCWD, path, UIO_SYSSPACE, false));	/* + restricted, sunlnk */
		if (cmn & DA_CMN_GENCOUNT)	PUT32(sb.st_gen);
		if (cmn & DA_CMN_DOCID)		PUT32(0);
		if (cmn & DA_CMN_USERACCESS)	PUT32(7);
		if (cmn & DA_CMN_EXTSEC)	{ esref = p; p += 8; }		/* an attrreference of length 0 (no ACL): measured on the Mac, offset 8 len 0 */
		if (cmn & DA_CMN_UUID)		{ memset(p, 0, 16); p += 16; }
		if (cmn & DA_CMN_GRPUUID)	{ memset(p, 0, 16); p += 16; }
		if (cmn & DA_CMN_FILEID)	PUT64(darwin_file_id(&sb));
		if (cmn & DA_CMN_PARENTID)	PUT64(da_parent_ino(td, path));
		if (cmn & DA_CMN_FULLPATH)	{ pathref = p; p += 8; }
		if (cmn & DA_CMN_ADDEDTIME)	PUTTS(sb.st_mtim);
		if (cmn & DA_CMN_ERROR)		PUT32(0);
		if (cmn & DA_CMN_DATAPROT)	PUT32(da_is_devpath(path) ? 0 : 3);	/* protection class C, what macOS 26.7.2 answers for files, directories and links of its volumes */
		if (al.volattr != 0) {
			char *mpref = NULL, *nmref = NULL, *mdref = NULL, *fnref = NULL;
			int vi = da_vol_of_path(path);
			bool sysv = vi == 1;

			/* XNU's packing order (getvolattrlist, vfs_attrlist.c), not the order of the bits: SPACEUSED comes after SPACEAVAIL, QUOTA_SIZE, RESERVED_SIZE and ATTRIBUTES
			 * before FSTYPENAME.  TimeMachine reads the record in that order and crashed on a string reference that was not where it looked. */
			if (al.volattr & DA_VOL_FSTYPE)		PUT32(fs != NULL ? fs->f_type : da_is_devpath(path) ? 19 : 0x1a);			/* devfs, APFS */
			if (al.volattr & DA_VOL_SIGNATURE)	PUT32(0x4244);
			if (al.volattr & DA_VOL_SIZE)		PUT64((uint64_t)500 << 30);
			if (al.volattr & DA_VOL_SPACEFREE)	PUT64((uint64_t)100 << 30);
			if (al.volattr & DA_VOL_SPACEAVAIL)	PUT64((uint64_t)100 << 30);
			if (al.volattr & DA_VOL_SPACEUSED)	PUT64(((uint64_t)500 << 30) - ((uint64_t)100 << 30));
			if (al.volattr & DA_VOL_MINALLOC)	PUT64(4096);
			if (al.volattr & DA_VOL_ALLOCCLUMP)	PUT64(4096);
			if (al.volattr & DA_VOL_IOBLOCKSIZE)	PUT32(4096);
			if (al.volattr & DA_VOL_OBJCOUNT)	PUT32(1200000);
			if (al.volattr & DA_VOL_FILECOUNT)	PUT32(1000000);
			if (al.volattr & DA_VOL_DIRCOUNT)	PUT32(200000);
			if (al.volattr & DA_VOL_MAXOBJCOUNT)	PUT32(0xffffffff);
			if (al.volattr & DA_VOL_MOUNTPOINT)	{ mpref = p; p += 8; }
			if (al.volattr & DA_VOL_NAME)		{ nmref = p; p += 8; }
			if (al.volattr & DA_VOL_MOUNTFLAGS)	PUT32(strncmp(path, "/dev", 4) == 0 && (path[4] == 0 || path[4] == '/') ? 0x04101000 : fs != NULL ? (uint32_t)fs->f_flags : da_vols[vi].flags);	/* devfs: local, nobrowse as on a Mac */
			if (al.volattr & DA_VOL_MOUNTEDDEVICE)	{ mdref = p; p += 8; }
			if (al.volattr & DA_VOL_ENCODINGSUSED)	PUT64(0x1);
			if (al.volattr & DA_VOL_CAPABILITIES) {		/* vol_capabilities_attr_t of the APFS volumes of a Mac (taken from one): capabilities[4], valid[4] */
				static const uint32_t cs[8] = { 0x039b6edf, 0x01ad6fc7, 0, 0, 0x07ffffff, 0x01ffffff, 0, 0 }, cd[8] = { 0x019b6edf, 0x01af6fc7, 0, 0, 0x07ffffff, 0x01ffffff, 0, 0 };

				memcpy(p, sysv ? cs : cd, 32);
				da_vol_caps(td, path, p + 4);
				p += 32;
			}
			if (al.volattr & DA_VOL_UUID)		{ if (fs != NULL) memset(p, 0, 16); else memcpy(p, da_vols[vi].uuid, 16); p += 16; }
			if (al.volattr & DA_VOL_80000)		PUT32(vi == 2 ? 1 : 0);
			if (al.volattr & DA_VOL_QUOTA)		PUT64(0);
			if (al.volattr & DA_VOL_RESERVED)	PUT64(0);
			if (al.volattr & DA_VOL_ATTRIBUTES) {		/* vol_attributes_attr_t: the valid and the native attributes (attribute_set_t each) */
				static const uint32_t va[10] = { 0xffffffff, 0x709fffff, 0x00000007, 0x0000362f, 0x00001ffc, 0x3efffeff, 0x7086fffd, 0x00000007, 0x0000062f, 0x00001ffc };

				memcpy(p, va, 40); p += 40;
			}
			if (al.volattr & DA_VOL_FSTYPENAME)	{ fnref = p; p += 8; }
			if (al.volattr & DA_VOL_FSSUBTYPE)	PUT32(1);
			if (al.volattr & DA_VOL_400000)		PUT32(0);
			vmpref = mpref; vnmref = nmref; vmdref = mdref; vfnref = fnref; vidx = vi;
		}
		bool mntroot = da_mntpoint(path) || (fs != NULL && strcmp(path, fs->f_mntonname) == 0);

		if (al.dirattr & 1)		PUT32(mntroot ? 1 : sb.st_nlink);
		if (al.dirattr & 2)		PUT32(da_entry_count(td, path, &sb));
		if (al.dirattr & 4)		PUT32(mntroot ? 1 : 0);		/* DIR_MNTSTATUS_MNTPOINT: the root of a volume (the Finder stops climbing there) */
		if (al.dirattr & 8)		PUT64(0);				/* DIR_ALLOCSIZE */
		if (al.dirattr & 0x10)		PUT32(4096);				/* DIR_IOBLOCKSIZE */
		if (al.dirattr & 0x20)		PUT64(sb.st_size);			/* DIR_DATALENGTH */
		if (file & DA_FILE_LINKCOUNT)	PUT32(sb.st_nlink);
		if (file & DA_FILE_TOTALSIZE)	PUT64(sb.st_size);
		if (file & DA_FILE_ALLOCSIZE)	PUT64((sb.st_blocks + darwin_prealloc_blocks(sb.st_dev, sb.st_ino)) * 512);
		if (file & DA_FILE_IOBLOCKSIZE)	PUT32(sb.st_blksize);
		if (file & DA_FILE_DEVTYPE)	PUT32((S_ISCHR(sb.st_mode) || S_ISBLK(sb.st_mode)) ? darwin_from_dev(sb.st_rdev) : 0);	/* returned for every file (macOS 26.7.2); fts(3) reads a fixed record, without it ls -l prints garbage sizes */
		if (file & DA_FILE_DATALENGTH)	PUT64(sb.st_size);
		if (file & DA_FILE_DATAALLOCSIZE) PUT64((sb.st_blocks + darwin_prealloc_blocks(sb.st_dev, sb.st_ino)) * 512);
		if (al.forkattr & 0x4)		{ relref = p; p += 8; }			/* RELPATH, NOFIRMLINKPATH: attrrefs (the strings follow the fixed part) */
		if (al.forkattr & 0x8)		PUT64(sb.st_size);			/* PRIVATESIZE */
		if (al.forkattr & 0x10)		PUT64(darwin_file_id(&sb));	/* LINKID: CarbonCore's FSGetCatalogInfo takes the node id from it (a hard link's own id is not kept): the root is 2 as in FILEID */
		if (al.forkattr & 0x20)		{ nfref = p; p += 8; }
		if (al.forkattr & 0x40)		PUT32(da_fsid[da_vol_of_path(path)]);	/* REALDEVID: the device of the volume that really holds the file (the system volume for /usr, the data volume for /Users) */
		if (al.forkattr & 0x80)		{ PUT32(da_fsid[da_vol_of_path(path)]); PUT32(26); }	/* REALFSID */
		if (al.forkattr & 0x100)	PUT64(0);				/* CLONEID */
		if (al.forkattr & 0x200)	PUT64(0);				/* EXT_FLAGS */
		if (al.forkattr & 0x400)	PUT64(0);				/* RECURSIVE_GENCOUNT */
		if (fndreq) { memset(p, 0, 32); p += 32; }	/* (the Finder info that was asked for and is not in the set: the Mac has 32 zero bytes here, between the fixed part and the strings) */
		if (nameref != NULL) {		/* the name follows the fixed part, padded to 4 */
			int32_t off = (int32_t)(p - nameref);
			uint32_t l = (uint32_t)namelen;

			memcpy(nameref, &off, 4);
			memcpy(nameref + 4, &l, 4);
			memcpy(p, name, namelen);
			p += roundup2(namelen, 4);
		}
		if (vmpref != NULL) {
			/* devfs is a volume of its own, mounted on /dev: with the data volume's mount point here, Apple's libsystem_coreservices (statfs_ext is getattrlist) took /dev for the root volume */
			const char *mp = fs != NULL ? fs->f_mntonname : da_is_devpath(path) ? "/dev" : da_vols[vidx].on;
			int32_t off = (int32_t)(p - vmpref); uint32_t l = (uint32_t)strlen(mp) + 1;

			memcpy(vmpref, &off, 4); memcpy(vmpref + 4, &l, 4); memcpy(p, mp, l); p += roundup2(l, 4);
		}
		if (vnmref != NULL) {
			const char *vn = fs != NULL ? strrchr(fs->f_mntonname, '/') + 1 : da_is_devpath(path) ? "dev" : da_vols[vidx].name;
			int32_t off = (int32_t)(p - vnmref); uint32_t l = (uint32_t)strlen(vn) + 1;

			memcpy(vnmref, &off, 4); memcpy(vnmref + 4, &l, 4); memcpy(p, vn, l); p += roundup2(l, 4);
		}
		if (relref != NULL || nfref != NULL) {
			/* RELPATH: the path in its volume, with the slash ("/" for the root of the volume); NOFIRMLINKPATH: where it really is (the data volume mounts under /System/Volumes/Data, a firmlink makes /Users show on "/") */
			char rbuf[MAXPATHLEN], nbuf[MAXPATHLEN + 32];
			int pvi = da_vol_of_path(path);
			const char *pre = fs != NULL ? fs->f_mntonname : pvi > 1 ? da_vols[pvi].on : "";
			size_t pl = strlen(pre);

			if ((fs != NULL || pvi > 1) && strncmp(path, pre, pl) == 0 && (path[pl] == '/' || path[pl] == 0)) {
				strlcpy(rbuf, path[pl] ? path + pl : "/", sizeof(rbuf));
				strlcpy(nbuf, path, sizeof(nbuf));
			} else {
				strlcpy(rbuf, path, sizeof(rbuf));
				if (pvi == 2 && !da_is_devpath(path)) { strlcpy(nbuf, "/System/Volumes/Data", sizeof(nbuf)); if (strcmp(path, "/") != 0) strlcat(nbuf, path, sizeof(nbuf)); }
				else strlcpy(nbuf, path, sizeof(nbuf));
			}
			{	/* a path with a trailing slash ("/dev/", as Foundation asks): a Mac answers without it */
				size_t rl2 = strlen(rbuf), nl2 = strlen(nbuf);

				while (rl2 > 1 && rbuf[rl2 - 1] == '/') rbuf[--rl2] = '\0';
				while (nl2 > 1 && nbuf[nl2 - 1] == '/') nbuf[--nl2] = '\0';
			}
			if (relref != NULL) {
				int32_t off = (int32_t)(p - relref);
				uint32_t l = (uint32_t)strlen(rbuf) + 1;

				memcpy(relref, &off, 4); memcpy(relref + 4, &l, 4); memcpy(p, rbuf, l); p += roundup2(l, 4);
			}
			if (nfref != NULL) {
				int32_t off = (int32_t)(p - nfref);
				uint32_t l = (uint32_t)strlen(nbuf) + 1;

				memcpy(nfref, &off, 4); memcpy(nfref + 4, &l, 4); memcpy(p, nbuf, l); p += roundup2(l, 4);
			}
		}
		if (esref != NULL) {		/* ATTR_CMN_EXTENDED_SECURITY: no ACL, a reference of length 0 at the end of what is written so far */
			int32_t off = (int32_t)(p - esref); uint32_t l = 0;

			memcpy(esref, &off, 4); memcpy(esref + 4, &l, 4);
		}
		if (vfnref != NULL) {		/* ATTR_VOL_FSTYPENAME: "apfs" (what statfs says) */
			const char *tn = fs != NULL ? fs->f_fstypename : da_is_devpath(path) ? "devfs" : "apfs";
			int32_t off = (int32_t)(p - vfnref); uint32_t l = (uint32_t)strlen(tn) + 1;

			memcpy(vfnref, &off, 4); memcpy(vfnref + 4, &l, 4); memcpy(p, tn, l); p += roundup2(l, 4);
		}
		if (vmdref != NULL) {
			const char *dv = fs != NULL ? fs->f_mntfromname : da_is_devpath(path) ? "devfs" : da_vols[vidx].dev;
			int32_t off = (int32_t)(p - vmdref); uint32_t l = (uint32_t)strlen(dv) + 1;

			memcpy(vmdref, &off, 4); memcpy(vmdref + 4, &l, 4); memcpy(p, dv, l); p += roundup2(l, 4);
		}
		if (pathref != NULL) {
			int32_t off = (int32_t)(p - pathref);
			uint32_t l = (uint32_t)strlen(path) + 1;

			memcpy(pathref, &off, 4);
			memcpy(pathref + 4, &l, 4);
			memcpy(p, path, l);
			p += roundup2(l, 4);
		}
	}
	len = p - out;
	{
		uint32_t total = (uint32_t)len;

		memcpy(out, &total, 4);
	}
	if (outlen != NULL)
		*outlen = len;
	copy = len < bufsize ? len : bufsize;
	error = copyout(out, (void *)uap->a[2], copy);
	free(out, M_DARWIN);
	if (fs != NULL)
		free(fs, M_DARWIN);
	return (error);
}


/*
 * setattrlist(2), fsetattrlist, setattrlistat: the attributes XNU lets a program write with them.  utimensat(), lchflags(), touch, cp -p, mv and rm -f go through
 * these in Apple's libc.  The buffer holds the attributes in the order of their bits, without a length.  CRTIME and CHGTIME are taken and not stored (the file
 * system keeps its own); any other attribute is ENOTSUP, as on a file system that has not got it.
 */
#define	DA_CMN_SETTABLE	(DA_CMN_CRTIME | DA_CMN_MODTIME | DA_CMN_CHGTIME | DA_CMN_ACCTIME | DA_CMN_OWNERID | DA_CMN_GRPID | DA_CMN_ACCESSMASK | DA_CMN_FLAGS)
#define	DA_FSOPT_NOFOLLOW	0x00000001

static int
attr_set_flags(struct thread *td, int fd, const char *upath, int atflag, uint32_t flags)
{
	if (upath == NULL) {
		struct fchflags_args fa;

		bzero(&fa, sizeof(fa));
		fa.fd = fd; fa.flags = flags;
		return (sys_fchflags(td, &fa));
	} else {
		struct chflagsat_args ca;

		bzero(&ca, sizeof(ca));
		ca.fd = fd; ca.path = upath; ca.flags = flags; ca.atflag = atflag;
		return (sys_chflagsat(td, &ca));
	}
}

static int
attr_set(struct thread *td, int fd, const char *upath, const void *ualist, const void *ubuf, size_t size, int options)
{
	struct darwin_attrlist al;
	struct timespec ts[2];
	char kbuf[96], *p = kbuf;
	uint32_t cmn, uid = (uint32_t)-1, gid = (uint32_t)-1, mode = 0, flags = 0;
	int atflag = (options & DA_FSOPT_NOFOLLOW) ? AT_SYMLINK_NOFOLLOW : 0, error;
	size_t need = 0;

	error = copyin(ualist, &al, sizeof(al));
	if (error != 0)
		return (error);
	if (al.bitmapcount != 5)
		return (EINVAL);
	cmn = al.commonattr;
	if ((cmn & ~DA_CMN_SETTABLE) != 0 || al.volattr != 0 || al.dirattr != 0 || al.fileattr != 0 || al.forkattr != 0)
		return (ENOTSUP);
	need += (cmn & DA_CMN_CRTIME) ? 16 : 0;
	need += (cmn & DA_CMN_MODTIME) ? 16 : 0;
	need += (cmn & DA_CMN_CHGTIME) ? 16 : 0;
	need += (cmn & DA_CMN_ACCTIME) ? 16 : 0;
	need += (cmn & DA_CMN_OWNERID) ? 4 : 0;
	need += (cmn & DA_CMN_GRPID) ? 4 : 0;
	need += (cmn & DA_CMN_ACCESSMASK) ? 4 : 0;
	need += (cmn & DA_CMN_FLAGS) ? 4 : 0;
	if (size < need)
		return (EINVAL);
	error = copyin(ubuf, kbuf, need);
	if (error != 0)
		return (error);
	ts[0].tv_sec = ts[1].tv_sec = 0;
	ts[0].tv_nsec = ts[1].tv_nsec = UTIME_OMIT;	/* [0] access, [1] modification */
#define	GETTS(t)	do { uint64_t v_[2]; memcpy(v_, p, 16); p += 16; (t).tv_sec = (time_t)v_[0]; (t).tv_nsec = (long)v_[1]; } while (0)
#define	GET32(v)	do { memcpy(&(v), p, 4); p += 4; } while (0)
	if (cmn & DA_CMN_CRTIME)	p += 16;
	if (cmn & DA_CMN_MODTIME)	GETTS(ts[1]);
	if (cmn & DA_CMN_CHGTIME)	p += 16;
	if (cmn & DA_CMN_ACCTIME)	GETTS(ts[0]);
	if (cmn & DA_CMN_OWNERID)	GET32(uid);
	if (cmn & DA_CMN_GRPID)		GET32(gid);
	if (cmn & DA_CMN_ACCESSMASK)	GET32(mode);
	if (cmn & DA_CMN_FLAGS)		GET32(flags);
#undef GETTS
#undef GET32
	/* flags that take the immutable and append-only bits away go first, flags that set them go last */
	if ((cmn & DA_CMN_FLAGS) && !(flags & (UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND))) {
		error = attr_set_flags(td, fd, upath, atflag, flags);
		if (error != 0)
			return (error);
		cmn &= ~DA_CMN_FLAGS;
	}
	if (cmn & (DA_CMN_MODTIME | DA_CMN_ACCTIME)) {
		error = upath != NULL ? kern_utimensat(td, fd, upath, UIO_USERSPACE, ts, UIO_SYSSPACE, atflag) : kern_futimens(td, fd, ts, UIO_SYSSPACE);
		if (error != 0)
			return (error);
	}
	if (cmn & (DA_CMN_OWNERID | DA_CMN_GRPID)) {
		if (upath != NULL)
			error = kern_fchownat(td, fd, upath, UIO_USERSPACE, (int)uid, (int)gid, atflag);
		else {
			struct fchown_args oa;

			bzero(&oa, sizeof(oa));
			oa.fd = fd; oa.uid = (int)uid; oa.gid = (int)gid;
			error = sys_fchown(td, &oa);
		}
		if (error != 0)
			return (error);
	}
	if (cmn & DA_CMN_ACCESSMASK) {
		if (upath != NULL)
			error = kern_fchmodat(td, fd, upath, UIO_USERSPACE, mode & ALLPERMS, atflag);
		else {
			struct fchmod_args ma;

			bzero(&ma, sizeof(ma));
			ma.fd = fd; ma.mode = mode & ALLPERMS;
			error = sys_fchmod(td, &ma);
		}
		if (error != 0)
			return (error);
	}
	return ((cmn & DA_CMN_FLAGS) ? attr_set_flags(td, fd, upath, atflag, flags) : 0);
}

static int
darwin_setattrlist(struct thread *td, struct darwin_args *uap)		/* (path, alist, buffer, size, options) */
{
	return (attr_set(td, AT_FDCWD, (const char *)uap->a[0], (const void *)uap->a[1], (const void *)uap->a[2], (size_t)uap->a[3], (int)uap->a[4]));
}

static int
darwin_fsetattrlist(struct thread *td, struct darwin_args *uap)		/* (fd, alist, buffer, size, options) */
{
	return (attr_set(td, (int)uap->a[0], NULL, (const void *)uap->a[1], (const void *)uap->a[2], (size_t)uap->a[3], (int)uap->a[4]));
}

static int
darwin_setattrlistat(struct thread *td, struct darwin_args *uap)	/* (dirfd, path, alist, buffer, size, options) */
{
	return (attr_set(td, (int)uap->a[0] == -2 ? AT_FDCWD : (int)uap->a[0], (const char *)uap->a[1], (const void *)uap->a[2], (const void *)uap->a[3], (size_t)uap->a[4], (int)uap->a[5]));
}

/* getattrlistbulk(fd, alist, buffer, size, options): the entries of a directory, each with the attributes (the form of getattrlist, with ATTR_CMN_RETURNED_ATTRS); the count comes back, 0 at the end */
static int
darwin_getattrlistbulk(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a;
	struct file *fp;
	cap_rights_t rights;
	char dirpath[MAXPATHLEN] = "/", path[MAXPATHLEN];
	char *kbuf, *fullpath = NULL, *freepath = NULL;
	size_t bufsize = (size_t)uap->a[3], used = 0, off;
	int fd = (int)uap->a[0], error, count = 0, kb = 4096;
	off_t base = 0;
	ssize_t resid = 0;
	size_t got;
	bool full = false;
	off_t cursor, prevcur;

	if (getvnode(td, fd, cap_rights_init_one(&rights, CAP_FSTAT), &fp) != 0)
		return (EBADF);
	{
		struct vnode *vp = fp->f_vnode;

		vref(vp);
		if (vn_fullpath(vp, &fullpath, &freepath) == 0 && fullpath != NULL)
			strlcpy(dirpath, fullpath, sizeof(dirpath));
		vrele(vp);
		if (freepath != NULL)
			free(freepath, M_TEMP);
		fdrop(fp, td);
	}
	if (darwin_debug >= 1)
		printf("darwinator: %s[%d]: getattrlistbulk %s\n", td->td_proc->p_comm, td->td_proc->p_pid, dirpath);
	kbuf = malloc(kb, M_DARWIN, M_WAITOK);
	if (kern_lseek(td, fd, 0, SEEK_CUR) == 0) cursor = td->td_uretoff.tdu_off; else cursor = 0;	/* where the unread entries begin */
	while (!full) {
		error = kern_getdirentries(td, fd, kbuf, kb, &base, &resid, UIO_SYSSPACE);
		if (error != 0 || (got = kb - resid) == 0)
			break;
		for (off = 0; off + offsetof(struct dirent, d_name) <= got && !full; ) {
			struct dirent *de = (struct dirent *)(kbuf + off);
			struct stat sb;
			size_t elen;

			if (de->d_reclen == 0)
				break;
			off += de->d_reclen;
			prevcur = cursor;
			cursor = de->d_off;
			if (de->d_fileno == 0 || (de->d_namlen == 1 && de->d_name[0] == '.') || (de->d_namlen == 2 && de->d_name[0] == '.' && de->d_name[1] == '.'))
				continue;
			snprintf(path, sizeof(path), "%s%s%.*s", dirpath, strcmp(dirpath, "/") == 0 ? "" : "/", (int)de->d_namlen, de->d_name);
			if (kern_statat(td, AT_SYMLINK_NOFOLLOW, AT_FDCWD, path, UIO_SYSSPACE, &sb) != 0)
				continue;
			a = *uap;
			a.a[0] = 0; a.a[1] = uap->a[1]; a.a[2] = uap->a[2] + used; a.a[3] = bufsize - used; a.a[4] = uap->a[4];
			elen = 0;		/* (the caller's own variable: other processes list directories at the same time) */
			error = attr_fill(td, &a, &sb, path, &elen);
			if (error != 0)
				goto out;
			if (elen > bufsize - used) {			/* does not fit: this entry is for the next call (the position goes back to it) */
				if (count == 0) { error = ERANGE; goto out; }
				(void)kern_lseek(td, fd, prevcur, SEEK_SET);
				full = true;
				break;
			}
			used += elen;
			count++;
			if (bufsize - used < 64) { full = true; (void)kern_lseek(td, fd, cursor, SEEK_SET); break; }
		}
		if (!full && off < got)
			break;
	}
out:
	free(kbuf, M_DARWIN);
	if (error == 0)
		td->td_retval[0] = count;
	return (error);
}

static int
darwin_getattrlist(struct thread *td, struct darwin_args *uap)
{
	char path[MAXPATHLEN];
	struct stat sb;
	int error = copyinstr((void *)uap->a[0], path, sizeof(path), NULL);

	if (error != 0)
		return (error);
	error = kern_statat(td, ((uint32_t)uap->a[4] & 1) ? AT_SYMLINK_NOFOLLOW : 0, AT_FDCWD, path, UIO_SYSSPACE, &sb);
	return (error != 0 ? error : attr_fill(td, uap, &sb, path, NULL));
}

/* getattrlistat(fd, path, alist, buffer, size, options): relative to a directory */
static int
darwin_getattrlistat(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;
	char path[MAXPATHLEN];
	struct stat sb;
	int error = copyinstr((void *)uap->a[1], path, sizeof(path), NULL);

	if (error != 0)
		return (error);
	a.a[1] = uap->a[2]; a.a[2] = uap->a[3]; a.a[3] = uap->a[4]; a.a[4] = uap->a[5];
	error = kern_statat(td, ((uint32_t)uap->a[5] & 1) ? AT_SYMLINK_NOFOLLOW : 0, (int)uap->a[0] == -2 ? AT_FDCWD : (int)uap->a[0], path, UIO_SYSSPACE, &sb);
	return (error != 0 ? error : attr_fill(td, &a, &sb, path, NULL));
}

/* fgetattrlist(fd, alist, buffer, size, options): the name comes from the path of the vnode when the kernel knows one */
static int
darwin_fgetattrlist(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;
	struct stat sb;
	char fpath[MAXPATHLEN] = "?";
	struct file *fp;
	cap_rights_t rights;
	int error = kern_fstat(td, (int)uap->a[0], &sb);

	if (error == 0 && getvnode(td, (int)uap->a[0], cap_rights_init_one(&rights, CAP_FSTAT), &fp) == 0) {	/* the name and the full path come from the path of the vnode when it has one */
		char *fullpath = NULL, *freepath = NULL;
		struct vnode *vp = fp->f_vnode;

		vref(vp);
		if (vn_fullpath(vp, &fullpath, &freepath) == 0 && fullpath != NULL)
			strlcpy(fpath, fullpath, sizeof(fpath));
		vrele(vp);
		if (freepath != NULL)
			free(freepath, M_TEMP);
		fdrop(fp, td);
	}
	a.a[0] = 0; a.a[1] = uap->a[1]; a.a[2] = uap->a[2]; a.a[3] = uap->a[3]; a.a[4] = uap->a[4];
	return (error != 0 ? error : attr_fill(td, &a, &sb, fpath, NULL));
}
static int
kern_write_fd(struct thread *td, int fd, const void *buf, size_t len)
{
	struct iovec iov = { .iov_base = __DECONST(void *, buf), .iov_len = len };
	struct uio auio = { .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = len, .uio_segflg = UIO_USERSPACE, .uio_rw = UIO_WRITE, .uio_td = td };

	return (kern_writev(td, fd, &auio));
}
/* sendto to an AF_INET6 address: the family byte of the program's sockaddr is 30; it is FreeBSD's 28 for the duration of the call (and put back) */
static int
darwin_sendto6(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;
	uint8_t fam = 0, fix = AF_INET6;
	char *addr = (char *)uap->a[4];
	bool swapped = false;
	int error;

	a.a[3] = darwin_msgflags_pub((int)a.a[3]);
	if (darwin_necp_npolicies != 0 && addr != NULL) {
		struct sockaddr *sa;

		if (getsockaddr(&sa, (const struct sockaddr *)addr, (size_t)uap->a[5]) == 0) {
			if (sa->sa_family == DARWIN_AF_INET6)
				sa->sa_family = AF_INET6;
			error = darwin_necp_socket_check(td, (int)uap->a[0], sa);
			free(sa, M_SONAME);
			if (error != 0)
				return (error);
		}
	}
	if (nxnu_is_agent(td, (int)uap->a[0]) || nxnu_is_utun(td, (int)uap->a[0]))	/* a message to the network agent control, a packet into a tunnel */
		return (kern_write_fd(td, (int)uap->a[0], (const void *)uap->a[1], (size_t)uap->a[2]));
	if (addr != NULL && uap->a[5] >= 2 && copyin(addr + 1, &fam, 1) == 0 && fam == DARWIN_AF_INET6 && copyout(&fix, addr + 1, 1) == 0)
		swapped = true;
	error = sys_sendto(td, (struct sendto_args *)&a);
	if (swapped) {
		uint8_t back = DARWIN_AF_INET6;

		(void)copyout(&back, addr + 1, 1);
	}
	return (error);
}

/* ---- the entries ---- */

static const struct {
	int		num, nargs;
	sy_call_t	*fn;
	int		auevent;
	const char	*name;
} darwin_event[] = {
#define	E(num, nargs, fn, ev, name)	{ (num), (nargs), (sy_call_t *)(fn), (ev), (name) }
	E(220, 5, darwin_getattrlist,	AUE_GETATTRLIST,	"getattrlist"),
	E(221, 5, darwin_setattrlist,	AUE_SETATTRLIST,	"setattrlist"),
	E(229, 5, darwin_fsetattrlist,	AUE_SETATTRLIST,	"fsetattrlist"),
	E(524, 6, darwin_setattrlistat,	AUE_SETATTRLIST,	"setattrlistat"),
	E(228, 5, darwin_fgetattrlist,	AUE_GETATTRLIST,	"fgetattrlist"),
	E(476, 6, darwin_getattrlistat,	AUE_GETATTRLIST,	"getattrlistat"),
	E(410, 1, darwin_sigsuspend,	AUE_SIGSUSPEND,		"sigsuspend_nocancel"),
	E(14,  3, darwin_mknod,		AUE_MKNOD,		"mknod"),
	E(347, 3, darwin_getfsstat64,	AUE_GETFSSTAT,		"getfsstat64"),
	E(362, 0, sys_kqueue,		AUE_KQUEUE,		"kqueue"),
	E(363, 6, darwin_kevent,	AUE_NULL,		"kevent"),
	E(369, 7, darwin_kevent64,	AUE_NULL,		"kevent64"),
	E(374, 8, darwin_kevent_qos,	AUE_NULL,		"kevent_qos"),
	E(375, 8, darwin_kevent_id,	AUE_NULL,		"kevent_id"),
	E(461, 5, darwin_getattrlistbulk,	AUE_NULL,		"getattrlistbulk"),
	E(46,  3, darwin_sigaction,	AUE_SIGACTION,		"sigaction"),
	E(53,  2, sys_sigaltstack,	AUE_SIGALTSTACK,	"sigaltstack"),
	E(52,  1, darwin_sigpending,	AUE_SIGPENDING,		"sigpending"),
	E(111, 1, darwin_sigsuspend,	AUE_SIGSUSPEND,		"sigsuspend"),
	E(83,  3, darwin_setitimer,	AUE_SETITIMER,		"setitimer"),
	E(86,  2, darwin_getitimer,	AUE_GETITIMER,		"getitimer"),
	/* these replace the entries of syscalls_more.c (the address families) */
	E(104, 3, darwin_bind,		AUE_BIND,		"bind"),
	E(98,  3, darwin_connect,	AUE_CONNECT,		"connect"),
	E(447, 8, darwin_connectx,	AUE_CONNECT,		"connectx"),
	E(448, 3, darwin_disconnectx,	AUE_SHUTDOWN,		"disconnectx"),
	E(409, 3, darwin_connect,	AUE_CONNECT,		"connect_nocancel"),
	E(30,  3, darwin_accept,	AUE_ACCEPT,		"accept"),
	E(404, 3, darwin_accept,	AUE_ACCEPT,		"accept_nocancel"),
	E(32,  3, darwin_getsockname,	AUE_GETSOCKNAME,	"getsockname"),
	E(31,  3, darwin_getpeername,	AUE_GETPEERNAME,	"getpeername"),
	E(133, 6, darwin_sendto6,	AUE_SENDTO,		"sendto"),
	E(413, 6, darwin_sendto6,	AUE_SENDTO,		"sendto_nocancel"),
	E(29,  6, darwin_recvfrom,	AUE_RECVFROM,		"recvfrom"),
	E(403, 6, darwin_recvfrom,	AUE_RECVFROM,		"recvfrom_nocancel"),
#undef E
};

void
darwin_event_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_event); i++) {
		int n = darwin_event[i].num;

		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_event[i].nargs, .sy_call = darwin_event[i].fn,
		    .sy_auevent = darwin_event[i].auevent, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_event[i].name;
	}
}
