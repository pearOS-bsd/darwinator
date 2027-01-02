/*
 * The BSD class, continued: what a recent libSystem uses and the earlier files do not have.
 *   - the *at family (openat, fstatat64, faccessat, fchmodat, fchownat, linkat, unlinkat, readlinkat, symlinkat, mkdirat,
 *     renameat): AT_FDCWD is -2 on Darwin (-100 here) and the AT_* flags have other values;
 *   - extended attributes (getxattr ... flistxattr) on FreeBSD's extattr in the "user" namespace;
 *   - ulock_wait / ulock_wake (what os_unfair_lock and libdispatch wait on), on an address-keyed sleep;
 *   - thread_selfid, __pthread_kill (by thread id), csops, shared_region_check_np (there is no shared region: ENOMEM).
 */
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/sx.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/endian.h>
#include <vm/uma.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "codesign.h"
#include "darwin_abi.h"
#include "mach_suspend.h"

/* ---- the *at family ---- */

#define	DARWIN_AT_FDCWD			(-2)
#define	DARWIN_AT_EACCESS		0x0010
#define	DARWIN_AT_SYMLINK_NOFOLLOW	0x0020
#define	DARWIN_AT_SYMLINK_FOLLOW	0x0040
#define	DARWIN_AT_REMOVEDIR		0x0080
#define	DARWIN_AT_REMOVEDIR_DATALESS	0x0100

static int
dfd(int64_t fd)
{
	return ((int)fd == DARWIN_AT_FDCWD ? AT_FDCWD : (int)fd);
}

static int
dat(int64_t d)
{
	int f = 0;

	if (d & DARWIN_AT_EACCESS)		f |= AT_EACCESS;
	if (d & DARWIN_AT_SYMLINK_NOFOLLOW)	f |= AT_SYMLINK_NOFOLLOW;
	if (d & DARWIN_AT_SYMLINK_FOLLOW)	f |= AT_SYMLINK_FOLLOW;
	if (d & DARWIN_AT_REMOVEDIR)		f |= AT_REMOVEDIR;
	if (d & DARWIN_AT_REMOVEDIR_DATALESS)	f |= AT_REMOVEDIR;	/* removefile(3), so rm -r: no file is dataless here, so it is a directory removal (as unlink it failed with EPERM) */
	return (f);
}

static int
darwin_openat(struct thread *td, struct darwin_args *uap)
{
	return (darwin_kopen(td, dfd(uap->a[0]), (const char *)uap->a[1], (int)uap->a[2], (int)uap->a[3]));
}

static int
darwin_fstatat64(struct thread *td, struct darwin_args *uap)
{
	struct stat sb;
	int error = kern_statat(td, dat(uap->a[3]), dfd(uap->a[0]), (const char *)uap->a[1], UIO_USERSPACE, &sb);

	if (error == 0)
		sb.st_flags |= darwin_rootless_flags(td, -1, dfd(uap->a[0]), (const char *)uap->a[1], UIO_USERSPACE,
		    (dat(uap->a[3]) & AT_SYMLINK_NOFOLLOW) != 0);
	return (error != 0 ? error : darwin_stat_out(td, &sb, (void *)uap->a[2]));
}

static int
darwin_faccessat(struct thread *td, struct darwin_args *uap)
{
	return (kern_accessat(td, dfd(uap->a[0]), (const char *)uap->a[1], UIO_USERSPACE, dat(uap->a[3]), (int)uap->a[2]));
}

static int
darwin_fchmodat(struct thread *td, struct darwin_args *uap)
{
	return (kern_fchmodat(td, dfd(uap->a[0]), (const char *)uap->a[1], UIO_USERSPACE, (mode_t)uap->a[2], dat(uap->a[3])));
}

static int
darwin_fchownat(struct thread *td, struct darwin_args *uap)
{
	return (kern_fchownat(td, dfd(uap->a[0]), (const char *)uap->a[1], UIO_USERSPACE, (int)uap->a[2], (int)uap->a[3],
	    dat(uap->a[4])));
}

static int
darwin_linkat(struct thread *td, struct darwin_args *uap)
{
	return (kern_linkat(td, dfd(uap->a[0]), dfd(uap->a[2]), (const char *)uap->a[1], (const char *)uap->a[3], UIO_USERSPACE,
	    dat(uap->a[4])));
}

static int
darwin_unlinkat(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;

	a.a[0] = dfd(a.a[0]);
	a.a[2] = dat(a.a[2]);
	return (sys_unlinkat(td, (struct unlinkat_args *)&a));
}

static int
darwin_readlinkat(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;

	a.a[0] = dfd(a.a[0]);
	return (sys_readlinkat(td, (struct readlinkat_args *)&a));
}

static int
darwin_symlinkat(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args a = *uap;

	a.a[1] = dfd(a.a[1]);
	return (sys_symlinkat(td, (struct symlinkat_args *)&a));
}

static int
darwin_mkdirat(struct thread *td, struct darwin_args *uap)
{
	int fd = dfd(uap->a[0]), error;
	const char *path = (const char *)uap->a[1];
	bool fresh = darwin_qtn_new(td, fd, path);

	if ((error = kern_mkdirat(td, fd, path, UIO_USERSPACE, (int)uap->a[2])) == 0 && fresh)
		darwin_qtn_created(td, fd, path, -1);
	return (error);
}

static int
darwin_renameat(struct thread *td, struct darwin_args *uap)
{
	int error = kern_renameat(td, dfd(uap->a[0]), (const char *)uap->a[1], dfd(uap->a[2]), (const char *)uap->a[3], UIO_USERSPACE);

	if (error == 0)
		darwin_name_prime(td, dfd(uap->a[2]), (const char *)uap->a[3]);
	return (error);
}

/* ---- extended attributes: Darwin's names are FreeBSD's names in the "user" namespace; XATTR_NOFOLLOW is 1 ---- */

#define	XATTR_NOFOLLOW	0x0001

/* kern_extattr_* take the attribute name in kernel memory and the data in user memory (they build a user uio) */
static int
xattr_name(const void *uname, char *name)
{
	return (copyinstr(uname, name, EXTATTR_MAXNAMELEN + 1, NULL));
}

/* the marks of System Integrity Protection are in the system namespace, all other names in the user namespace */
static int
xattr_ns(const char *name)
{
	return (darwin_rootless_name(name) ? EXTATTR_NAMESPACE_SYSTEM : EXTATTR_NAMESPACE_USER);
}

static int
darwin_getxattr(struct thread *td, struct darwin_args *uap)
{
	char name[EXTATTR_MAXNAMELEN + 1];
	int error;

	if (uap->a[4] != 0)
		return (EINVAL);			/* a position: resource forks only */
	if ((error = xattr_name((const void *)uap->a[1], name)) != 0)
		return (error);
	if (darwin_rootless_name(name))		/* a mark of System Integrity Protection: everybody may read it */
		return (darwin_rootless_getxattr(td, -1, AT_FDCWD, (const char *)uap->a[0], (uap->a[5] & XATTR_NOFOLLOW) != 0, name,
		    (void *)uap->a[2], uap->a[2] == 0 ? 0 : (size_t)uap->a[3]));
	return (kern_extattr_get_path(td, (const char *)uap->a[0], EXTATTR_NAMESPACE_USER, name, (void *)uap->a[2],
	    uap->a[2] == 0 ? 0 : (size_t)uap->a[3], (uap->a[5] & XATTR_NOFOLLOW) ? NOFOLLOW : FOLLOW, UIO_USERSPACE));
}

static int
darwin_fgetxattr(struct thread *td, struct darwin_args *uap)
{
	char name[EXTATTR_MAXNAMELEN + 1];
	int error;

	if (uap->a[4] != 0)
		return (EINVAL);
	if ((error = xattr_name((const void *)uap->a[1], name)) != 0)
		return (error);
	if (darwin_rootless_name(name))
		return (darwin_rootless_getxattr(td, (int)uap->a[0], 0, NULL, false, name, (void *)uap->a[2],
		    uap->a[2] == 0 ? 0 : (size_t)uap->a[3]));
	return (kern_extattr_get_fd(td, (int)uap->a[0], EXTATTR_NAMESPACE_USER, name, (void *)uap->a[2],
	    uap->a[2] == 0 ? 0 : (size_t)uap->a[3]));
}

static int
darwin_setxattr(struct thread *td, struct darwin_args *uap)
{
	char name[EXTATTR_MAXNAMELEN + 1];
	int error;

	if (uap->a[4] != 0)
		return (EINVAL);
	if ((error = xattr_name((const void *)uap->a[1], name)) != 0)
		return (error);
	if (darwin_qtn_no_setxattr(td, name))
		return (EPERM);
	error = kern_extattr_set_path(td, (const char *)uap->a[0], xattr_ns(name), name, (void *)uap->a[2],
	    (size_t)uap->a[3], (uap->a[5] & XATTR_NOFOLLOW) ? NOFOLLOW : FOLLOW, UIO_USERSPACE);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

static int
darwin_fsetxattr(struct thread *td, struct darwin_args *uap)
{
	char name[EXTATTR_MAXNAMELEN + 1];
	int error;

	if (uap->a[4] != 0)
		return (EINVAL);
	if ((error = xattr_name((const void *)uap->a[1], name)) != 0)
		return (error);
	if (darwin_qtn_no_setxattr(td, name))
		return (EPERM);
	error = kern_extattr_set_fd(td, (int)uap->a[0], xattr_ns(name), name, (void *)uap->a[2], (size_t)uap->a[3]);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

static int
darwin_removexattr(struct thread *td, struct darwin_args *uap)
{
	char name[EXTATTR_MAXNAMELEN + 1];
	int error;

	if ((error = xattr_name((const void *)uap->a[1], name)) != 0)
		return (error);
	error = kern_extattr_delete_path(td, (const char *)uap->a[0], xattr_ns(name), name,
	    (uap->a[2] & XATTR_NOFOLLOW) ? NOFOLLOW : FOLLOW, UIO_USERSPACE);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

static int
darwin_fremovexattr(struct thread *td, struct darwin_args *uap)
{
	char name[EXTATTR_MAXNAMELEN + 1];
	int error;

	if ((error = xattr_name((const void *)uap->a[1], name)) != 0)
		return (error);
	error = kern_extattr_delete_fd(td, (int)uap->a[0], xattr_ns(name), name);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

/* the names come from FreeBSD as length-prefixed strings, to Darwin as NUL terminated ones */
static int
xattr_list_out(struct thread *td, char *kbuf, size_t klen, void *ubuf, size_t usize)
{
	char *out;
	size_t i = 0, o = 0;
	int error = 0;

	out = malloc(MAX(klen, 1), M_DARWIN, M_WAITOK);
	while (i < klen) {
		size_t n = (unsigned char)kbuf[i++];

		if (i + n > klen)
			break;
		memcpy(out + o, kbuf + i, n);
		out[o + n] = '\0';
		o += n + 1;
		i += n;
	}
	if (ubuf != NULL) {
		if (usize < o)
			error = ERANGE;
		else
			error = copyout(out, ubuf, o);
	}
	if (error == 0)
		td->td_retval[0] = o;
	free(out, M_DARWIN);
	return (error);
}

static int
darwin_listxattr_common(struct thread *td, int fd, const char *path, void *ubuf, size_t usize, int options)
{
	struct iovec iov;
	struct uio auio;
	char *kbuf;
	size_t klen = 65536;
	int error;

	kbuf = malloc(klen, M_DARWIN, M_WAITOK);
	iov.iov_base = kbuf;
	iov.iov_len = klen;
	auio.uio_iov = &iov;
	auio.uio_iovcnt = 1;
	auio.uio_offset = 0;
	auio.uio_resid = klen;
	auio.uio_segflg = UIO_SYSSPACE;
	auio.uio_rw = UIO_READ;
	auio.uio_td = td;
	if (path != NULL)
		error = kern_extattr_list_path(td, path, EXTATTR_NAMESPACE_USER, &auio, (options & XATTR_NOFOLLOW) ? NOFOLLOW : FOLLOW,
		    UIO_USERSPACE);
	else
		error = kern_extattr_list_fd(td, fd, EXTATTR_NAMESPACE_USER, &auio);
	if (error == 0) {
		size_t n = klen - auio.uio_resid;

		n = darwin_rootless_listxattr(td, fd, AT_FDCWD, path, (options & XATTR_NOFOLLOW) != 0, kbuf, n, klen);
		error = xattr_list_out(td, kbuf, n, ubuf, usize);
	}
	free(kbuf, M_DARWIN);
	return (error);
}

static int
darwin_listxattr(struct thread *td, struct darwin_args *uap)
{
	return (darwin_listxattr_common(td, -1, (const char *)uap->a[0], (void *)uap->a[1], (size_t)uap->a[2], (int)uap->a[3]));
}

static int
darwin_flistxattr(struct thread *td, struct darwin_args *uap)
{
	return (darwin_listxattr_common(td, (int)uap->a[0], NULL, (void *)uap->a[1], (size_t)uap->a[2], (int)uap->a[3]));
}

/* ---- ulock_wait / ulock_wake: sleeping on an address (private to the process: the shared variants use the same key) ---- */

#define	UL_OP_MASK		0xff
#define	ULF_WAKE_ALL		0x00000100
#define	ULF_WAKE_THREAD		0x00000200		/* wake the thread whose Mach port is the wake value: we cannot tell which one sleeps where, so all of them wake and look at their word again */
#define	ULF_NO_ERRNO		0x01000000

/* the sleep channel of a user address: the same address (libobjc's runtimeLock, the shared cache) is in every Mac process, so the process is part of the key: a wakeup_one in the Dock must not wake a thread of the Finder (the wake was lost: the Finder stayed asleep) */
static void *
ulock_chan(struct proc *p, uint64_t addr)
{
	return ((void *)(uintptr_t)(addr ^ ((uint64_t)p->p_pid << 47)));
}

/* an sx lock, not a mutex: reading the user's word can fault, and a fault sleeps */
static struct sx ulock_sx;
SX_SYSINIT(darwin_ulock, &ulock_sx, "darwin ulock");

/* A waiter sleeps on its OWN address (&me), not on the address of the lock: a wake picks the waiter it counts as woken (the first of the list) and wakes exactly that one.  With the lock's address as the
 * sleep channel wakeup_one() takes the sleeping thread with the best scheduling priority, which is not the first of the list: the waiter that ran was not the one counted as woken, so it saw one waiter
 * fewer than there were, os_unfair_lock kept no "waiters" bit, its unlock woke nobody and the thread counted as woken slept on for ever (only the 5 s poll below found the changed word: "changed
 * without a wake" in dmesg, 10 s stalls in every Mach program that has threads of different priorities, a titled window of a Mac program among them). */
/* the threads that sleep in ulock_wait (under ulock_sx).  XNU's ulock_wait returns the number of OTHER waiters of the address when it was woken (0: none left); libplatform's os_unfair_lock
 * uses it: a woken waiter that sees more waiters takes the lock WITHOUT the "no waiters" bit, so its unlock wakes the next one.  Returning always 0 lost the wakeups of the others (the lock word went back to 0
 * with threads still asleep: the main thread of a SwiftUI app stayed in _FileCacheLockTransitionToPreparer for ever). */
struct ulock_waiter {
	TAILQ_ENTRY(ulock_waiter)	link;
	void				*chan;		/* the address (and process) it waits on: what a wake looks for */
	bool				woken;		/* a wake already chose it: it is not one of the "others" any more (it only has not run yet) */
};
static TAILQ_HEAD(, ulock_waiter) ulock_waiters = TAILQ_HEAD_INITIALIZER(ulock_waiters);

static int
ulock_others(struct ulock_waiter *self)
{
	struct ulock_waiter *w;
	int n = 0;

	TAILQ_FOREACH(w, &ulock_waiters, link)
		if (w != self && !w->woken && w->chan == self->chan)
			n++;
	return (n);
}

static int
darwin_ulock_wait_common(struct thread *td, uint32_t op, uint64_t addr, uint64_t value, uint64_t timeout_us)
{
	uint32_t cur;
	struct ulock_waiter me;
	int error = 0, timo = 0, wide = ((op & UL_OP_MASK) == 5 || (op & UL_OP_MASK) == 6), others = 0;

	if (timeout_us != 0)
		timo = MAX(1, (int)(timeout_us * hz / 1000000));
	sx_xlock(&ulock_sx);
	if (wide) {
		uint64_t c64;

		if (fueword((void *)addr, (long *)&c64) == -1) { sx_xunlock(&ulock_sx); return (EFAULT); }
		if (c64 != value) { sx_xunlock(&ulock_sx); td->td_retval[0] = 0; return (0); }
	} else {
		if (fueword32((void *)addr, (int32_t *)&cur) == -1) { sx_xunlock(&ulock_sx); return (EFAULT); }
		if (cur != (uint32_t)value) { sx_xunlock(&ulock_sx); td->td_retval[0] = 0; return (0); }
	}
	me.chan = ulock_chan(td->td_proc, addr);
	me.woken = false;
	TAILQ_INSERT_TAIL(&ulock_waiters, &me, link);
	if (timo == 0) {		/* a wait for ever: say so when it lasts (who holds the lock?) */
		int rounds = 0;

		for (;;) {
			error = sx_sleep(&me, &ulock_sx, PCATCH, "ulock", 5 * hz);
			if (error != EWOULDBLOCK)
				break;
			{					/* the word changed and nobody woke us: a lost wakeup (the check makes up for it) */
				uint64_t cw = 0;

				if (fueword((void *)addr, (long *)&cw) == 0 && (wide ? cw != value : (uint32_t)cw != (uint32_t)value)) {
					printf("darwinator: %s[%d] tid %d: ulock %#lx changed without a wake: %#lx -> %#lx (lost wakeup)\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, (u_long)addr, (u_long)value, (u_long)cw);
					error = 0;
					break;
				}
			}
			if (++rounds == 2) {			/* 10 s */
				struct thread *t2;
				uint64_t now = 0;

				(void)fueword((void *)addr, (long *)&now);
				printf("darwinator: %s[%d] tid %d: ulock stuck for 10 s: op %#x addr %#lx waited on %#lx now %#lx\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, op, (u_long)addr, (u_long)value, (u_long)now);
				PROC_LOCK(td->td_proc);
				FOREACH_THREAD_IN_PROC(td->td_proc, t2)
					printf("darwinator:   thread %d: %s\n", t2->td_tid, t2->td_wmesg != NULL ? t2->td_wmesg : "-");
				PROC_UNLOCK(td->td_proc);
			}
		}
	} else
		error = sx_sleep(&me, &ulock_sx, PCATCH, "ulock", timo);
	TAILQ_REMOVE(&ulock_waiters, &me, link);
	others = ulock_others(&me);
	sx_xunlock(&ulock_sx);
	if (error == EWOULDBLOCK)
		error = ETIMEDOUT;
	else if (error == ERESTART)
		error = EINTR;
	td->td_retval[0] = (error == 0) ? others : 0;		/* as XNU: the other waiters of the address */
	return (error);
}

static int
darwin_ulock_wait(struct thread *td, struct darwin_args *uap)
{
	uint32_t op = (uint32_t)uap->a[0];
	int error = darwin_ulock_wait_common(td, op, uap->a[1], uap->a[2], (uint32_t)uap->a[3]);

	if (error != 0 && (op & ULF_NO_ERRNO)) {
		td->td_retval[0] = -error;		/* the error comes as a negative result */
		return (0);
	}
	return (error);
}

static int
darwin_ulock_wait2(struct thread *td, struct darwin_args *uap)
{
	uint32_t op = (uint32_t)uap->a[0];
	int error = darwin_ulock_wait_common(td, op, uap->a[1], uap->a[2], uap->a[3] / 1000);	/* nanoseconds */

	if (error != 0 && (op & ULF_NO_ERRNO)) {
		td->td_retval[0] = -error;
		return (0);
	}
	return (error);
}

static int
darwin_ulock_wake(struct thread *td, struct darwin_args *uap)
{
	uint32_t op = (uint32_t)uap->a[0];

	struct ulock_waiter *w;
	void *chan = ulock_chan(td->td_proc, uap->a[1]);

	sx_xlock(&ulock_sx);
	if (op & (ULF_WAKE_ALL | ULF_WAKE_THREAD)) {
		TAILQ_FOREACH(w, &ulock_waiters, link)
			if (w->chan == chan && !w->woken) {
				w->woken = true;
				wakeup(w);
			}
	} else {
		TAILQ_FOREACH(w, &ulock_waiters, link)
			if (w->chan == chan && !w->woken) {
				w->woken = true;
				wakeup(w);
				break;
			}
	}
	sx_xunlock(&ulock_sx);
	td->td_retval[0] = 0;
	return (0);
}

/* ---- ids, kill, code signing, the shared region ---- */

static int
darwin_thread_selfid(struct thread *td, struct darwin_args *uap __unused)
{
	td->td_retval[0] = td->td_tid;
	return (0);
}

static int
darwin_pthread_kill(struct thread *td, struct darwin_args *uap)	/* the "thread port" is the thread id here (thread_selfid) */
{
	struct thr_kill_args a = { .id = (long)uap->a[0], .sig = (int)uap->a[1] };
	long tid = darwin_thread_port_tid(td, (uint32_t)uap->a[0]);		/* libpthread passes the thread's port name (mach_thread_self), thread_selfid's id also works */

	if (tid >= 0)
		a.id = tid;
	return (sys_thr_kill(td, &a));
}

extern int darwin_entitlements;		/* kern.darwinator.entitlements (darwinator.c) */

/* The entitlement checks of the kernel (IOTaskHasEntitlement and the MAC hooks): what the verified signature of the process allows (codesign.c). */
int
darwin_has_entitlement(struct thread *td, const char *key)
{
	return (darwin_cs_entitled(td->td_proc, key));
}

bool
darwin_has_signature(struct thread *td)
{
	return (darwin_cs_signed(td->td_proc));
}

/* as above for the user clients; kern.darwinator.entitlements=0 answers no */
bool
darwin_entitled(struct thread *td, const char *key)
{
	return (darwin_entitlements != 0 && darwin_cs_entitled(td->td_proc, key));
}

/* The signing identifier of a program (CS_OPS_IDENTITY): the identifier of the CodeDirectory in the code signature of its executable.  A program of pearOS has no signature (the build
 * does not sign: nothing here checks one), but the programs that ask for it compare it with the bundle identifier: IMKLaunchAgentEndpointRegistry -setIMKXPCEndpoint:forBundleIdentifier:
 * invalidates the connection of an input method whose SecTaskCopySigningIdentifier differs from its bundle identifier (found with dtrace: csops op 11 of the agent for AinuIM, answered
 * ENOENT).  A program without a signature that stands in an application bundle (.../X.app/Contents/MacOS/exe) therefore gets what an ad-hoc signature made by the install tool has:
 * the CFBundleIdentifier of its bundle.  ENOENT for anything else. */
static int
darwin_cs_identity(struct thread *td, int pid, char *id, size_t idsz)
{
	struct darwin_cs_info info;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, pid == 0 ? td->td_proc->p_pid : pid };
	char *path, *app, *plist, *k, *s, *e;
	size_t plen = MAXPATHLEN, rd = 0;
	struct nameidata nd;
	struct vnode *vp;
	int error;

	if (darwin_cs_lookup(pid == 0 ? td->td_proc->p_pid : pid, &info) && info.cs != NULL) {
		strlcpy(id, darwin_cs_identifier(info.cs), idsz);
		darwin_cs_rele(info.cs);
		if (id[0] != 0)
			return (0);
	}
	path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK | M_ZERO);
	if (kernel_sysctl(td, mib, 4, path, &plen, NULL, 0, &plen, 0) != 0 || path[0] == 0 ||
	    (app = strstr(path, ".app/Contents/MacOS/")) == NULL) {
		free(path, M_TEMP);
		return (ENOENT);
	}
	strlcpy(app + 5, "Contents/Info.plist", MAXPATHLEN - (size_t)(app + 5 - path));
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKSHARED | LOCKLEAF, UIO_SYSSPACE, path);
	error = namei(&nd);
	free(path, M_TEMP);
	if (error != 0)
		return (ENOENT);
	NDFREE_PNBUF(&nd);
	vp = nd.ni_vp;
	if (vp->v_type != VREG || VOP_ACCESS(vp, VREAD, td->td_ucred, td) != 0 || VOP_OPEN(vp, FREAD, td->td_ucred, td, NULL) != 0) {
		vput(vp);
		return (ENOENT);
	}
	plist = malloc(65536 + 1, M_TEMP, M_WAITOK | M_ZERO);
	{
		ssize_t resid = 0;

		if (vn_rdwr(UIO_READ, vp, plist, 65536, 0, UIO_SYSSPACE, IO_NODELOCKED, td->td_ucred, NOCRED, &resid, td) == 0)
			rd = 65536 - (size_t)resid;
	}
	VOP_CLOSE(vp, FREAD, td->td_ucred, td);
	vput(vp);
	plist[rd] = 0;
	error = ENOENT;
	if ((k = strstr(plist, "<key>CFBundleIdentifier</key>")) != NULL &&
	    (s = strstr(k, "<string>")) != NULL && (e = strstr(s, "</string>")) != NULL && e > s + 8 && (size_t)(e - s - 8) < idsz) {
		memcpy(id, s + 8, (size_t)(e - s - 8));
		id[e - s - 8] = 0;
		error = 0;
	}
	free(plist, M_TEMP);
	return (error);
}

/* the kernel has no memmem */
static const char *
darwin_memmem(const char *h, size_t hl, const char *n, size_t nl)
{
	size_t i;

	if (nl == 0 || hl < nl)
		return (NULL);
	for (i = 0; i + nl <= hl; i++)
		if (h[i] == n[0] && memcmp(h + i, n, nl) == 0)
			return (h + i);
	return (NULL);
}

/* The XML entitlements as the kernel of the Mac hands them out: AMFI serializes the dictionary again, so the blob is not the file's (measured on the Mac VM, x86_64 program signed by codesign): no newline after
 * the XML declaration and the DOCTYPE, the DTD address with https, no newline at the end, one NUL byte after the text (counted in the length).  The dictionary is left as it is (a compact plist stays compact; the order of the keys and white space inside a
 * pretty printed one are not normalized: the readers parse it).  blob = 8 byte header (magic, length) + text; the result has the new length in its header.  Free with M_TEMP. */
static void *
darwin_cs_xml_normalize(const uint8_t *blob, size_t n, size_t *outlen)
{
	static const char doctype[] = "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"https://www.apple.com/DTDs/PropertyList-1.0.dtd\">";
	uint8_t *out = malloc(n + 16 + sizeof(doctype), M_TEMP, M_WAITOK);
	size_t i = 8, o = 8;
	bool typed = darwin_memmem((const char *)blob, n, "<!DOCTYPE", 9) != NULL;	/* the kernel's text always has one (measured) */

	memcpy(out, blob, 8);
	while (i < n) {
		if (blob[i] == '\n' && i > 8 && blob[i - 1] == '>' && ((i + 10 <= n && memcmp(blob + i + 1, "<!DOCTYPE", 9) == 0) || (i + 7 <= n && memcmp(blob + i + 1, "<plist", 6) == 0))) {
			i++;
			continue;
		}
		if (i + 26 <= n && memcmp(blob + i, "\"http://www.apple.com/DTDs", 26) == 0) {
			memcpy(out + o, "\"https://www.apple.com/DTDs", 27);
			o += 27; i += 26;
			continue;
		}
		out[o++] = blob[i++];
		if (!typed && o > 10 && out[o - 1] == '>' && out[o - 2] == '?') {
			memcpy(out + o, doctype, sizeof(doctype) - 1);
			o += sizeof(doctype) - 1;
			typed = true;
			while (i < n && (blob[i] == '\n' || blob[i] == '\r'))
				i++;
		}
	}
	while (o > 8 && (out[o - 1] == '\n' || out[o - 1] == '\r' || out[o - 1] == ' ' || out[o - 1] == '\t'))
		o--;
	out[o++] = 0;				/* the kernel's text ends in a NUL that its length counts (301 bytes where the text is 300) */
	out[4] = (uint8_t)(o >> 24); out[5] = (uint8_t)(o >> 16); out[6] = (uint8_t)(o >> 8); out[7] = (uint8_t)o;
	*outlen = o;
	return (out);
}

/* The answer of csops that has the 8 byte header (magic 0, length incl. the header, big endian: XNU's "fakeheader", magic 0 as measured on the Mac) and a string or a blob after it: too small a buffer gets
 * the header (the length that is needed) and ERANGE. */
static int
darwin_cs_fakeheader_out(const void *data, size_t n, void *ubuf, size_t usize)
{
	uint32_t hdr[2];
	int error;

	hdr[0] = 0;
	hdr[1] = htobe32((uint32_t)(8 + n));
	if (ubuf == NULL || usize < 8)
		return (ERANGE);
	error = copyout(hdr, ubuf, 8);
	if (error == 0 && usize < 8 + n)
		return (ERANGE);
	return (error == 0 ? copyout(data, (char *)ubuf + 8, n) : error);
}

/* csops(pid, ops, useraddr, usersize) and csops_audittoken(pid, ops, useraddr, usersize, audittoken): what the kernel knows of a process's code signature (codesign.c), answered as
 * XNU's csops_internal (bsd/kern/kern_proc.c).  Security's SecCodeCopyGuestWithAttributes / SecCodeCopyPath (ViewBridge's view services ask for the path of their host) read these. */
int darwin_csops(struct thread *td, struct darwin_args *uap);
int
darwin_csops(struct thread *td, struct darwin_args *uap)
{
	int pid = (int)uap->a[0], ops = (int)uap->a[1];
	void *ubuf = (void *)uap->a[2];
	size_t usize = (size_t)uap->a[3], blen;
	struct darwin_cs_info info;
	const uint8_t *bytes;
	bool self, signed_, valid;
	int error = 0;

	if (pid == 0)
		pid = td->td_proc->p_pid;
	self = pid == td->td_proc->p_pid;
	if (!darwin_cs_lookup(pid, &info)) {
		struct proc *p = pfind(pid);

		if (p == NULL)
			return (ESRCH);
		PROC_UNLOCK(p);		/* a native process: unsigned */
	}
	if (td->td_sa.code == 170 && uap->a[4] != 0) {		/* csops_audittoken: the token must be the process's */
		uint32_t tok[8];

		if (copyin((const void *)uap->a[4], tok, sizeof(tok)) != 0)
			error = EFAULT;
		else if ((int)tok[5] != pid || (info.pidversion != 0 && tok[7] != info.pidversion))
			error = ESRCH;
		if (error != 0)
			goto out;
	}
	signed_ = darwin_entitlements != 0 && info.cs != NULL;	/* kern.darwinator.entitlements=0: every program is answered as unsigned (a switch for debugging) */
	valid = signed_ && (info.flags & DCS_VALID) != 0;	/* XNU: what is read out of a signature needs CS_VALID */

	switch (ops) {
	case 0: {					/* CS_OPS_STATUS: the flags (uint32_t) */
		uint32_t flags = signed_ ? info.flags : 0;

		if (ubuf != NULL && usize >= sizeof(flags))
			error = copyout(&flags, ubuf, sizeof(flags));
		break;
	}
	case 6: {					/* CS_OPS_PIDOFFSET: the offset of the program's slice in its file (off_t, 8 bytes) */
		uint64_t off = info.cs != NULL ? darwin_cs_slice_offset(info.cs) : 0;

		if (ubuf != NULL && usize >= sizeof(off))
			error = copyout(&off, ubuf, sizeof(off));
		break;
	}
	case 4: {					/* CS_OPS_PIDPATH */
		char *path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK | M_ZERO);
		size_t plen = MAXPATHLEN;
		int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, pid == 0 ? td->td_proc->p_pid : pid };

		if (kernel_sysctl(td, mib, 4, path, &plen, NULL, 0, &plen, 0) != 0 || path[0] == 0)
			error = ESRCH;
		else if (ubuf == NULL || usize <= strlen(path))
			error = ERANGE;
		else
			error = copyout(path, ubuf, strlen(path) + 1);
		free(path, M_TEMP);
		break;
	}
	case 5:						/* CS_OPS_CDHASH: unsigned: EBADEXEC (ubc_cs_getcdhash, measured) */
		if (!signed_)
			error = DARWIN_ERRNO_RAW + DARWIN_EBADEXEC;
		else if (usize < DCS_CDHASH_LEN)
			error = EINVAL;
		else
			error = copyout(darwin_cs_cdhash(info.cs), ubuf, DCS_CDHASH_LEN);
		break;
	case 7: case 16: {				/* CS_OPS_ENTITLEMENTS_BLOB, CS_OPS_DER_ENTITLEMENTS_BLOB; too small a buffer: the 8 byte header and ERANGE, as XNU */
		void *nb = NULL;

		if (!valid) {
			error = EINVAL;		/* XNU: a process that is not CS_VALID gets EINVAL (measured on the Mac for an unsigned program).  ENOENT made Security's SecTask report an error and AppKit refuse +[NSOpenPanel openPanel] */
			break;
		}
		bytes = darwin_cs_ent(info.cs, ops == 16, &blen);
		if (bytes == NULL)		/* a signature without entitlements: success, nothing is copied (measured) */
			break;
		if (ops == 7)
			bytes = nb = darwin_cs_xml_normalize(bytes, blen, &blen);
		if (ubuf == NULL || usize < 8)
			error = ERANGE;
		else if (usize < blen) {
			error = copyout(bytes, ubuf, 8);
			if (error == 0)
				error = ERANGE;
		} else
			error = copyout(bytes, ubuf, blen);
		free(nb, M_TEMP);
		break;
	}
	case 11: {					/* CS_OPS_IDENTITY: the fakeheader (magic 0, length incl. the header, big endian: measured on the Mac VM) and the identifier */
		char id[256];

		error = signed_ && !valid ? EINVAL : darwin_cs_identity(td, pid, id, sizeof(id));
		if (error == ENOENT)		/* neither a signature nor a bundle: an unsigned program, EINVAL as on the Mac */
			error = EINVAL;
		if (error != 0)
			break;
		error = darwin_cs_fakeheader_out(id, strlen(id) + 1, ubuf, usize);
		break;
	}
	case 10:					/* CS_OPS_BLOB: the whole embedded signature (SuperBlob); too small: the fakeheader and ERANGE.  Unsigned: EINVAL */
		if (!valid) {
			error = EINVAL;
			break;
		}
		bytes = darwin_cs_superblob(info.cs, &blen);
		if (ubuf == NULL || usize < 8)
			error = ERANGE;
		else if (usize < blen) {
			uint32_t hdr[2] = { 0, htobe32((uint32_t)blen) };

			error = copyout(hdr, ubuf, 8);
			if (error == 0)
				error = ERANGE;
		} else
			error = copyout(bytes, ubuf, blen);
		break;
	case 14: {					/* CS_OPS_TEAMID: fakeheader and team identifier; ENOENT for a signature without a team (ad-hoc), EINVAL for an unsigned program */
		const char *team;

		if (!valid) {
			error = EINVAL;
			break;
		}
		team = darwin_cs_team(info.cs);
		error = team[0] == 0 ? ENOENT : darwin_cs_fakeheader_out(team, strlen(team) + 1, ubuf, usize);
		break;
	}
	case 17: {					/* CS_OPS_VALIDATION_CATEGORY (uint32_t): 1 platform (measured), 10 none; EINVAL when unsigned */
		uint32_t cat = info.platform ? 1 : 10;

		if (!valid)
			error = EINVAL;
		else if (ubuf != NULL)
			error = copyout(&cat, ubuf, sizeof(cat));
		break;
	}
	case 1: case 2: case 3: case 8: case 9: case 12: case 13: case 15: {	/* MARKINVALID, MARKHARD, MARKKILL, MARKRESTRICT, SET_STATUS, CLEARINSTALLER, CLEARPLATFORM, CLEAR_LV */
		uint32_t set = 0, clear = 0;

		if (!self && td->td_ucred->cr_uid != 0) {
			error = EPERM;
			break;
		}
		if (ops == 1)
			clear = DCS_VALID;
		else if (ops == 2)
			set = DCS_HARD;
		else if (ops == 3)
			set = DCS_KILL;
		else if (ops == 8)
			set = DCS_RESTRICT;
		else if (ops == 9 && usize >= sizeof(set) && copyin(ubuf, &set, sizeof(set)) == 0)
			set &= DCS_HARD | DCS_KILL | 0x400 | DCS_RESTRICT | 0x1000 | DCS_REQUIRE_LV;	/* only more restrictive */
		else if (ops == 13)
			clear = DCS_PLATFORM_BINARY;
		darwin_cs_setflags(pid, set, clear);
		break;
	}
	default:					/* the rest needs a signature of the kernel's kind: CPUTYPE and the others */
		error = ENOENT;
		break;
	}
	if (darwin_debug >= 2)
		printf("darwinator: %s[%d]: csops pid %d op %d size %zu -> %d\n", td->td_proc->p_comm, td->td_proc->p_pid, pid, ops, usize, error);
out:
	darwin_cs_rele(info.cs);
	return (error);
}

static int
darwin_shared_region_check_np(struct thread *td __unused, struct darwin_args *uap __unused)
{
	return (ENOMEM);			/* no dyld shared cache is mapped: dyld loads the libraries itself */
}


/* ---- bsdthread_register / bsdthread_create / bsdthread_terminate: the threads of libpthread ----
 * libpthread registers the address of its thread start routine; bsdthread_create then makes a thread that begins there with
 * (pthread, kport, func, arg, stack, flags) in the first six argument registers and the stack pointer at the stack given. */

#include <sys/thr.h>
#if defined(__amd64__)
#include <machine/pcb.h>
#include <machine/segments.h>
#include <machine/md_var.h>
#endif

static struct mtx pth_mtx;
MTX_SYSINIT(darwin_pth, &pth_mtx, "darwin pthread", MTX_DEF);
static struct { struct proc *p; pid_t pid; uint64_t start, wqstart, pthsize; } pth_reg[512];	/* 64 evicted a live process once a session had more Mach processes */

static int
darwin_bsdthread_register(struct thread *td, struct darwin_args *uap)
{
	struct proc *p = td->td_proc;
	int i, slot = -1;

	mtx_lock(&pth_mtx);
	for (i = 0; i < (int)nitems(pth_reg); i++) {
		if (pth_reg[i].p == p && pth_reg[i].pid == p->p_pid) { slot = i; break; }
		if (slot < 0 && pth_reg[i].p == NULL)
			slot = i;
	}
	if (slot < 0)
		slot = p->p_pid % nitems(pth_reg);	/* full: the oldest entry of that hash slot goes */
	pth_reg[slot].p = p;
	pth_reg[slot].pid = p->p_pid;
	pth_reg[slot].start = uap->a[0];
	pth_reg[slot].wqstart = uap->a[1];
	pth_reg[slot].pthsize = uap->a[2];
	mtx_unlock(&pth_mtx);
	/* the features of the kernel side (PTHREAD_FEATURE_*): dispatch function, fine priorities, bsdthread_ctl, set self, QoS maintenance and default; libpthread keeps them and libdispatch asks for them at its start (a value of 0 means: not initialized).  With the kevent bit (libdispatch needs one of kevent and workloop; without workloops it needs no workloop support); the workqueue is in syscalls_workq.c */
	td->td_retval[0] = 0x400000ff;
	return (0);
}

/* what libpthread registered: the entry of the threads of the workqueue and the size of its thread structure */
int
darwin_pth_info(struct proc *p, uint64_t *wqstart, uint64_t *pthsize)
{
	int i, found = 0;

	mtx_lock(&pth_mtx);
	for (i = 0; i < (int)nitems(pth_reg); i++)
		if (pth_reg[i].p == p && pth_reg[i].pid == p->p_pid && pth_reg[i].wqstart != 0) {
			*wqstart = pth_reg[i].wqstart; *pthsize = pth_reg[i].pthsize; found = 1;
		}
	mtx_unlock(&pth_mtx);
	return (found);
}

/* debugging: how many registrations are kept (sysctl kern.darwinator.pth_used; a slot that leaks would, once the table is full, evict a live process) */
static int
pth_used_sysctl(SYSCTL_HANDLER_ARGS)
{
	int i, n = 0;

	mtx_lock(&pth_mtx);
	for (i = 0; i < (int)nitems(pth_reg); i++)
		if (pth_reg[i].p != NULL) n++;
	mtx_unlock(&pth_mtx);
	return (sysctl_handle_int(oidp, &n, 0, req));
}
SYSCTL_DECL(_kern_darwinator);
SYSCTL_PROC(_kern_darwinator, OID_AUTO, pth_used, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0, pth_used_sysctl, "I", "registrations of libpthread kept");

/* the process is gone: its registration of libpthread is forgotten */
void
darwin_pth_exit(struct proc *p)
{
	int i;

	mtx_lock(&pth_mtx);
	for (i = 0; i < (int)nitems(pth_reg); i++)
		if (pth_reg[i].p == p)
			memset(&pth_reg[i], 0, sizeof(pth_reg[i]));
	mtx_unlock(&pth_mtx);
}

struct pth_create {
	uint64_t	start, pthread, func, arg, stack, flags;
};

/* the name that stands for a thread in the TSD and in the locks: unique, and of the shape of a port name (generation 3 in the low byte), as the owner of an os_unfair_lock has its low bit set */
uint32_t
darwin_thread_kport(struct thread *td)
{
	return (((uint32_t)td->td_tid << 8) | 0x03);
}

static int
pth_initthr(struct thread *td, void *thunk)
{
	struct pth_create *c = thunk;
	stack_t st;
	int error;

	st.ss_sp = (void *)(uintptr_t)(c->stack - 16);
	st.ss_size = 16;			/* the stack pointer comes out at the stack given (less what cpu_set_upcall keeps for a return address) */
	error = cpu_set_upcall(td, (void (*)(void *))(uintptr_t)c->start, (void *)(uintptr_t)c->pthread, &st);
	if (error != 0)
		return (error);
	darwin_susp_newthread(td);
#if defined(__amd64__)
	td->td_frame->tf_rdi = c->pthread;
	td->td_frame->tf_rsi = darwin_thread_kport(td);	/* the "kernel port" of the thread: a name of the form of port names (the low bit is set: libplatform's locks name their owner with it) */
	td->td_frame->tf_rdx = c->func;
	td->td_frame->tf_rcx = c->arg;
	td->td_frame->tf_r8 = c->stack;
	/* the kernel sets the base of the TSD block (in the pthread, at 0xe0) and says so with PTHREAD_START_TSD_BASE_SET; libpthread stops if the flag is not there */
	td->td_pcb->pcb_gsbase = c->pthread + 0xe0;
	set_pcb_flags(td->td_pcb, PCB_FULL_IRET);
	td->td_frame->tf_gs = _ugssel;
	{
		uint32_t kport = darwin_thread_kport(td);

		(void)copyout(&kport, (void *)(uintptr_t)(c->pthread + 0xe0 + 3 * 8), sizeof(kport));	/* tsd[MACH_THREAD_SELF]: the port of the thread, which libpthread checks at the start */
	}
	td->td_frame->tf_r9 = c->flags | 0x10000000;
	td->td_frame->tf_rip = c->start;
	td->td_frame->tf_rsp = c->stack;
#else
	td->td_frame->tf_x[0] = c->pthread;
	td->td_frame->tf_x[1] = td->td_tid;
	td->td_frame->tf_x[2] = c->func;
	td->td_frame->tf_x[3] = c->arg;
	td->td_frame->tf_x[4] = c->stack;
	td->td_frame->tf_x[5] = c->flags;
	td->td_frame->tf_elr = c->start;
	td->td_frame->tf_sp = c->stack;
#endif
	return (0);
}

static int
darwin_bsdthread_create(struct thread *td, struct darwin_args *uap)
{
	struct pth_create c;
	struct proc *p = td->td_proc;
	int i;

	c.start = 0;
	mtx_lock(&pth_mtx);
	for (i = 0; i < (int)nitems(pth_reg); i++)
		if (pth_reg[i].p == p && pth_reg[i].pid == p->p_pid)
			c.start = pth_reg[i].start;
	mtx_unlock(&pth_mtx);
	if (c.start == 0)
		return (EINVAL);		/* bsdthread_register was not called */
	c.func = uap->a[0];
	c.arg = uap->a[1];
	c.stack = uap->a[2];
	c.pthread = uap->a[3];
	c.flags = uap->a[4];
	if (c.stack == 0 || c.pthread == 0)
		return (EINVAL);
	i = thread_create(td, NULL, pth_initthr, &c);		/* pth_initthr: darwin_susp_newthread */
	if (i == 0)
		td->td_retval[0] = c.pthread;	/* the call gives the pthread back */
	return (i);
}

static int
darwin_bsdthread_terminate(struct thread *td, struct darwin_args *uap)
{
	struct munmap_args ma;

	if (uap->a[1] != 0) {			/* the stack of the thread goes away with it */
		ma.addr = (void *)uap->a[0];
		ma.len = (size_t)uap->a[1];
		(void)sys_munmap(td, &ma);
	}
	if (kern_thr_exit(td) == 0) {		/* the last thread of the process: the process ends */
		struct exit_args ea = { .rval = 0 };

		return (sys_exit(td, &ea));
	}
	return (0);				/* not reached */
}

static const struct {
	int		num, nargs;
	sy_call_t	*fn;
	int		auevent;
	const char	*name;
} darwin_posix[] = {
#define	E(num, nargs, fn, ev, name)	{ (num), (nargs), (sy_call_t *)(fn), (ev), (name) }
	E(463, 4, darwin_openat,	AUE_OPENAT_RWTC,	"openat"),
	E(464, 4, darwin_openat,	AUE_OPENAT_RWTC,	"openat_nocancel"),
	E(465, 4, darwin_renameat,	AUE_RENAMEAT,		"renameat"),
	E(466, 4, darwin_faccessat,	AUE_FACCESSAT,		"faccessat"),
	E(467, 4, darwin_fchmodat,	AUE_FCHMODAT,		"fchmodat"),
	E(468, 5, darwin_fchownat,	AUE_FCHOWNAT,		"fchownat"),
	E(470, 4, darwin_fstatat64,	AUE_FSTATAT,		"fstatat64"),
	E(471, 5, darwin_linkat,	AUE_LINKAT,		"linkat"),
	E(472, 3, darwin_unlinkat,	AUE_UNLINKAT,		"unlinkat"),
	E(473, 4, darwin_readlinkat,	AUE_READLINKAT,		"readlinkat"),
	E(474, 3, darwin_symlinkat,	AUE_SYMLINKAT,		"symlinkat"),
	E(475, 3, darwin_mkdirat,	AUE_MKDIRAT,		"mkdirat"),
	E(234, 6, darwin_getxattr,	AUE_EXTATTR_GET_FILE,	"getxattr"),
	E(235, 6, darwin_fgetxattr,	AUE_EXTATTR_GET_FD,	"fgetxattr"),
	E(236, 6, darwin_setxattr,	AUE_EXTATTR_SET_FILE,	"setxattr"),
	E(237, 6, darwin_fsetxattr,	AUE_EXTATTR_SET_FD,	"fsetxattr"),
	E(238, 3, darwin_removexattr,	AUE_EXTATTR_DELETE_FILE,	"removexattr"),
	E(239, 3, darwin_fremovexattr,	AUE_EXTATTR_DELETE_FD,	"fremovexattr"),
	E(240, 4, darwin_listxattr,	AUE_EXTATTR_LIST_FILE,	"listxattr"),
	E(241, 4, darwin_flistxattr,	AUE_EXTATTR_LIST_FD,	"flistxattr"),
	E(515, 4, darwin_ulock_wait,	AUE_NULL,		"ulock_wait"),
	E(516, 3, darwin_ulock_wake,	AUE_NULL,		"ulock_wake"),
	E(544, 5, darwin_ulock_wait2,	AUE_NULL,		"ulock_wait2"),
	E(366, 6, darwin_bsdthread_register, AUE_NULL,	"bsdthread_register"),
	E(360, 5, darwin_bsdthread_create, AUE_NULL,	"bsdthread_create"),
	E(361, 4, darwin_bsdthread_terminate, AUE_NULL,	"bsdthread_terminate"),
	E(372, 0, darwin_thread_selfid,	AUE_NULL,		"thread_selfid"),
	E(328, 2, darwin_pthread_kill,	AUE_NULL,	"__pthread_kill"),
	E(169, 4, darwin_csops,		AUE_NULL,		"csops"),
	E(294, 1, darwin_shared_region_check_np, AUE_NULL,	"shared_region_check_np"),
#undef E
};

void
darwin_posix_syscalls_init(void)
{
	u_int i;

	for (i = 0; i < nitems(darwin_posix); i++) {
		int n = darwin_posix[i].num;

		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_posix[i].nargs, .sy_call = darwin_posix[i].fn,
		    .sy_auevent = darwin_posix[i].auevent, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_posix[i].name;
	}
}
