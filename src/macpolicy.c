/*
 * The state of two policies of XNU's MAC framework, as __mac_syscall() (381) shows it to libsandbox, libsystem_sandbox and libquarantine.
 *
 * Quarantine: the attribute com.apple.quarantine read and written for a path, a descriptor or a mount point; the quarantine of a process, inherited
 * by fork and exec; the attribute that the files of a quarantined process get.  Sandbox: which process has a profile, so that a second, different
 * one is refused and sandbox_check() says that the process is sandboxed; the profile itself is evaluated and enforced by sandbox.c.
 *
 * Every answer was measured on macOS 26.7.2 (docs/development/USR-LIB-SYSTEM.md, tests/mac/macpolicy.c).
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/hash.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/vnode.h>

#include "darwinator.h"
#include "sandbox.h"

#define	QTN_NAME	"com.apple.quarantine"
#define	QTN_MAX		4096		/* the text "q/..." with its NUL */
#define	QTN_IDMAX	256
#define	QTN_SMALL	64		/* metadata and tracking data */
#define	SBX_CONTMAX	1024
#define	DARWIN_ENODATA	96
#define	DARWIN_EQFULL	106

static MALLOC_DEFINE(M_MACPOL, "darwin_macpol", "darwinator: quarantine and sandbox state of processes");

struct mp_proc {
	LIST_ENTRY(mp_proc) link;
	pid_t		pid;
	/* quarantine */
	bool		qtn;
	uint32_t	flags;
	uint32_t	idlen, mdlen, trlen;
	char		id[QTN_IDMAX], md[QTN_SMALL], tr[QTN_SMALL];
	/* sandbox */
	bool		sbx;
	uint32_t	sbxhash;
	char		*container;
	struct darwin_sbx *state;	/* the profile, when it can be evaluated */
};

#define	MP_HASH		64
static LIST_HEAD(, mp_proc) mp_tab[MP_HASH];
static volatile int mp_count;		/* 0: nobody has state, the file calls do not look */
static struct mtx mp_mtx;
MTX_SYSINIT(darwin_macpol, &mp_mtx, "darwinator macpolicy", MTX_DEF);

static struct mp_proc *
mp_find(pid_t pid)
{
	struct mp_proc *e;

	mtx_assert(&mp_mtx, MA_OWNED);
	LIST_FOREACH(e, &mp_tab[pid % MP_HASH], link)
		if (e->pid == pid)
			return (e);
	return (NULL);
}

/* a copy of the state of a process (the container pointer is not to be followed); false: it has none */
static bool
mp_get(pid_t pid, struct mp_proc *out)
{
	struct mp_proc *e;

	if (mp_count == 0)
		return (false);
	mtx_lock(&mp_mtx);
	if ((e = mp_find(pid)) != NULL)
		*out = *e;
	mtx_unlock(&mp_mtx);
	return (e != NULL);
}

/* the entry of a process, made if it has none; returns with the mutex held */
static struct mp_proc *
mp_enter(pid_t pid)
{
	struct mp_proc *e, *n;

	n = malloc(sizeof(*n), M_MACPOL, M_WAITOK | M_ZERO);
	mtx_lock(&mp_mtx);
	if ((e = mp_find(pid)) == NULL) {
		e = n;
		n = NULL;
		e->pid = pid;
		LIST_INSERT_HEAD(&mp_tab[pid % MP_HASH], e, link);
		mp_count++;
	}
	if (n != NULL)
		free(n, M_MACPOL);
	return (e);
}

void
darwin_macpol_fork(struct proc *parent, struct proc *child)
{
	struct mp_proc *p, *c;
	struct darwin_sbx *old, *state = NULL;
	char *container = NULL;

	if (mp_count == 0)
		return;
	if ((old = darwin_macpol_sbx(parent->p_pid)) != NULL) {
		state = darwin_sbx_dup(old);
		darwin_sbx_rele(old);
	}
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	if (mp_get(parent->p_pid, p)) {
		if (p->container != NULL) {
			container = malloc(SBX_CONTMAX, M_MACPOL, M_WAITOK | M_ZERO);
			mtx_lock(&mp_mtx);
			if ((c = mp_find(parent->p_pid)) != NULL && c->container != NULL)
				strlcpy(container, c->container, SBX_CONTMAX);
			mtx_unlock(&mp_mtx);
		}
		c = mp_enter(child->p_pid);
		p->link = c->link;
		p->pid = child->p_pid;
		p->container = container;
		p->state = state;
		state = NULL;
		*c = *p;
		mtx_unlock(&mp_mtx);
	}
	darwin_sbx_rele(state);
	free(p, M_MACPOL);
}

/* the profile state of a process, held: release with darwin_sbx_rele(); NULL: none */
struct darwin_sbx *
darwin_macpol_sbx(pid_t pid)
{
	struct darwin_sbx *s = NULL;
	struct mp_proc *e;

	if (mp_count == 0)
		return (NULL);
	mtx_lock(&mp_mtx);
	if ((e = mp_find(pid)) != NULL && (s = e->state) != NULL)
		darwin_sbx_hold(s);
	mtx_unlock(&mp_mtx);
	return (s);
}

/* a consumed extension */
void
darwin_macpol_extend(pid_t pid, const char *cls, const char *path)
{
	struct mp_proc *e;

	if (mp_count == 0)
		return;
	mtx_lock(&mp_mtx);
	if ((e = mp_find(pid)) != NULL && e->state != NULL)
		darwin_sbx_add_extension(e->state, cls, path);
	mtx_unlock(&mp_mtx);
}

void
darwin_macpol_exit(struct proc *proc)
{
	struct mp_proc *e;

	if (mp_count == 0)
		return;
	mtx_lock(&mp_mtx);
	if ((e = mp_find(proc->p_pid)) != NULL) {
		LIST_REMOVE(e, link);
		mp_count--;
	}
	mtx_unlock(&mp_mtx);
	if (e != NULL) {
		darwin_sbx_rele(e->state);
		free(e->container, M_MACPOL);
		free(e, M_MACPOL);
	}
}

void
darwin_macpol_unload(void)
{
	struct mp_proc *e;
	int i;

	for (i = 0; i < MP_HASH; i++)
		while ((e = LIST_FIRST(&mp_tab[i])) != NULL) {
			LIST_REMOVE(e, link);
			darwin_sbx_rele(e->state);
			free(e->container, M_MACPOL);
			free(e, M_MACPOL);
		}
	mp_count = 0;
}

/* ---- the attribute ---- */

/* The flags as the kernel writes them: none is 1 ("download"), and the two first kinds get 0x80 unless the user has approved the item (0x40). */
static uint32_t
qtn_flags(uint32_t f)
{
	if (f == 0)
		f = 1;
	if ((f & 3) != 0 && (f & 0x40) == 0)
		f |= 0x80;
	return (f);
}

/* does the quarantine of this process mark what it writes? (not for the sandbox kind, 2) */
static bool
qtn_marks(const struct mp_proc *p)
{
	return (p->qtn && (p->flags & 2) == 0);
}

/* "%04x;time;identifier;rest" from the quarantine of a process */
static int
qtn_text(char *out, size_t size, const struct mp_proc *p, uint32_t flags, time_t when, const char *rest)
{
	return (snprintf(out, size, "%04x;%08x;%.*s;%s", flags, (uint32_t)when, (int)p->idlen, p->id, rest));
}

/* The vnode of a path or a descriptor, referenced and unlocked.  The last component of a path is not followed. */
static int
qtn_vnode(struct thread *td, const char *upath, int fd, struct vnode **vpp)
{
	struct nameidata nd;
	struct file *fp;
	int error;

	if (upath != NULL) {
		NDINIT(&nd, LOOKUP, NOFOLLOW, UIO_USERSPACE, upath);
		if ((error = namei(&nd)) != 0)
			return (error);
		NDFREE_PNBUF(&nd);
		*vpp = nd.ni_vp;
		return (0);
	}
	if ((error = getvnode(td, fd, &cap_no_rights, &fp)) != 0)
		return (error);
	if (fp->f_vnode == NULL) {
		fdrop(fp, td);
		return (EINVAL);
	}
	vref(*vpp = fp->f_vnode);
	fdrop(fp, td);
	return (0);
}

/* The policy asks no permission on macOS (another user's readable file can be marked); here a file that the caller can neither read nor owns is refused. */
static int
qtn_may(struct thread *td, struct vnode *vp)
{
	struct vattr va;
	int error;

	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, td->td_ucred);
	if (error == 0 && va.va_uid != td->td_ucred->cr_uid)
		error = VOP_ACCESS(vp, VREAD, td->td_ucred, td);
	VOP_UNLOCK(vp);
	return (error);
}

/* the root of a mounted file system, or of the process (chroot) */
static bool
qtn_is_root(struct thread *td, struct vnode *vp)
{
	struct pwd *pwd;
	bool root = (vp->v_vflag & VV_ROOT) != 0;

	if (!root) {
		pwd = pwd_hold(td);
		root = vp == pwd->pwd_rdir;
		pwd_drop(pwd);
	}
	return (root);
}

/* 0x50 path, 0x52 descriptor, 0x58 mount point: {path or fd, uint64_t *length, char *buffer}; the answer is "q/" and the attribute, no NUL */
static int
qtn_read(struct thread *td, int call, const uint64_t a[3])
{
	struct vnode *vp;
	char *buf;
	uint64_t len;
	int error, n;

	if ((error = copyin((void *)a[1], &len, sizeof(len))) != 0)
		return (error);
	error = qtn_vnode(td, call == 0x52 ? NULL : (const char *)a[0], (int)a[0], &vp);
	if (error != 0)
		return (error);
	buf = malloc(QTN_MAX, M_MACPOL, M_WAITOK);
	n = QTN_MAX - 2;
	if (call == 0x58 && !qtn_is_root(td, vp))
		error = EINVAL;
	else if ((error = qtn_may(td, vp)) == 0)
		error = vn_extattr_get(vp, 0, EXTATTR_NAMESPACE_USER, QTN_NAME, &n, buf + 2, td);
	vrele(vp);
	if (error == 0) {
		buf[0] = 'q';
		buf[1] = '/';
		n += 2;
		if ((uint64_t)n > len)
			error = ERANGE;
		else {
			len = n;
			if ((error = copyout(buf, (void *)a[2], n)) == 0)
				error = copyout(&len, (void *)a[1], sizeof(len));
		}
	}
	free(buf, M_MACPOL);
	return (error);
}

/* write (or with an empty text remove) the attribute of a locked-by-nobody vnode */
static int
qtn_write(struct thread *td, struct vnode *vp, const char *text)
{
	struct mount *mp;
	int error;

	if (text[0] != 0)
		return (vn_extattr_set(vp, 0, EXTATTR_NAMESPACE_USER, QTN_NAME, strlen(text), __DECONST(char *, text), td));
	if ((error = vn_start_write(vp, &mp, V_WAIT | V_PCATCH)) != 0)
		return (error);
	vn_finished_write(mp);
	return (vn_extattr_rm(vp, 0, EXTATTR_NAMESPACE_USER, QTN_NAME, td));
}

/* "q/hex;rest" -> the text of the attribute; "q/" -> "" (remove).  in is NUL terminated. */
static int
qtn_parse(struct thread *td, const char *in, char *out)
{
	struct mp_proc *p;
	const char *s, *rest, *meta;
	uint32_t flags = 0;
	int digits = 0, semi = 0;

	if (in[0] != 'q' || in[1] != '/')
		return (EINVAL);
	if (in[2] == 0) {
		out[0] = 0;
		return (0);
	}
	for (s = in + 2; *s != ';'; s++, digits++) {
		if (*s >= '0' && *s <= '9')
			flags = flags << 4 | (*s - '0');
		else if ((*s | 0x20) >= 'a' && (*s | 0x20) <= 'f')
			flags = flags << 4 | ((*s | 0x20) - 'a' + 10);
		else
			return (EINVAL);
		if (digits >= 4)
			return (ERANGE);
	}
	if (digits == 0)
		return (EINVAL);
	rest = s + 1;
	flags = qtn_flags(flags);
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	if (mp_get(td->td_proc->p_pid, p) && p->qtn) {
		/* a quarantined process cannot say who and when: only what follows the identifier is its own, and it cannot approve */
		if ((p->flags & 2) != 0)
			flags = qtn_flags(flags & ~0x40u);
		for (meta = rest; *meta != 0 && semi < 2; meta++)
			if (*meta == ';')
				semi++;
		qtn_text(out, QTN_MAX, p, flags, time_second, meta);
	} else
		snprintf(out, QTN_MAX, "%04x;%s", flags, rest);
	free(p, M_MACPOL);
	return (0);
}

/* The sandbox kind of quarantine (2) cannot weaken a mark: what a file has of 4 and of 2 stays in the new one, and with them it cannot be removed. */
static void
qtn_keep(struct thread *td, struct vnode *vp, char *out)
{
	struct mp_proc *p;
	char old[8] = "", rest[8];
	uint32_t keep, flags;
	int n = 4, i;

	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	if (!mp_get(td->td_proc->p_pid, p) || !p->qtn || (p->flags & 2) == 0 ||
	    vn_extattr_get(vp, 0, EXTATTR_NAMESPACE_USER, QTN_NAME, &n, old, td) != 0) {
		free(p, M_MACPOL);
		return;
	}
	old[imin(n, 4)] = 0;
	flags = strtoul(old, NULL, 16);
	keep = (flags & 4) | ((flags & 2) != 0 ? 0x82 : 0);
	if (keep != 0) {
		if (out[0] == 0)
			qtn_text(out, QTN_MAX, p, keep, time_second, "");
		else {
			strlcpy(rest, out, 5);
			i = snprintf(rest, sizeof(rest), "%04x", (u_int)(strtoul(rest, NULL, 16) | keep));
			memcpy(out, rest, i);
		}
	}
	free(p, M_MACPOL);
}

/* 0x51 path, 0x53 descriptor, 0x59 mount point: {path or fd, length with the NUL, text} */
static int
qtn_apply(struct thread *td, int call, const uint64_t a[3])
{
	struct vnode *vp;
	char *in, *out;
	int error;

	if (a[1] == 0 || a[1] > QTN_MAX)
		return (EINVAL);
	in = malloc(2 * QTN_MAX, M_MACPOL, M_WAITOK | M_ZERO);
	out = in + QTN_MAX;
	if ((error = copyin((void *)a[2], in, a[1])) == 0 && in[a[1] - 1] != 0)
		error = EINVAL;
	if (error == 0)
		error = qtn_parse(td, in, out);
	if (error == 0 && (error = qtn_vnode(td, call == 0x53 ? NULL : (const char *)a[0], (int)a[0], &vp)) == 0) {
		if (call == 0x59 && !qtn_is_root(td, vp))
			error = EINVAL;
		else if ((error = qtn_may(td, vp)) == 0) {
			qtn_keep(td, vp, out);
			error = qtn_write(td, vp, out);
		}
		vrele(vp);
	}
	free(in, M_MACPOL);
	return (error);
}

/* 0x54 of itself: {uint64 idlen, char *id, uint64 mdlen, char *md, uint64 trlen, char *tr, uint64 flags, uint64 pid}; 0x55 of a pid needs a right nobody has */
static int
qtn_proc_get(struct thread *td, uint64_t ua)
{
	struct mp_proc *p;
	uint64_t a[8];
	int error;

	if ((error = copyin((void *)ua, a, sizeof(a))) != 0)
		return (error);
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	if (!mp_get(td->td_proc->p_pid, p) || !p->qtn)
		error = ENOATTR;
	else {
		a[0] = p->idlen;
		a[2] = p->mdlen;
		a[4] = p->trlen;
		a[6] = p->flags;
		if ((error = copyout(p->id, (void *)a[1], p->idlen)) == 0 && (error = copyout(p->md, (void *)a[3], p->mdlen)) == 0 &&
		    (error = copyout(p->tr, (void *)a[5], p->trlen)) == 0)
			error = copyout(a, (void *)ua, sizeof(a));
	}
	free(p, M_MACPOL);
	return (error);
}

/* 0x57: {pid, id, mdlen, md, tr, trlen, pattern, patternlen, flags}.  The path exclusion pattern is not kept. */
static int
qtn_proc_set(struct thread *td, uint64_t ua)
{
	struct mp_proc *p, *e;
	uint64_t a[9];
	size_t n;
	int error;

	if ((error = copyin((void *)ua, a, sizeof(a))) != 0)
		return (error);
	if (a[8] >= 0x2000 || a[2] > QTN_SMALL || a[5] > QTN_SMALL)
		return (EINVAL);
	if ((a[8] & 0x200) != 0)
		return (EACCES);
	if (a[0] != 0 && a[0] != (uint64_t)td->td_proc->p_pid)
		return (0);
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK | M_ZERO);
	if ((error = copyinstr((void *)a[1], p->id, sizeof(p->id), &n)) == 0) {
		p->idlen = n - 1;
		p->mdlen = a[2];
		p->trlen = a[5];
		if (p->mdlen != 0)
			error = copyin((void *)a[3], p->md, p->mdlen);
		if (error == 0 && p->trlen != 0)
			error = copyin((void *)a[4], p->tr, p->trlen);
	}
	if (error == 0) {
		e = mp_enter(td->td_proc->p_pid);
		/* the sandbox kind stays */
		e->flags = (a[8] & 0x1f) | (e->qtn ? e->flags & 2 : 0);
		if (e->flags == 0)
			e->flags = 1;
		e->qtn = true;
		e->idlen = p->idlen;
		e->mdlen = p->mdlen;
		e->trlen = p->trlen;
		memcpy(e->id, p->id, sizeof(e->id));
		memcpy(e->md, p->md, sizeof(e->md));
		memcpy(e->tr, p->tr, sizeof(e->tr));
		mtx_unlock(&mp_mtx);
	}
	free(p, M_MACPOL);
	return (error);
}

/* setxattr() of com.apple.quarantine: not for the sandbox kind */
bool
darwin_qtn_no_setxattr(struct thread *td, const char *name)
{
	struct mp_proc *p;
	bool no;

	if (mp_count == 0 || strcmp(name, QTN_NAME) != 0)
		return (false);
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	no = mp_get(td->td_proc->p_pid, p) && p->qtn && (p->flags & 2) != 0;
	free(p, M_MACPOL);
	return (no);
}

int
darwin_quarantine_syscall(struct thread *td, int call, uint64_t arg)
{
	uint64_t a[3];
	int error;

	switch (call) {
	case 0x50: case 0x51: case 0x52: case 0x53: case 0x58: case 0x59:
		if ((error = copyin((void *)arg, a, sizeof(a))) != 0)
			return (error);
		return (call == 0x50 || call == 0x52 || call == 0x58 ? qtn_read(td, call, a) : qtn_apply(td, call, a));
	case 0x54:
		return (qtn_proc_get(td, arg));
	case 0x55:
		return (EPERM);
	case 0x57:
		return (qtn_proc_set(td, arg));
	default:
		return (0);
	}
}

/* ---- the files of a quarantined process ---- */

/* true: this call is to mark what it creates, and there is nothing at the path yet */
bool
darwin_qtn_new(struct thread *td, int dirfd, const char *upath)
{
	struct mp_proc *p;
	struct stat sb;
	bool marks;

	if (mp_count == 0)
		return (false);
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	marks = mp_get(td->td_proc->p_pid, p) && qtn_marks(p);
	free(p, M_MACPOL);
	return (marks && kern_statat(td, AT_SYMLINK_NOFOLLOW, dirfd, upath, UIO_USERSPACE, &sb) == ENOENT);
}

/* mark what a call has just made (upath), or with upath NULL the file open on fd; a failure leaves the file unmarked, the call stands */
void
darwin_qtn_created(struct thread *td, int dirfd, const char *upath, int fd)
{
	struct mp_proc *p;
	struct nameidata nd;
	struct vnode *vp;
	char *text;
	register_t retval = td->td_retval[0];

	if (upath != NULL) {
		NDINIT_AT(&nd, LOOKUP, NOFOLLOW, UIO_USERSPACE, upath, dirfd);
		if (namei(&nd) != 0)
			return;
		NDFREE_PNBUF(&nd);
		vp = nd.ni_vp;
	} else if (qtn_vnode(td, NULL, fd, &vp) != 0)
		return;
	p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
	if (mp_get(td->td_proc->p_pid, p) && qtn_marks(p)) {
		text = malloc(QTN_MAX, M_MACPOL, M_WAITOK);
		/* the time of a directory is zero */
		snprintf(text, QTN_MAX, "%04x;%08x;%.*s;%.*s", qtn_flags(p->flags & 5),
		    vp->v_type == VDIR ? 0 : (uint32_t)time_second, (int)p->idlen, p->id, (int)p->mdlen, p->md);
		(void)qtn_write(td, vp, text);
		free(text, M_MACPOL);
	}
	free(p, M_MACPOL);
	vrele(vp);
	td->td_retval[0] = retval;
}

int
darwin_qtn_mkdir(struct thread *td, struct darwin_args *uap)
{
	const char *path = (const char *)uap->a[0];
	bool fresh = darwin_qtn_new(td, AT_FDCWD, path);
	int error = kern_mkdirat(td, AT_FDCWD, path, UIO_USERSPACE, (int)uap->a[1]);

	if (error == 0 && fresh)
		darwin_qtn_created(td, AT_FDCWD, path, -1);
	return (error);
}

int
darwin_qtn_symlink(struct thread *td, struct darwin_args *uap)
{
	char *to = (char *)uap->a[1];
	struct symlink_args sa = { .path = (char *)uap->a[0], .link = to };
	bool fresh = darwin_qtn_new(td, AT_FDCWD, to);
	int error = sys_symlink(td, &sa);

	if (error == 0 && fresh)
		darwin_qtn_created(td, AT_FDCWD, to, -1);
	return (error);
}

int
darwin_qtn_mkfifo(struct thread *td, struct darwin_args *uap)
{
	const char *path = (const char *)uap->a[0];
	bool fresh = darwin_qtn_new(td, AT_FDCWD, path);
	int error = kern_mkfifoat(td, AT_FDCWD, path, UIO_USERSPACE, (int)uap->a[1]);

	if (error == 0 && fresh)
		darwin_qtn_created(td, AT_FDCWD, path, -1);
	return (error);
}

/* ---- Sandbox ---- */

static const char *const sbx_builtin[] = { "no-internet", "no-network", "no-write", "no-write-except-temporary", "pure-computation" };

/* a profile for this process: the same one again is accepted, another is refused */
static int
sbx_enter(struct thread *td, uint32_t hash, uint64_t ucontainer, const void *code, size_t len)
{
	struct darwin_sbx *state = code != NULL ? darwin_sbx_new(td, code, len) : NULL;
	struct mp_proc *e;
	char *container = NULL;
	int error = 0;

	if (ucontainer != 0) {
		container = malloc(SBX_CONTMAX, M_MACPOL, M_WAITOK | M_ZERO);
		if (copyinstr((void *)ucontainer, container, SBX_CONTMAX, NULL) != 0 || container[0] == 0) {
			free(container, M_MACPOL);
			container = NULL;
		}
	}
	e = mp_enter(td->td_proc->p_pid);
	if (e->sbx)
		error = e->sbxhash == hash ? 0 : EPERM;
	else {
		e->sbx = true;
		e->sbxhash = hash;
		e->container = container;
		e->state = state;
		state = NULL;
		container = NULL;
	}
	mtx_unlock(&mp_mtx);
	free(container, M_MACPOL);
	darwin_sbx_rele(state);
	return (error);
}

static int
sbx_name(uint64_t uname, char *name, size_t size)
{
	u_int i;
	int error;

	if ((error = copyinstr((void *)uname, name, size, NULL)) != 0)
		return (error);
	for (i = 0; i < nitems(sbx_builtin); i++)
		if (strcmp(name, sbx_builtin[i]) == 0)
			return (0);
	return (ENOENT);
}

/*
 * The calls of the Sandbox policy that keep or ask the state.  *handled false: the caller answers (extensions, approvals).
 * 0 apply {bytecode, size, container, size}; 1 apply a named profile {name, container, size}; 0x16 is the name built in? {name};
 * 2 check {result *, pid, operation, ...}; 4 container of a process {pid, 0, buffer, size}.
 */
int
darwin_sandbox_syscall(struct thread *td, int call, uint64_t arg, bool *handled)
{
	struct mp_proc *p;
	struct proc *proc;
	uint64_t a[7];
	char name[64];
	void *code;
	pid_t pid;
	int error;

	*handled = true;
	switch (call) {
	case 0:
		if ((error = copyin((void *)arg, a, 4 * sizeof(a[0]))) != 0)
			return (error);
		if (a[0] == 0 || a[1] == 0 || a[1] > 4 * 1024 * 1024)
			return (EINVAL);
		code = malloc(a[1], M_MACPOL, M_WAITOK);
		if ((error = copyin((void *)a[0], code, a[1])) == 0)
			error = sbx_enter(td, hash32_buf(code, a[1], HASHINIT), a[2], code, a[1]);
		free(code, M_MACPOL);
		return (error);
	case 1:
		/* a platform profile ("com.apple....") is accepted by its name too */
		if ((error = copyin((void *)arg, a, 3 * sizeof(a[0]))) != 0 || (error = copyinstr((void *)a[0], name, sizeof(name), NULL)) != 0)
			return (error == ENAMETOOLONG ? 0 : error);
		return (sbx_enter(td, hash32_str(name, HASHINIT), a[1], NULL, 0));
	case 0x16:
		if ((error = copyin((void *)arg, a, sizeof(a[0]))) != 0)
			return (error);
		return (sbx_name(a[0], name, sizeof(name)));
	case 2:
		/* an enforced profile answers for its process; without one, and in report only mode, every operation is allowed.  What has an answer of its own: a pid that does not exist, and the question without an operation ("is it sandboxed?") */
		if ((error = copyin((void *)arg, a, sizeof(a))) != 0)
			return (error);
		*handled = false;
		if (a[0] == 0 || (a[5] & 0x80000000) != 0)	/* by reference or unique id: no pid */
			return (0);
		pid = (pid_t)a[1];
		if (pid != td->td_proc->p_pid) {
			if ((proc = pfind(pid)) == NULL) {
				a[1] = 1;	/* so says macOS of a pid that does not exist, whatever is asked */
				*handled = true;
				return (copyout(&a[1], (void *)a[0], sizeof(a[1])));
			}
			PROC_UNLOCK(proc);
		}
		if (a[2] != 0) {
			bool deny;

			if (darwin_sbx_check_call(td, pid, a, &deny) && deny) {
				a[1] = 1;
				*handled = true;
				return (copyout(&a[1], (void *)a[0], sizeof(a[1])));
			}
			return (0);
		}
		*handled = true;
		p = malloc(sizeof(*p), M_MACPOL, M_WAITOK);
		a[1] = mp_get(pid, p) && p->sbx;
		free(p, M_MACPOL);
		return (copyout(&a[1], (void *)a[0], sizeof(a[1])));
	case 4: {
		struct mp_proc *e;
		char *container;

		if ((error = copyin((void *)arg, a, 4 * sizeof(a[0]))) != 0)
			return (error);
		container = malloc(SBX_CONTMAX, M_MACPOL, M_WAITOK | M_ZERO);
		mtx_lock(&mp_mtx);
		if ((e = mp_find((pid_t)a[0])) != NULL && e->container != NULL)
			strlcpy(container, e->container, SBX_CONTMAX);
		mtx_unlock(&mp_mtx);
		if (container[0] == 0)
			*handled = false;		/* no container: ENOTSUP, with a profile too */
		else
			error = strlen(container) + 1 > a[3] ? ERANGE : copyout(container, (void *)a[2], strlen(container) + 1);
		free(container, M_MACPOL);
		return (error);
	}
	default:
		*handled = false;
		return (0);
	}
}
