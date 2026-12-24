/*
 * The namespace resolver upcall of XNU (bsd/vfs/vfs_syscalls.c, "Namespace Resolver Up-call Mechanism"): I/O on a dataless file or directory
 * asks the resolver (filecoordinationd, host special port 30) to materialize the object and waits for its answer.
 *
 *   - the message is MIG subsystem vfs_nspace (867800, osfmk/mach/vfs_nspace.defs): the *_with_audit_token routines and resolve_cancel;
 *   - sysctl vfs.nspace.resolver, vfs.nspace.complete, vfs.nspace.prevent_materialization, vfs.nspace.thread_prevent_materialization;
 *   - a resolver must be root; a signed program also needs com.apple.private.vfs.dataless-resolver (our own unsigned builds pass);
 *   - IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES off (or nothing that may materialize): EDEADLK;
 *   - no resolver: ETIMEDOUT; the resolver exits: ETIMEDOUT for what waits.
 *
 * On a Mac the dataless flag (SF_DATALESS) is set by APFS for a File Provider and chflags(2) drops it.  No file system here makes such objects, so
 * they are marked in memory: sysctl kern.darwinator.dataless (root), "+/path" marks, "-/path" removes, "" removes every mark.  A file system or a
 * file provider that gets dataless objects would call darwin_nspace_mark().  With no mark the wrapped system calls cost one test.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/uio.h>
#include <sys/vnode.h>

#include "darwinator.h"

#define	SF_DATALESS_DARWIN	0x40000000u

/* sys/fsctl.h of XNU */
#define	NS_OP_READ		0x0001
#define	NS_OP_WRITE		0x0002
#define	NS_OP_TRUNCATE		0x0008
#define	NS_OP_RENAME		0x0010
#define	NS_OP_NSPACE_EVENT	0x1000
#define	NS_OP_LOOKUP		0x4000

#define	NS_MSG_CANCEL		867801
#define	NS_MSG_FILE		867805
#define	NS_MSG_DIR		867806
#define	NS_MSG_REPARENT		867807
#define	NS_PATH			8192

#define	NS_ENT			"com.apple.private.vfs.dataless-resolver"
#define	NS_MANIP_ENT		"com.apple.private.vfs.dataless-manipulation"

#define	IOPOL_MATERIALIZE	3	/* IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES */

#define	NMARKS	128
#define	NREQS	256			/* NSPACE_RESOLVER_MAX_OUTSTANDING */

struct ns_mark { uint64_t fsid, fileid; bool dir; };
struct ns_req { uint32_t id; int error; bool used, done; };

static struct mtx ns_mtx;
MTX_SYSINIT(darwin_ns, &ns_mtx, "darwinator nspace", MTX_DEF);
static struct ns_mark ns_marks[NMARKS];
static volatile u_int ns_nmarks, ns_ndirs;
static struct ns_req ns_reqs[NREQS];
static uint32_t ns_nextid;
static struct proc *ns_resolver;

/* ---- the marks ---- */

static int
ns_find(uint64_t fsid, uint64_t fileid)
{
	u_int i;

	for (i = 0; i < ns_nmarks; i++)
		if (ns_marks[i].fsid == fsid && ns_marks[i].fileid == fileid)
			return (i);
	return (-1);
}

uint32_t
darwin_nspace_flags(const struct stat *sb)
{
	uint32_t f = 0;

	if (ns_nmarks == 0)
		return (0);
	mtx_lock(&ns_mtx);
	if (ns_find(sb->st_dev, sb->st_ino) >= 0)
		f = SF_DATALESS_DARWIN;
	mtx_unlock(&ns_mtx);
	return (f);
}

static int
darwin_nspace_mark(uint64_t fsid, uint64_t fileid, bool dir, bool set)
{
	int i, error = 0;

	mtx_lock(&ns_mtx);
	i = ns_find(fsid, fileid);
	if (set && i < 0) {
		if (ns_nmarks == NMARKS)
			error = ENOSPC;
		else {
			ns_marks[ns_nmarks] = (struct ns_mark){ fsid, fileid, dir };
			ns_nmarks++;
			ns_ndirs += dir;
		}
	} else if (!set && i >= 0) {
		ns_ndirs -= ns_marks[i].dir;
		ns_marks[i] = ns_marks[--ns_nmarks];
	}
	mtx_unlock(&ns_mtx);
	return (error);
}

static int
ns_sysctl_dataless(SYSCTL_HANDLER_ARGS)
{
	char *s = malloc(MAXPATHLEN + 2, M_TEMP, M_WAITOK | M_ZERO);
	struct stat sb;
	int error;

	snprintf(s, MAXPATHLEN, "%u marked", ns_nmarks);
	error = sysctl_handle_string(oidp, s, MAXPATHLEN + 1, req);
	if (error == 0 && req->newptr != NULL) {
		if (s[0] == '\0') {
			mtx_lock(&ns_mtx);
			ns_nmarks = ns_ndirs = 0;
			mtx_unlock(&ns_mtx);
		} else if ((s[0] != '+' && s[0] != '-') || s[1] != '/')
			error = EINVAL;
		else if ((error = kern_statat(req->td, AT_SYMLINK_NOFOLLOW, AT_FDCWD, s + 1, UIO_SYSSPACE, &sb)) == 0)
			error = darwin_nspace_mark(sb.st_dev, sb.st_ino, S_ISDIR(sb.st_mode), s[0] == '+');
	}
	free(s, M_TEMP);
	return (error);
}

SYSCTL_DECL(_kern_darwinator);
SYSCTL_PROC(_kern_darwinator, OID_AUTO, dataless, CTLTYPE_STRING | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, ns_sysctl_dataless, "A",
    "objects that are dataless (SF_DATALESS): write +/path or -/path, empty removes all (no file system here makes them itself)");

/* ---- the upcall ---- */

static void
ns_audit_token(struct thread *td, uint32_t t[8])
{
	struct ucred *c = td->td_ucred;
	uint32_t asid = DARWIN_ASID_BASE + c->cr_ruid;

	t[0] = darwin_auid_of_asid(asid);
	t[1] = c->cr_uid; t[2] = c->cr_gid; t[3] = c->cr_ruid; t[4] = c->cr_rgid;
	t[5] = td->td_proc->p_pid; t[6] = asid; t[7] = 1;
}

/* a kernel message of the MIG routine: header, NDR, then the arguments as vfs_nspace.defs lays them out */
static uint8_t *
ns_msg(uint32_t id, uint32_t size, uint32_t req_id)
{
	uint8_t *m = malloc(size, M_TEMP, M_WAITOK | M_ZERO);

	*(uint32_t *)(m + 4) = size;
	*(uint32_t *)(m + 20) = id;
	m[24 + 4] = 1;				/* NDR_record.int_rep: little endian */
	*(uint32_t *)(m + 32) = req_id;
	return (m);
}

static bool
ns_may_materialize(struct thread *td)
{
	int thr = darwin_iopolicy_thread(td, IOPOL_MATERIALIZE);

	if (thr == 1)				/* IOPOL_MATERIALIZE_DATALESS_FILES_OFF */
		return (false);
	if (thr == 2)
		return (true);
	return (darwin_iopolicy_process(td, IOPOL_MATERIALIZE) != 1);
}

/*
 * Ask the resolver to materialize the object and wait.  path: its path; name: the looked up name of a directory or ""; dest: the destination
 * directory of a rename.  0: go on with the call.
 */
static int
ns_materialize(struct thread *td, bool isdir, int op, int64_t off, int64_t size, const char *path, const char *name, const char *dest)
{
	struct ns_req *r = NULL;
	uint32_t id, at[8], msgsize, msgid;
	uint8_t *m;
	u_int i;
	int error;

	if (td->td_proc == ns_resolver || (darwin_has_signature(td) && (darwin_entitled(td, NS_MANIP_ENT) || darwin_entitled(td, NS_ENT)))) {
		if (op == NS_OP_WRITE || op == NS_OP_TRUNCATE || op == NS_OP_RENAME)
			return (0);
		return (isdir ? 0 : EBADF);
	}
	if (!ns_may_materialize(td))
		return (EDEADLK);
	mtx_lock(&ns_mtx);
	for (;;) {
		for (i = 0; i < NREQS; i++)
			if (!ns_reqs[i].used) { r = &ns_reqs[i]; break; }
		if (r != NULL)
			break;
		error = msleep(ns_reqs, &ns_mtx, PCATCH, "nspacerq", 0);
		if (error != 0) {
			mtx_unlock(&ns_mtx);
			return (error == ERESTART ? EINTR : error);
		}
	}
	id = ++ns_nextid;
	*r = (struct ns_req){ .id = id, .used = true };
	mtx_unlock(&ns_mtx);

	ns_audit_token(td, at);
	op |= NS_OP_NSPACE_EVENT;
	if (dest != NULL) {			/* req_id, op, path, dest_path, atoken */
		msgid = NS_MSG_REPARENT; msgsize = 40 + 2 * NS_PATH + 32;
		m = ns_msg(msgid, msgsize, id);
		strlcpy((char *)m + 40, path, NS_PATH);
		strlcpy((char *)m + 40 + NS_PATH, dest, NS_PATH);
	} else if (isdir) {			/* req_id, op, file_name, path, atoken */
		msgid = NS_MSG_DIR; msgsize = 40 + 2 * NS_PATH + 32;
		m = ns_msg(msgid, msgsize, id);
		strlcpy((char *)m + 40, name, NS_PATH);
		strlcpy((char *)m + 40 + NS_PATH, path, NS_PATH);
	} else {				/* req_id, op, offset, size, path, atoken */
		msgid = NS_MSG_FILE; msgsize = 56 + NS_PATH + 32;
		m = ns_msg(msgid, msgsize, id);
		memcpy(m + 40, &off, 8);
		memcpy(m + 48, &size, 8);
		strlcpy((char *)m + 56, path, NS_PATH);
	}
	*(uint32_t *)(m + 36) = op;
	memcpy(m + msgsize - 32, at, 32);
	error = darwin_mach_nspace_send(m, msgsize);
	free(m, M_TEMP);

	mtx_lock(&ns_mtx);
	if (error != 0)
		error = ETIMEDOUT;
	else {
		while (!r->done) {
			error = msleep(r, &ns_mtx, PCATCH, "nspace", 0);
			if (error != 0 && !r->done)
				break;
		}
		if (r->done)
			error = r->error;
		else {				/* interrupted: tell the resolver, its answer is dropped */
			m = NULL;
			r->used = false;
			wakeup(ns_reqs);
			mtx_unlock(&ns_mtx);
			m = ns_msg(NS_MSG_CANCEL, 36, id);
			(void)darwin_mach_nspace_send(m, 36);
			free(m, M_TEMP);
			return (EINTR);
		}
	}
	r->used = false;
	wakeup(ns_reqs);
	mtx_unlock(&ns_mtx);
	return (error);
}

/* the resolver answers with Darwin's errno numbers; the system call layer translates FreeBSD's back */
static int
ns_errno_in(int e)
{
	int f;

	if (e <= 0 || darwin_errno(e) == e)
		return (e);
	for (f = 1; f <= ELAST; f++)
		if (darwin_errno(f) == e)
			return (f);
	return (e);
}

static void
ns_complete(uint32_t id, int error)
{
	u_int i;

	mtx_lock(&ns_mtx);
	for (i = 0; i < NREQS; i++)
		if (ns_reqs[i].used && !ns_reqs[i].done && ns_reqs[i].id == id) {
			ns_reqs[i].error = error;
			ns_reqs[i].done = true;
			wakeup(&ns_reqs[i]);
		}
	mtx_unlock(&ns_mtx);
}

void
darwin_nspace_exit(struct proc *p)
{
	u_int i;

	if (p != ns_resolver)
		return;
	mtx_lock(&ns_mtx);
	if (p == ns_resolver) {
		for (i = 0; i < NREQS; i++)
			if (ns_reqs[i].used && !ns_reqs[i].done) {
				ns_reqs[i].error = ETIMEDOUT;
				ns_reqs[i].done = true;
				wakeup(&ns_reqs[i]);
			}
		ns_resolver = NULL;
	}
	mtx_unlock(&ns_mtx);
}

/* ---- sysctl vfs.nspace.* ---- */

static const char *ns_names[] = { "vfs.nspace.resolver", "vfs.nspace.complete", "vfs.nspace.prevent_materialization",
    "vfs.nspace.thread_prevent_materialization" };

int
darwin_nspace_sysctl_index(const char *name)
{
	u_int i;

	for (i = 0; i < nitems(ns_names); i++)
		if (strcmp(name, ns_names[i]) == 0)
			return (i);
	return (-1);
}

static int
ns_int_out(int v, void *old, size_t *oldlenp)
{
	size_t len = sizeof(v);
	int error;

	if (oldlenp == NULL)
		return (0);
	if (old != NULL) {
		if ((error = copyin(oldlenp, &len, sizeof(len))) != 0)
			return (error);
		if (len < sizeof(v))
			return (ENOMEM);
		if ((error = copyout(&v, old, sizeof(v))) != 0)
			return (error);
		len = sizeof(v);
	}
	return (copyout(&len, oldlenp, sizeof(len)));
}

int
darwin_nspace_sysctl(struct thread *td, int which, void *old, size_t *oldlenp, const void *newp, size_t newlen)
{
	struct proc *p = td->td_proc;
	bool resolver = p == ns_resolver;
	int v = 0, nv, error = 0;

	switch (which) {
	case 0:					/* resolver */
		v = resolver;
		if ((error = ns_int_out(v, old, oldlenp)) != 0 || newp == NULL)
			return (error);
		if (newlen != sizeof(nv))
			return (EINVAL);
		if ((error = copyin(newp, &nv, sizeof(nv))) != 0 || nv == v)
			return (error);
		if (td->td_ucred->cr_uid != 0 || (darwin_has_signature(td) && !darwin_entitled(td, NS_ENT)))
			return (EPERM);
		if (nv == 0) {
			darwin_nspace_exit(p);
			return (0);
		}
		mtx_lock(&ns_mtx);
		if (ns_resolver == NULL)
			ns_resolver = p;
		else
			error = EBUSY;
		mtx_unlock(&ns_mtx);
		return (error);
	case 1: {				/* complete: {req_id, errno}[, gencount[, syncroot]] */
		struct { uint32_t id, error; uint64_t gencount, syncroot; } c = { 0 };

		if (!resolver)
			return (EPERM);
		if (newp == NULL)
			return (0);
		if (newlen < 8)
			return (EINVAL);
		if ((error = copyin(newp, &c, MIN(newlen, sizeof(c)))) != 0)
			return (error);
		if (c.error == 0 && c.gencount != 0)	/* no recursive generation count here: XNU answers EBUSY then */
			c.error = EBUSY;
		else if (c.error == 0 && c.syncroot != 0)
			c.error = ENOTTY;
		ns_complete(c.id, ns_errno_in((int)c.error));
		return (0);
	}
	case 2:					/* prevent_materialization (the process) */
		v = resolver || darwin_iopolicy_process(td, IOPOL_MATERIALIZE) == 1;
		break;
	case 3:					/* thread_prevent_materialization */
		v = darwin_iopolicy_thread(td, IOPOL_MATERIALIZE) == 1;
		break;
	default:
		return (ENOENT);
	}
	if ((error = ns_int_out(v, old, oldlenp)) != 0 || newp == NULL)
		return (error);
	if (newlen != sizeof(nv))
		return (EINVAL);
	if ((error = copyin(newp, &nv, sizeof(nv))) != 0 || nv == v)
		return (error);
	if (which == 2) {
		if (resolver)
			return (nv ? 0 : EBUSY);
		darwin_iopolicy_set(td, 0, IOPOL_MATERIALIZE, nv ? 1 : 2);
	} else
		darwin_iopolicy_set(td, 1, IOPOL_MATERIALIZE, nv ? 1 : 0);
	return (0);
}

/* ---- the system calls that materialize ---- */

enum ns_kind { NS_NONE, NS_FD_READ, NS_FD_PREAD, NS_FD_WRITE, NS_FD_PWRITE, NS_FD_TRUNC, NS_PATH_TRUNC, NS_MMAP, NS_FD_DIR, NS_OPEN, NS_OPENAT,
    NS_STAT, NS_STATAT, NS_EXEC, NS_SPAWN, NS_RENAME, NS_RENAMEAT };

static const struct { int code; enum ns_kind kind; } ns_calls[] = {
	{ 3, NS_FD_READ }, { 396, NS_FD_READ }, { 120, NS_FD_READ }, { 411, NS_FD_READ }, { 153, NS_FD_PREAD }, { 414, NS_FD_PREAD },
	{ 540, NS_FD_PREAD }, { 542, NS_FD_PREAD },
	{ 4, NS_FD_WRITE }, { 397, NS_FD_WRITE }, { 121, NS_FD_WRITE }, { 412, NS_FD_WRITE }, { 154, NS_FD_PWRITE }, { 415, NS_FD_PWRITE },
	{ 541, NS_FD_PWRITE }, { 543, NS_FD_PWRITE },
	{ 201, NS_FD_TRUNC }, { 200, NS_PATH_TRUNC }, { 197, NS_MMAP }, { 196, NS_FD_DIR }, { 344, NS_FD_DIR },
	{ 5, NS_OPEN }, { 398, NS_OPEN }, { 463, NS_OPENAT }, { 464, NS_OPENAT },
	{ 188, NS_STAT }, { 190, NS_STAT }, { 338, NS_STAT }, { 340, NS_STAT }, { 470, NS_STATAT },
	{ 59, NS_EXEC }, { 244, NS_SPAWN }, { 128, NS_RENAME }, { 465, NS_RENAMEAT }, { 488, NS_RENAMEAT },
};

#define	NS_MAXCODE	600
static sy_call_t *ns_orig[NS_MAXCODE];
static uint8_t ns_kind_of[NS_MAXCODE];

/* the full path of a vnode; the given name when the name cache does not know it */
static void
ns_fullpath(struct vnode *vp, const char *given, char *out)
{
	char *full, *freebuf = NULL;

	if (vn_fullpath(vp, &full, &freebuf) == 0) {
		strlcpy(out, full, NS_PATH);
		free(freebuf, M_TEMP);
	} else
		strlcpy(out, given != NULL ? given : "", NS_PATH);
}

/* the dataless object at a path: materialize it (nothing when it is not marked) */
static int
ns_path(struct thread *td, int dfd, const char *path, enum uio_seg seg, bool follow, int op, int64_t off, int64_t size, const char *name, const char *dest)
{
	struct nameidata nd;
	struct stat sb;
	char *full;
	bool isdir;
	int error;

	if (kern_statat(td, follow ? 0 : AT_SYMLINK_NOFOLLOW, dfd, path, seg, &sb) != 0 || darwin_nspace_flags(&sb) == 0)
		return (0);
	isdir = S_ISDIR(sb.st_mode);
	NDINIT_AT(&nd, LOOKUP, follow ? FOLLOW : NOFOLLOW, seg, path, dfd);
	if (namei(&nd) != 0)
		return (0);
	NDFREE_PNBUF(&nd);
	full = malloc(NS_PATH, M_TEMP, M_WAITOK);
	ns_fullpath(nd.ni_vp, seg == UIO_SYSSPACE ? path : NULL, full);
	vrele(nd.ni_vp);
	error = ns_materialize(td, isdir, op, off, size, full, name, dest);
	free(full, M_TEMP);
	return (error);
}

static int
ns_fd(struct thread *td, int fd, int op, int64_t off, int64_t size)
{
	struct file *fp;
	struct stat sb;
	char *full;
	bool isdir;
	int error;

	if (kern_fstat(td, fd, &sb) != 0 || darwin_nspace_flags(&sb) == 0)
		return (0);
	isdir = S_ISDIR(sb.st_mode);
	if (getvnode(td, fd, &cap_no_rights, &fp) != 0)
		return (0);
	if (off < 0)
		off = fp->f_offset;
	full = malloc(NS_PATH, M_TEMP, M_WAITOK);
	ns_fullpath(fp->f_vnode, NULL, full);
	fdrop(fp, td);
	error = ns_materialize(td, isdir, op, off, size, full, "", NULL);
	free(full, M_TEMP);
	return (error);
}

/* a look-up in a dataless directory: the directory of the path, with the looked up name (XNU: the file system asks while it looks up) */
static int
ns_lookup(struct thread *td, int dfd, const char *upath)
{
	char *p, *slash;
	const char *dir, *name;
	size_t done;
	int error = 0;

	if (ns_ndirs == 0)
		return (0);
	p = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	if (copyinstr(upath, p, MAXPATHLEN, &done) == 0 && (slash = strrchr(p, '/')) != NULL && slash[1] != '\0') {
		name = slash + 1;
		dir = slash == p ? "/" : p;
		*slash = '\0';
		error = ns_path(td, dfd, dir, UIO_SYSSPACE, true, NS_OP_LOOKUP, 0, 0, name, NULL);
	} else if (p[0] != '\0' && strchr(p, '/') == NULL && dfd != AT_FDCWD)
		error = ns_path(td, dfd, ".", UIO_SYSSPACE, true, NS_OP_LOOKUP, 0, 0, p, NULL);
	free(p, M_TEMP);
	return (error);
}

/* a rename into another directory of a dataless object asks with the destination directory (vfs_materialize_reparent) */
static int
ns_rename(struct thread *td, int dfd1, const char *ufrom, int dfd2, const char *uto)
{
	char *from, *to, *slash, *full;
	struct stat sb, a, b;
	struct nameidata nd;
	size_t done;
	int error = 0;

	if (kern_statat(td, AT_SYMLINK_NOFOLLOW, dfd1, ufrom, UIO_USERSPACE, &sb) != 0 || darwin_nspace_flags(&sb) == 0)
		return (0);
	from = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	to = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	if (copyinstr(ufrom, from, MAXPATHLEN, &done) == 0 && copyinstr(uto, to, MAXPATHLEN, &done) == 0) {
		slash = strrchr(to, '/');
		if (slash == to)
			to[1] = '\0';
		else if (slash != NULL)
			*slash = '\0';
		else
			strlcpy(to, ".", MAXPATHLEN);
		slash = strrchr(from, '/');
		if (slash == from)
			from[1] = '\0';
		else if (slash != NULL)
			*slash = '\0';
		else
			strlcpy(from, ".", MAXPATHLEN);
		if (kern_statat(td, 0, dfd1, from, UIO_SYSSPACE, &a) == 0 && kern_statat(td, 0, dfd2, to, UIO_SYSSPACE, &b) == 0 &&
		    (a.st_dev != b.st_dev || a.st_ino != b.st_ino)) {
			NDINIT_AT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, to, dfd2);
			if (namei(&nd) == 0) {
				NDFREE_PNBUF(&nd);
				full = malloc(NS_PATH, M_TEMP, M_WAITOK);
				ns_fullpath(nd.ni_vp, to, full);
				vrele(nd.ni_vp);
				error = ns_path(td, dfd1, ufrom, UIO_USERSPACE, false, NS_OP_RENAME, 0, 0, "", full);
				free(full, M_TEMP);
			}
		}
	}
	free(from, M_TEMP);
	free(to, M_TEMP);
	return (error);
}

#define	NS_DFD(x)	((int)(x) == -2 ? AT_FDCWD : (int)(x))	/* Darwin's AT_FDCWD */

static int
ns_wrap(struct thread *td, struct darwin_args *uap)
{
	u_int code = td->td_sa.code;
	int error = 0, flags;

	if (code >= NS_MAXCODE || ns_orig[code] == NULL)
		return (ENOSYS);
	if (__predict_true(ns_nmarks == 0))
		return (ns_orig[code](td, uap));
	switch ((enum ns_kind)ns_kind_of[code]) {
	case NS_FD_READ:	error = ns_fd(td, uap->a[0], NS_OP_READ, -1, uap->a[2]); break;
	case NS_FD_PREAD:	error = ns_fd(td, uap->a[0], NS_OP_READ, uap->a[3], uap->a[2]); break;
	case NS_FD_WRITE:	error = ns_fd(td, uap->a[0], NS_OP_WRITE, -1, uap->a[2]); break;
	case NS_FD_PWRITE:	error = ns_fd(td, uap->a[0], NS_OP_WRITE, uap->a[3], uap->a[2]); break;
	case NS_FD_TRUNC:	error = ns_fd(td, uap->a[0], NS_OP_TRUNCATE, 0, uap->a[1]); break;
	case NS_PATH_TRUNC:	error = ns_path(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, true, NS_OP_TRUNCATE, 0, uap->a[1], "", NULL); break;
	case NS_MMAP:
		if ((int)uap->a[4] >= 0 && (uap->a[3] & 0x1000 /* MAP_ANON */) == 0)
			error = ns_fd(td, uap->a[4], NS_OP_READ, uap->a[5], uap->a[1]);
		break;
	case NS_FD_DIR:		error = ns_fd(td, uap->a[0], NS_OP_READ, 0, 0); break;
	case NS_OPEN:
	case NS_OPENAT: {
		bool at = ns_kind_of[code] == NS_OPENAT;
		const char *path = (const char *)uap->a[at ? 1 : 0];
		int dfd = at ? NS_DFD(uap->a[0]) : AT_FDCWD;

		flags = uap->a[at ? 2 : 1];
		error = ns_lookup(td, dfd, path);
		if (error == 0 && (flags & 0x400 /* O_TRUNC */) != 0)
			error = ns_path(td, dfd, path, UIO_USERSPACE, true, NS_OP_TRUNCATE, 0, 0, "", NULL);
		break;
	}
	case NS_STAT:		error = ns_lookup(td, AT_FDCWD, (const char *)uap->a[0]); break;
	case NS_STATAT:		error = ns_lookup(td, NS_DFD(uap->a[0]), (const char *)uap->a[1]); break;
	case NS_EXEC:		error = ns_path(td, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, true, NS_OP_READ, 0, 0, "", NULL); break;
	case NS_SPAWN:		error = ns_path(td, AT_FDCWD, (const char *)uap->a[1], UIO_USERSPACE, true, NS_OP_READ, 0, 0, "", NULL); break;
	case NS_RENAME:		error = ns_rename(td, AT_FDCWD, (const char *)uap->a[0], AT_FDCWD, (const char *)uap->a[1]); break;
	case NS_RENAMEAT:	error = ns_rename(td, NS_DFD(uap->a[0]), (const char *)uap->a[1], NS_DFD(uap->a[2]), (const char *)uap->a[3]); break;
	default:		break;
	}
	if (error != 0)
		return (error);
	return (ns_orig[code](td, uap));
}

void
darwin_nspace_init(void)
{
	u_int i;

	for (i = 0; i < nitems(ns_calls); i++) {
		int n = ns_calls[i].code;

		if (n >= NS_MAXCODE || n >= darwin_nsyscalls || darwin_sysent[n].sy_call == NULL || darwin_sysent[n].sy_call == (sy_call_t *)ns_wrap)
			continue;
		ns_orig[n] = darwin_sysent[n].sy_call;
		ns_kind_of[n] = ns_calls[i].kind;
		darwin_sysent[n].sy_call = (sy_call_t *)ns_wrap;
	}
}
