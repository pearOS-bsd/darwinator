/*
 * Seatbelt: what Sandbox.kext of macOS does with the profile of a process.  The profile is the byte code that libsandbox compiles
 * (sb_eval.c runs it).  The system calls of the Darwin table that reach a guarded object are wrapped: a process without a profile goes
 * straight on, another is asked for the operation first and gets EPERM.  docs development/SEATBELT.md.
 *
 * kern.darwinator.sandbox: 0 nothing is checked, 1 (the default) report only: what would be denied is logged and done,
 * 2 enforce.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/domain.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/protosw.h>
#include <sys/refcount.h>
#include <sys/sbuf.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/un.h>
#include <sys/vnode.h>
#include <netinet/in.h>
#include <netinet/in_pcb.h>

#include <machine/atomic.h>

#include "darwinator.h"
#include "codesign.h"
#include "sandbox.h"
#include "sb_eval.h"

static MALLOC_DEFINE(M_SBX, "darwin_sandbox", "darwinator: sandbox profiles");

#define	SBX_EXTENSIONS	1024		/* a file picked in the Open panel is one */
#define	SBX_CODE_MAX	(4 * 1024 * 1024)

struct sbx_code {
	volatile u_int	refs;
	size_t		len;
	uint8_t		bytes[];
};

struct sbx_ext {
	volatile u_int	refs;			/* a child shares its parent's */
	char		cls[64];
	char		path[MAXPATHLEN / 2];
};

struct darwin_sbx {
	volatile u_int	refs;
	struct sbx_code	*code;
	char		home[256], tmpdir[256];
	volatile u_int	next;			/* extensions in ext, which only grows */
	struct sbx_ext	*ext[SBX_EXTENSIONS];
};

SYSCTL_DECL(_kern_darwinator);
static int darwin_sandbox_mode = 1;
SYSCTL_INT(_kern_darwinator, OID_AUTO, sandbox, CTLFLAG_RWTUN, &darwin_sandbox_mode, 0, "sandbox profiles: 0 not checked, 1 report only (what would be denied is logged), 2 enforce");
static u_long darwin_sandbox_denials;
SYSCTL_ULONG(_kern_darwinator, OID_AUTO, sandbox_denials, CTLFLAG_RD, &darwin_sandbox_denials, 0, "operations denied by a sandbox profile, or that would be (report only)");
static int darwin_sandbox_log = 100;
SYSCTL_INT(_kern_darwinator, OID_AUTO, sandbox_log, CTLFLAG_RWTUN, &darwin_sandbox_log, 0, "most denial lines logged in a second (0: none)");

/* ---- the state of a process ---- */

/* the value of a variable in the environment the program was started with, "" if it has none */
static void
sbx_getenv(struct thread *td, const char *name, char *out, size_t size)
{
	struct sbuf sb;
	struct proc *p = td->td_proc;
	const char *s, *end;
	size_t n = strlen(name);

	out[0] = 0;
	sbuf_new(&sb, NULL, 4096, SBUF_AUTOEXTEND);
	PHOLD(p);
	if (proc_getenvv(td, p, &sb) == 0 && sbuf_finish(&sb) == 0) {
		for (s = sbuf_data(&sb), end = s + sbuf_len(&sb); s < end; s += strlen(s) + 1)
			if (strncmp(s, name, n) == 0 && s[n] == '=') {
				strlcpy(out, s + n + 1, size);
				break;
			}
	}
	PRELE(p);
	sbuf_delete(&sb);
}

struct darwin_sbx *
darwin_sbx_new(struct thread *td, const void *code, size_t len)
{
	struct darwin_sbx *s;
	struct sbx_code *c;

	if (len > SBX_CODE_MAX || !sb_profile_valid(code, len)) {
		printf("darwinator: Sandbox: %s(%d) enters a profile that cannot be evaluated: not restricted\n",
		    td->td_proc->p_comm, td->td_proc->p_pid);
		return (NULL);
	}
	c = malloc(sizeof(*c) + len, M_SBX, M_WAITOK);
	refcount_init(&c->refs, 1);
	c->len = len;
	memcpy(c->bytes, code, len);
	s = malloc(sizeof(*s), M_SBX, M_WAITOK | M_ZERO);
	refcount_init(&s->refs, 1);
	s->code = c;
	sbx_getenv(td, "HOME", s->home, sizeof(s->home));
	sbx_getenv(td, "TMPDIR", s->tmpdir, sizeof(s->tmpdir));
	return (s);
}

struct darwin_sbx *
darwin_sbx_dup(struct darwin_sbx *s)
{
	struct darwin_sbx *n = malloc(sizeof(*n), M_SBX, M_WAITOK);

	memcpy(n, s, sizeof(*n));
	n->next = atomic_load_acq_int(&s->next);
	for (u_int i = 0; i < n->next; i++)
		refcount_acquire(&n->ext[i]->refs);
	refcount_init(&n->refs, 1);
	refcount_acquire(&n->code->refs);
	return (n);
}

void
darwin_sbx_hold(struct darwin_sbx *s)
{
	refcount_acquire(&s->refs);
}

void
darwin_sbx_rele(struct darwin_sbx *s)
{
	if (s == NULL || !refcount_release(&s->refs))
		return;
	if (refcount_release(&s->code->refs))
		free(s->code, M_SBX);
	for (u_int i = 0; i < s->next; i++)
		if (refcount_release(&s->ext[i]->refs))
			free(s->ext[i], M_SBX);
	free(s, M_SBX);
}

/* called with the lock of macpolicy.c held: one writer at a time */
void
darwin_sbx_add_extension(struct darwin_sbx *s, const char *cls, const char *path)
{
	u_int n = s->next;

	struct sbx_ext *e;

	for (u_int i = 0; i < n; i++)
		if (strcmp(s->ext[i]->cls, cls) == 0 && strcmp(s->ext[i]->path, path) == 0)
			return;
	if (n >= SBX_EXTENSIONS || (e = malloc(sizeof(*e), M_SBX, M_NOWAIT)) == NULL)
		return;
	refcount_init(&e->refs, 1);
	strlcpy(e->cls, cls, sizeof(e->cls));
	strlcpy(e->path, path, sizeof(e->path));
	s->ext[n] = e;
	atomic_store_rel_int(&s->next, n + 1);
}

/* ---- the evaluation ---- */

struct sbx_eval {
	struct darwin_sbx *s;
	struct proc	*p;
};

static const char *
sbx_variable(void *ctx, const char *name)
{
	struct sbx_eval *e = ctx;

	if (strcmp(name, "home") == 0 || strcmp(name, "HOME") == 0)
		return (e->s->home[0] != 0 ? e->s->home : NULL);
	if (strcmp(name, "tmpdir") == 0 || strcmp(name, "TMPDIR") == 0)
		return (e->s->tmpdir[0] != 0 ? e->s->tmpdir : NULL);
	return (NULL);
}

static bool
sbx_extension(void *ctx, const char *cls, const char *what)
{
	struct sbx_eval *e = ctx;
	u_int i, n = atomic_load_acq_int(&e->s->next);
	size_t len;

	for (i = 0; i < n; i++) {
		if (strcmp(e->s->ext[i]->cls, cls) != 0)
			continue;
		len = strlen(e->s->ext[i]->path);
		/* the token has the path in lower case; it covers what is under it */
		if (strncasecmp(what, e->s->ext[i]->path, len) == 0 && (what[len] == 0 || what[len] == '/'))
			return (true);
	}
	return (false);
}

static int
sbx_entitlement(void *ctx, const char *key)
{
	struct sbx_eval *e = ctx;

	return (darwin_cs_entitled(e->p, key) ? 2 : 0);
}

static void
sbx_request(struct sb_request *r)
{
	memset(r, 0, sizeof(*r));
	r->sock_domain = r->sock_type = r->sock_protocol = -1;
}

/* false: denied.  what is for the log. */
static bool
sbx_allowed(struct darwin_sbx *s, struct proc *p, const char *op, struct sb_request *r, const char *what, bool report)
{
	static struct timeval last;
	static int pps;
	struct sbx_eval e = { s, p };
	struct darwin_cs_info cs = { 0 };
	struct sb_decision d;
	bool ok;

	r->ctx = &e;
	r->variable = sbx_variable;
	r->extension = sbx_extension;
	r->entitlement = sbx_entitlement;
	if (darwin_cs_lookup(p->p_pid, &cs) && cs.cs != NULL)
		r->signing_id = darwin_cs_identifier(cs.cs);
	ok = sb_profile_eval(s->code->bytes, s->code->len, sb_op_number(op), r, &d) && (d.flags & SB_DENY) == 0;
	if (cs.cs != NULL)
		darwin_cs_rele(cs.cs);
	if (!ok && report && (d.flags & SB_NO_REPORT) == 0) {
		atomic_add_long(&darwin_sandbox_denials, 1);
		if (darwin_sandbox_log > 0 && ppsratecheck(&last, &pps, darwin_sandbox_log)) {
			if (d.unknown != 0)
				printf("darwinator: Sandbox: %s(%d) filter %d is not known\n", p->p_comm, p->p_pid, d.unknown);
			printf("Sandbox: %s(%d) %s(1) %s %s\n", p->p_comm, p->p_pid,
			    darwin_sandbox_mode >= 2 ? "deny" : "would-deny", op, what != NULL ? what : "");
		}
	}
	return (ok);
}

/* EPERM if the mode is enforce and the profile denies */
static int
sbx_may(struct darwin_sbx *s, struct thread *td, const char *op, struct sb_request *r, const char *what)
{
	if (sbx_allowed(s, td->td_proc, op, r, what, true) || darwin_sandbox_mode < 2)
		return (0);
	return (EPERM);
}

/* ---- paths ---- */

#define	DARWIN_AT_FDCWD_	(-2)

static int
sbx_dirfd(uint64_t a)
{
	return ((int)a == DARWIN_AT_FDCWD_ ? AT_FDCWD : (int)a);
}

/* the type (vnode-type ...) names; a terminal is its own */
static int
sbx_vtype(struct vnode *vp)
{
	struct cdevsw *csw;
	struct cdev *dev;
	int ref;
	bool tty;

	if (vp->v_type == VCHR && (csw = devvn_refthread(vp, &dev, &ref)) != NULL) {
		tty = (csw->d_flags & D_TTY) != 0;
		dev_relthread(dev, ref);
		if (tty)
			return (0xffff);
	}
	switch (vp->v_type) {
	case VREG:
		return (1);
	case VDIR:
		return (2);
	case VBLK:
		return (3);
	case VCHR:
		return (4);
	case VLNK:
		return (5);
	case VSOCK:
		return (6);
	case VFIFO:
		return (7);
	default:
		return (0);
	}
}

/*
 * The canonical path of what a call names, as the kernel of a Mac has it from the vnode: symbolic links followed.  *type 0: nothing is
 * there (the path is the directory's with the name).  An error: the call will fail by itself.
 */
static int
sbx_canon(struct thread *td, int dirfd, const char *path, enum uio_seg seg, bool follow, char *out, size_t size, int *type)
{
	struct nameidata nd;
	struct vnode *vp;
	char *kpath, *full = NULL, *freepath = NULL, *slash, *dir;
	const char *leaf = NULL;
	size_t n;
	int error;

	*type = 0;
	kpath = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	if (seg == UIO_USERSPACE)
		error = copyinstr(path, kpath, MAXPATHLEN, NULL);
	else
		error = strlcpy(kpath, path, MAXPATHLEN) >= MAXPATHLEN ? ENAMETOOLONG : 0;
	if (error != 0)
		goto out;
	NDINIT_AT(&nd, LOOKUP, follow ? FOLLOW : NOFOLLOW, UIO_SYSSPACE, kpath, dirfd);
	error = namei(&nd);
	if (error == ENOENT) {
		for (n = strlen(kpath); n > 1 && kpath[n - 1] == '/'; n--)
			kpath[n - 1] = 0;
		slash = strrchr(kpath, '/');
		if (slash == NULL) {
			dir = __DECONST(char *, ".");
			leaf = kpath;
		} else {
			dir = slash == kpath ? __DECONST(char *, "/") : kpath;
			leaf = slash + 1;
			*slash = 0;
		}
		NDINIT_AT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, dir, dirfd);
		error = namei(&nd);
	}
	if (error != 0)
		goto out;
	NDFREE_PNBUF(&nd);
	vp = nd.ni_vp;
	if (leaf == NULL)
		*type = sbx_vtype(vp);
	error = vn_fullpath_global(vp, &full, &freepath);
	vrele(vp);
	if (error != 0) {			/* no name is known (an unlinked file): judged as "/dev/null is not it" */
		strlcpy(out, "/.vol/unknown", size);
		error = 0;
		goto out;
	}
	if (leaf == NULL)
		strlcpy(out, full, size);
	else
		snprintf(out, size, "%s/%s", strcmp(full, "/") == 0 ? "" : full, leaf);
out:
	free(freepath, M_TEMP);
	free(kpath, M_TEMP);
	return (error);
}

/* the path of an open file; false: it is no file of a file system */
static bool
sbx_fdpath(struct thread *td, int fd, char *out, size_t size, int *type)
{
	struct file *fp;
	struct vnode *vp;
	char *full = NULL, *freepath = NULL;
	bool ok = false;

	if (fget(td, fd, &cap_no_rights, &fp) != 0)
		return (false);
	vp = fp->f_vnode;
	if (fp->f_type == DTYPE_VNODE && vp != NULL) {
		vref(vp);
		*type = sbx_vtype(vp);
		if (vn_fullpath_global(vp, &full, &freepath) == 0) {
			strlcpy(out, full, size);
			ok = true;
		}
		vrele(vp);
		free(freepath, M_TEMP);
	}
	fdrop(fp, td);
	return (ok);
}

/* one file operation on a path of the caller */
static int
sbx_path(struct darwin_sbx *s, struct thread *td, const char *op, int dirfd, uint64_t upath, bool follow)
{
	struct sb_request r;
	char *path = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK);
	int error = 0, type;

	if (sbx_canon(td, dirfd, (const char *)(uintptr_t)upath, UIO_USERSPACE, follow, path, SB_PATH_MAX, &type) == 0) {
		sbx_request(&r);
		r.path = path;
		r.vnode_type = type;
		error = sbx_may(s, td, op, &r, path);
	}
	free(path, M_TEMP);
	return (error);
}

static int
sbx_fd(struct darwin_sbx *s, struct thread *td, const char *op, int fd)
{
	struct sb_request r;
	char *path = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK);
	int error = 0, type = 0;

	if (sbx_fdpath(td, fd, path, SB_PATH_MAX, &type)) {
		sbx_request(&r);
		r.path = path;
		r.vnode_type = type;
		error = sbx_may(s, td, op, &r, path);
	}
	free(path, M_TEMP);
	return (error);
}

static int
sbx_open(struct darwin_sbx *s, struct thread *td, int dirfd, uint64_t upath, int flags)
{
	struct sb_request r;
	char *path = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK);
	bool follow = (flags & (0x100 /* O_NOFOLLOW */ | 0x200000 /* O_SYMLINK */)) == 0;
	int error = 0, type, acc = flags & 3;

	if (sbx_canon(td, dirfd, (const char *)(uintptr_t)upath, UIO_USERSPACE, follow, path, SB_PATH_MAX, &type) != 0)
		goto out;
	sbx_request(&r);
	r.path = path;
	r.vnode_type = type;
	if (type == 0) {
		if ((flags & 0x200 /* O_CREAT */) == 0)
			goto out;		/* ENOENT */
		r.vnode_type = 1;
		if ((error = sbx_may(s, td, "file-write-create", &r, path)) != 0)
			goto out;
	}
	if (acc != 1)
		error = sbx_may(s, td, "file-read-data", &r, path);
	if (error == 0 && (acc != 0 || (flags & 0x400 /* O_TRUNC */) != 0))
		error = sbx_may(s, td, "file-write-data", &r, path);
out:
	free(path, M_TEMP);
	return (error);
}

/* an extended attribute of a file: by path (xattr calls) or by descriptor */
static int
sbx_xattr(struct darwin_sbx *s, struct thread *td, const char *op, uint64_t file, bool byfd, bool follow, uint64_t uname)
{
	struct sb_request r;
	char *path = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK);
	char name[128];
	int error = 0, type = 0;

	if (byfd ? sbx_fdpath(td, (int)file, path, SB_PATH_MAX, &type) :
	    sbx_canon(td, AT_FDCWD, (const char *)(uintptr_t)file, UIO_USERSPACE, follow, path, SB_PATH_MAX, &type) == 0) {
		sbx_request(&r);
		r.path = path;
		r.vnode_type = type;
		if (uname != 0 && copyinstr((const void *)(uintptr_t)uname, name, sizeof(name), NULL) == 0)
			r.xattr = name;
		error = sbx_may(s, td, op, &r, path);
	}
	free(path, M_TEMP);
	return (error);
}

/*
 * sandbox_extension_issue_file by a sandboxed program: it may pass on only what its profile lets it issue.  0 or EPERM; sandbox_ext.c.
 */
int
darwin_sbx_may_issue(struct thread *td, const char *cls, const char *path, int vtype)
{
	struct darwin_sbx *s;
	struct sb_request r;
	int error;

	if (darwin_sandbox_mode == 0 || (s = darwin_macpol_sbx(td->td_proc->p_pid)) == NULL)
		return (0);
	sbx_request(&r);
	r.path = path;
	r.ext_class = cls;
	r.vnode_type = vtype;
	error = sbx_may(s, td, "file-issue-extension", &r, path);
	darwin_sbx_rele(s);
	return (error);
}

/* ---- programs ---- */

static bool
sbx_is_macho(struct thread *td, const char *path, int depth)
{
	struct nameidata nd;
	char head[128];
	ssize_t resid = 0;
	uint32_t magic;
	char *s, *end;
	int error;

	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF | LOCKSHARED, UIO_SYSSPACE, path);
	if (namei(&nd) != 0)
		return (true);
	NDFREE_PNBUF(&nd);
	memset(head, 0, sizeof(head));
	error = nd.ni_vp->v_type != VREG ? EACCES : vn_rdwr(UIO_READ, nd.ni_vp, head, sizeof(head) - 1, 0, UIO_SYSSPACE,
	    IO_NODELOCKED, td->td_ucred, NOCRED, &resid, td);
	vput(nd.ni_vp);
	if (error != 0)
		return (true);
	memcpy(&magic, head, sizeof(magic));
	if (magic == 0xfeedfacf || magic == 0xfeedface || magic == 0xbebafeca)
		return (true);
	if (head[0] != '#' || head[1] != '!' || depth > 0)
		return (false);
	for (s = head + 2; *s == ' ' || *s == '\t'; s++)
		;
	for (end = s; *end != 0 && *end != ' ' && *end != '\t' && *end != '\n'; end++)
		;
	*end = 0;
	return (sbx_is_macho(td, s, depth + 1));
}

static int
sbx_exec(struct darwin_sbx *s, struct thread *td, uint64_t upath)
{
	struct sb_request r;
	char *path = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK);
	int error = 0, type;

	if (sbx_canon(td, AT_FDCWD, (const char *)(uintptr_t)upath, UIO_USERSPACE, true, path, SB_PATH_MAX, &type) == 0 && type != 0) {
		sbx_request(&r);
		r.path = path;
		r.vnode_type = type;
		error = sbx_may(s, td, "process-exec*", &r, path);
		/* a FreeBSD program makes FreeBSD system calls, which no profile sees: a sandboxed process may not become one */
		if (error == 0 && !sbx_is_macho(td, path, 0)) {
			printf("Sandbox: %s(%d) %s(1) process-exec* %s (not a Mach-O program)\n", td->td_proc->p_comm,
			    td->td_proc->p_pid, darwin_sandbox_mode >= 2 ? "deny" : "would-deny", path);
			if (darwin_sandbox_mode >= 2)
				error = EPERM;
		}
	}
	free(path, M_TEMP);
	return (error);
}

/* ---- sockets ---- */

/* what the socket on fd is, in the numbers of a Mac */
static bool
sbx_socket_of(struct thread *td, int fd, int *domain, int *type, int *protocol)
{
	struct file *fp;
	struct socket *so;
	bool ok = false;

	if (fget(td, fd, &cap_no_rights, &fp) != 0)
		return (false);
	if (fp->f_type == DTYPE_SOCKET) {
		so = fp->f_data;
		*domain = so->so_proto->pr_domain->dom_family;
		if (*domain == AF_INET6)
			*domain = 30;
		*type = so->so_type;
		*protocol = so->so_proto->pr_protocol;
		ok = true;
	}
	fdrop(fp, td);
	return (ok);
}

/*
 * listen, and receiving on a datagram socket that has no peer: network-inbound on the socket's own address.  Measured on the Mac
 * (2026): accept and receiving on a connected socket are not asked.
 */
static int
sbx_inbound(struct darwin_sbx *s, struct thread *td, int fd, bool receive)
{
	struct file *fp;
	struct socket *so;
	struct inpcb *inp;
	struct sb_request r;
	char what[32];
	bool ask = false;

	sbx_request(&r);
	if (fget(td, fd, &cap_no_rights, &fp) != 0)
		return (0);
	if (fp->f_type == DTYPE_SOCKET) {
		so = fp->f_data;
		r.sock_domain = so->so_proto->pr_domain->dom_family;
		r.sock_type = so->so_type;
		r.sock_protocol = so->so_proto->pr_protocol;
		if ((r.sock_domain == AF_INET || r.sock_domain == AF_INET6) &&
		    (r.sock_type == SOCK_DGRAM ? (so->so_state & SS_ISCONNECTED) == 0 : !receive && r.sock_type == SOCK_STREAM) &&
		    (inp = sotoinpcb(so)) != NULL) {
			ask = true;
			r.local.valid = true;
			r.local.family = r.sock_domain == AF_INET ? SB_NET_V4 : SB_NET_V6;
			r.local.proto = r.sock_type == SOCK_STREAM ? SB_NET_TCP : SB_NET_UDP;
			r.local.port = ntohs(inp->inp_lport);
			if (r.sock_domain == AF_INET)
				r.local.loopback = inp->inp_laddr.s_addr == INADDR_ANY ||
				    (ntohl(inp->inp_laddr.s_addr) >> 24) == 127;
			else
				r.local.loopback = IN6_IS_ADDR_UNSPECIFIED(&inp->in6p_laddr) || IN6_IS_ADDR_LOOPBACK(&inp->in6p_laddr);
			if (r.sock_domain == AF_INET6)
				r.sock_domain = 30;
		}
	}
	fdrop(fp, td);
	if (!ask)
		return (0);
	snprintf(what, sizeof(what), "%s:%u", r.local.loopback ? "local" : "address", r.local.port);
	return (sbx_may(s, td, "network-inbound", &r, what));
}

/* a Darwin sockaddr {u8 length, u8 family, ...} of the caller; local: the address is the socket's own (bind) */
static int
sbx_address(struct darwin_sbx *s, struct thread *td, const char *op, int fd, uint64_t uaddr, uint64_t len, bool local)
{
	uint8_t a[128];
	struct sb_request r;
	struct sb_net *n;
	char *path, what[64];
	int error = 0, domain, type, protocol, vtype;

	if (uaddr == 0 || len < 2 || !sbx_socket_of(td, fd, &domain, &type, &protocol))
		return (0);
	memset(a, 0, sizeof(a));
	if (copyin((const void *)(uintptr_t)uaddr, a, MIN(len, sizeof(a) - 1)) != 0)
		return (0);
	sbx_request(&r);
	r.sock_domain = domain;
	r.sock_type = type;
	r.sock_protocol = protocol;
	if (a[1] == 1) {			/* AF_UNIX */
		if (a[2] == 0)
			return (0);
		path = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK);
		if (sbx_canon(td, AT_FDCWD, (const char *)a + 2, UIO_SYSSPACE, true, path, SB_PATH_MAX, &vtype) == 0) {
			r.path = path;
			r.vnode_type = vtype != 0 ? vtype : 6;
			error = sbx_may(s, td, op, &r, path);
		}
		free(path, M_TEMP);
		return (error);
	}
	if (a[1] != 2 && a[1] != 30)
		return (0);
	n = local ? &r.local : &r.remote;
	n->valid = true;
	n->family = a[1] == 2 ? SB_NET_V4 : SB_NET_V6;
	n->proto = type == SOCK_STREAM ? SB_NET_TCP : type == SOCK_DGRAM ? SB_NET_UDP : 0;
	n->port = a[2] << 8 | a[3];
	if (a[1] == 2)
		n->loopback = a[4] == 127 || (a[4] | a[5] | a[6] | a[7]) == 0;
	else {
		static const uint8_t one[16] = { [15] = 1 }, any[16] = { 0 };

		n->loopback = memcmp(a + 8, one, 16) == 0 || memcmp(a + 8, any, 16) == 0;
	}
	snprintf(what, sizeof(what), "%s:%u", n->loopback ? "local" : "remote", n->port);
	return (sbx_may(s, td, op, &r, what));
}

/* ---- names ---- */

static int
sbx_name(struct darwin_sbx *s, struct thread *td, const char *op, int filter, uint64_t uname)
{
	struct sb_request r;
	char name[256];

	if (copyinstr((const void *)(uintptr_t)uname, name, sizeof(name), NULL) != 0)
		return (0);
	sbx_request(&r);
	r.name = name;
	r.name_filter = filter;
	return (sbx_may(s, td, op, &r, name));
}

static int
sbx_signal(struct darwin_sbx *s, struct thread *td, int pid, int signum)
{
	struct sb_request r;
	struct proc *p;
	char what[32];

	if (signum == 0 || pid <= 0)
		return (0);
	sbx_request(&r);
	if (pid == td->td_proc->p_pid)
		r.targets = 1u << SB_T_SELF;
	else {
		if ((p = pfind(pid)) == NULL)
			return (0);
		r.targets = 1u << SB_T_OTHERS;
		if (p->p_pgrp == td->td_proc->p_pgrp)
			r.targets |= 1u << SB_T_PGRP;
		if (p->p_pptr == td->td_proc)
			r.targets |= 1u << SB_T_CHILDREN;
		PROC_UNLOCK(p);
	}
	snprintf(what, sizeof(what), "pid %d", pid);
	return (sbx_may(s, td, "signal", &r, what));
}

static int
sbx_simple(struct darwin_sbx *s, struct thread *td, const char *op)
{
	struct sb_request r;

	sbx_request(&r);
	return (sbx_may(s, td, op, &r, NULL));
}

/* ---- the system calls ---- */

enum sbx_kind {
	K_NONE, K_OPEN, K_OPENAT, K_OPEN_GUARDED, K_PATH, K_LPATH, K_AT, K_LAT, K_FD, K_RENAME, K_RENAMEAT, K_LINK, K_LINKAT,
	K_SYMLINK, K_SYMLINKAT, K_CLONEAT, K_EXEC, K_SPAWN, K_FORK, K_SOCKET, K_BIND, K_CONNECT, K_CONNECTX, K_SENDTO, K_SHM_OPEN,
	K_SHM_UNLINK, K_SEM_OPEN, K_SEM_UNLINK, K_KILL, K_SYSCTLBYNAME, K_XATTR, K_LXATTR, K_FXATTR, K_LISTEN, K_RECEIVE,
	K_SENDMSG, K_EXCHANGE, K_FCLONE,
};

static const struct {
	uint16_t	code;
	uint8_t		kind;
	const char	*op;
} sbx_calls[] = {
	{ 5, K_OPEN }, { 398, K_OPEN }, { 216, K_OPEN }, { 277, K_OPEN }, { 463, K_OPENAT }, { 464, K_OPENAT },
	{ 441, K_OPEN_GUARDED }, { 484, K_OPEN_GUARDED },
	{ 33, K_PATH, "file-read-metadata" }, { 188, K_PATH, "file-read-metadata" }, { 190, K_LPATH, "file-read-metadata" },
	{ 279, K_PATH, "file-read-metadata" }, { 280, K_LPATH, "file-read-metadata" }, { 338, K_PATH, "file-read-metadata" },
	{ 340, K_LPATH, "file-read-metadata" }, { 220, K_PATH, "file-read-metadata" },
	{ 466, K_AT, "file-read-metadata" }, { 469, K_AT, "file-read-metadata" }, { 470, K_AT, "file-read-metadata" },
	{ 476, K_AT, "file-read-metadata" },
	{ 58, K_LPATH, "file-read-data" }, { 473, K_LAT, "file-read-data" },
	{ 10, K_LPATH, "file-write-unlink" }, { 137, K_LPATH, "file-write-unlink" }, { 472, K_LAT, "file-write-unlink" },
	{ 136, K_LPATH, "file-write-create" }, { 292, K_LPATH, "file-write-create" }, { 475, K_LAT, "file-write-create" },
	{ 132, K_LPATH, "file-write-create" }, { 14, K_LPATH, "file-mknod" },
	{ 57, K_SYMLINK, "file-write-create" }, { 474, K_SYMLINKAT, "file-write-create" },
	{ 128, K_RENAME }, { 465, K_RENAMEAT }, { 488, K_RENAMEAT }, { 9, K_LINK }, { 471, K_LINKAT }, { 462, K_CLONEAT },
	{ 15, K_PATH, "file-write-mode" }, { 467, K_AT, "file-write-mode" }, { 124, K_FD, "file-write-mode" },
	{ 16, K_PATH, "file-write-owner" }, { 364, K_LPATH, "file-write-owner" }, { 468, K_AT, "file-write-owner" },
	{ 123, K_FD, "file-write-owner" },
	{ 34, K_PATH, "file-write-flags" }, { 35, K_FD, "file-write-flags" },
	{ 138, K_PATH, "file-write-times" }, { 139, K_FD, "file-write-times" },
	{ 200, K_PATH, "file-write-data" }, { 221, K_PATH, "file-write-mode" },
	{ 234, K_XATTR, "file-read-xattr" }, { 235, K_FXATTR, "file-read-xattr" }, { 240, K_PATH, "file-read-xattr" },
	{ 236, K_XATTR, "file-write-xattr" }, { 238, K_LXATTR, "file-write-xattr" },
	{ 237, K_FXATTR, "file-write-xattr" }, { 239, K_FXATTR, "file-write-xattr" },
	{ 229, K_FD, "file-write-mode" }, { 524, K_AT, "file-write-mode" }, { 223, K_EXCHANGE }, { 517, K_FCLONE },
	{ 61, K_PATH, "file-chroot" },
	{ 59, K_EXEC }, { 380, K_EXEC }, { 244, K_SPAWN }, { 2, K_FORK }, { 66, K_FORK },
	{ 97, K_SOCKET }, { 104, K_BIND }, { 98, K_CONNECT }, { 409, K_CONNECT }, { 447, K_CONNECTX },
	{ 133, K_SENDTO }, { 413, K_SENDTO },
	{ 266, K_SHM_OPEN }, { 267, K_SHM_UNLINK }, { 268, K_SEM_OPEN }, { 270, K_SEM_UNLINK },
	{ 37, K_KILL }, { 274, K_SYSCTLBYNAME },
	{ 106, K_LISTEN }, { 29, K_RECEIVE }, { 403, K_RECEIVE }, { 27, K_RECEIVE }, { 401, K_RECEIVE },
	{ 28, K_SENDMSG }, { 402, K_SENDMSG },
};

#define	SBX_MAXCODE	600

static sy_call_t *sbx_orig[SBX_MAXCODE];
static uint8_t sbx_index[SBX_MAXCODE];		/* the row of sbx_calls, plus one */

static int
sbx_judge(struct darwin_sbx *s, struct thread *td, u_int code, const struct darwin_args *u)
{
	const uint64_t *a = u->a;
	const char *op = sbx_calls[sbx_index[code] - 1].op;
	uint64_t ep[5];
	int error;

	switch (sbx_calls[sbx_index[code] - 1].kind) {
	case K_OPEN:
		return (sbx_open(s, td, AT_FDCWD, a[0], (int)a[1]));
	case K_OPENAT:
		return (sbx_open(s, td, sbx_dirfd(a[0]), a[1], (int)a[2]));
	case K_OPEN_GUARDED:
		return (sbx_open(s, td, AT_FDCWD, a[0], (int)a[3]));
	case K_PATH:
		return (sbx_path(s, td, op, AT_FDCWD, a[0], true));
	case K_LPATH:
		return (sbx_path(s, td, op, AT_FDCWD, a[0], false));
	case K_AT:
		return (sbx_path(s, td, op, sbx_dirfd(a[0]), a[1], true));
	case K_LAT:
		return (sbx_path(s, td, op, sbx_dirfd(a[0]), a[1], false));
	case K_FD:
		return (sbx_fd(s, td, op, (int)a[0]));
	case K_RENAME:
		if ((error = sbx_path(s, td, "file-write-unlink", AT_FDCWD, a[0], false)) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-create", AT_FDCWD, a[1], false));
	case K_RENAMEAT:
		if ((error = sbx_path(s, td, "file-write-unlink", sbx_dirfd(a[0]), a[1], false)) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-create", sbx_dirfd(a[2]), a[3], false));
	case K_LINK:
		if ((error = sbx_path(s, td, "file-link", AT_FDCWD, a[0], false)) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-create", AT_FDCWD, a[1], false));
	case K_LINKAT:
		if ((error = sbx_path(s, td, "file-link", sbx_dirfd(a[0]), a[1], false)) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-create", sbx_dirfd(a[2]), a[3], false));
	case K_SYMLINK:			/* (to, link) */
		return (sbx_path(s, td, op, AT_FDCWD, a[1], false));
	case K_SYMLINKAT:		/* (to, dirfd, link) */
		return (sbx_path(s, td, op, sbx_dirfd(a[1]), a[2], false));
	case K_CLONEAT:			/* (from dirfd, from, to dirfd, to) */
		if ((error = sbx_path(s, td, "file-read-data", sbx_dirfd(a[0]), a[1], true)) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-create", sbx_dirfd(a[2]), a[3], false));
	case K_EXEC:
		return (sbx_exec(s, td, a[0]));
	case K_SPAWN:			/* (pid, path, ...) */
		if ((error = sbx_simple(s, td, "process-fork")) != 0)
			return (error);
		return (sbx_exec(s, td, a[1]));
	case K_FORK:
		return (sbx_simple(s, td, "process-fork"));
	case K_SOCKET: {
		struct sb_request r;
		char what[48];

		sbx_request(&r);
		r.sock_domain = (int)a[0];
		r.sock_type = (int)a[1];
		r.sock_protocol = (int)a[2];
		snprintf(what, sizeof(what), "domain %d type %d protocol %d", r.sock_domain, r.sock_type, r.sock_protocol);
		return (sbx_may(s, td, "system-socket", &r, what));
	}
	case K_BIND:
		return (sbx_address(s, td, "network-bind", (int)a[0], a[1], a[2], true));
	case K_CONNECT:
		return (sbx_address(s, td, "network-outbound", (int)a[0], a[1], a[2], false));
	case K_CONNECTX:		/* (fd, sa_endpoints_t: {srcif, src, srclen, dst, dstlen}) */
		if (copyin((const void *)(uintptr_t)a[1], ep, sizeof(ep)) != 0)
			return (0);
		return (sbx_address(s, td, "network-outbound", (int)a[0], ep[3], (uint32_t)ep[4], false));
	case K_SENDTO:			/* (fd, buffer, length, flags, address, address length) */
		return (sbx_address(s, td, "network-outbound", (int)a[0], a[4], a[5], false));
	case K_XATTR:			/* (path, name, value, size, position, options: 1 XATTR_NOFOLLOW) */
		return (sbx_xattr(s, td, op, a[0], false, (a[5] & 1) == 0, a[1]));
	case K_LXATTR:			/* removexattr (path, name, options) */
		return (sbx_xattr(s, td, op, a[0], false, (a[2] & 1) == 0, a[1]));
	case K_FXATTR:			/* (fd, name, ...) */
		return (sbx_xattr(s, td, op, a[0], true, true, a[1]));
	case K_EXCHANGE:		/* (path, path, options) */
		if ((error = sbx_path(s, td, "file-write-data", AT_FDCWD, a[0], true)) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-data", AT_FDCWD, a[1], true));
	case K_FCLONE:			/* fclonefileat (source fd, to dirfd, to) */
		if ((error = sbx_fd(s, td, "file-read-data", (int)a[0])) != 0)
			return (error);
		return (sbx_path(s, td, "file-write-create", sbx_dirfd(a[1]), a[2], false));
	case K_LISTEN:
		return (sbx_inbound(s, td, (int)a[0], false));
	case K_RECEIVE:			/* recvfrom, recvmsg */
		return (sbx_inbound(s, td, (int)a[0], true));
	case K_SENDMSG:			/* (fd, msghdr {name, namelen, ...}, flags) */
		if (copyin((const void *)(uintptr_t)a[1], ep, 2 * sizeof(ep[0])) != 0)
			return (0);
		return (sbx_address(s, td, "network-outbound", (int)a[0], ep[0], (uint32_t)ep[1], false));
	case K_SHM_OPEN:
		if ((a[1] & 0x200 /* O_CREAT */) != 0 &&
		    (error = sbx_name(s, td, "ipc-posix-shm-write-create", SB_F_IPC_NAME, a[0])) != 0)
			return (error);
		return (sbx_name(s, td, (a[1] & 3) == 0 ? "ipc-posix-shm-read-data" : "ipc-posix-shm-write-data", SB_F_IPC_NAME, a[0]));
	case K_SHM_UNLINK:
		return (sbx_name(s, td, "ipc-posix-shm-write-unlink", SB_F_IPC_NAME, a[0]));
	case K_SEM_OPEN:
		return (sbx_name(s, td, (a[1] & 0x200) != 0 ? "ipc-posix-sem-create" : "ipc-posix-sem-open", SB_F_IPC_NAME, a[0]));
	case K_SEM_UNLINK:
		return (sbx_name(s, td, "ipc-posix-sem-unlink", SB_F_IPC_NAME, a[0]));
	case K_KILL:
		return (sbx_signal(s, td, (int)a[0], (int)a[1]));
	case K_SYSCTLBYNAME:		/* (name, length, old, old length, new, new length) */
		return (sbx_name(s, td, a[4] != 0 ? "sysctl-write" : "sysctl-read", SB_F_SYSCTL_NAME, a[0]));
	default:
		return (0);
	}
}

static int
sbx_wrap(struct thread *td, struct darwin_args *uap)
{
	u_int code = td->td_sa.code;
	struct darwin_sbx *s;
	register_t ret0, ret1;
	int error;

	KASSERT(code < SBX_MAXCODE && sbx_orig[code] != NULL, ("sandbox gate: call %u", code));
	if (darwin_sandbox_mode > 0 && (s = darwin_macpol_sbx(td->td_proc->p_pid)) != NULL) {
		ret0 = td->td_retval[0];
		ret1 = td->td_retval[1];
		error = sbx_judge(s, td, code, uap);
		darwin_sbx_rele(s);
		if (error != 0)
			return (error);
		td->td_retval[0] = ret0;
		td->td_retval[1] = ret1;
	}
	return (((int (*)(struct thread *, void *))sbx_orig[code])(td, uap));
}

void
darwin_sbx_gate_init(void)
{
	u_int i, n;

	for (i = 0; i < nitems(sbx_calls); i++) {
		n = sbx_calls[i].code;
		if (n >= SBX_MAXCODE || n >= (u_int)darwin_nsyscalls || darwin_sysent[n].sy_call == NULL ||
		    darwin_sysent[n].sy_call == (sy_call_t *)sbx_wrap)
			continue;
		sbx_orig[n] = darwin_sysent[n].sy_call;
		sbx_index[n] = i + 1;
		darwin_sysent[n].sy_call = (sy_call_t *)sbx_wrap;
	}
}

/* ---- sandbox_check() ---- */

bool
darwin_sbx_check_call(struct thread *td, pid_t pid, const uint64_t a[7], bool *deny)
{
	struct darwin_sbx *s;
	struct sb_request r;
	struct proc *p;
	char op[64], *value;
	int filter = (int)a[3], type, op_nr;
	bool answered = false;

	if (darwin_sandbox_mode == 0 || (s = darwin_macpol_sbx(pid)) == NULL)
		return (false);
	value = malloc(SB_PATH_MAX, M_TEMP, M_WAITOK | M_ZERO);
	if (copyinstr((const void *)(uintptr_t)a[2], op, sizeof(op), NULL) != 0 || (op_nr = sb_op_number(op)) < 0)
		goto out;
	sbx_request(&r);
	if (filter == SB_F_PATH) {
		if (sbx_canon(td, AT_FDCWD, (const char *)(uintptr_t)a[4], UIO_USERSPACE, (a[5] & 8) == 0, value, SB_PATH_MAX, &type) != 0 &&
		    copyinstr((const void *)(uintptr_t)a[4], value, SB_PATH_MAX, NULL) != 0)
			goto out;
		else
			r.vnode_type = type;
		r.path = value;
	} else if (filter != 0) {
		if (copyinstr((const void *)(uintptr_t)a[4], value, SB_PATH_MAX, NULL) != 0)
			goto out;
		r.name = value;
		r.name_filter = filter;
	}
	if ((p = pfind(pid)) == NULL)
		goto out;
	PHOLD(p);
	PROC_UNLOCK(p);
	/* report only: launchd and the daemons that ask (mach-lookup, preferences) get their denials logged, and "allowed" */
	*deny = !sbx_allowed(s, p, op, &r, value, (a[5] & 1) == 0) && darwin_sandbox_mode >= 2;
	PRELE(p);
	answered = true;
out:
	free(value, M_TEMP);
	darwin_sbx_rele(s);
	return (answered);
}
