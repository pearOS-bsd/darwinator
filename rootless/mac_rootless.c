/*
 * mac_rootless: System Integrity Protection for pearOS as a mac(9) policy.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The model is the one of macOS: a protected ("restricted") object carries a mark
 * on disk, put there by the installer from rootless.conf; the kernel refuses every
 * change of a marked object, also to root, unless System Integrity Protection is
 * configured off (csr-active-config, read once at load) or the running program has
 * the entitlement.  macOS stores the mark as the file flag SF_RESTRICTED; the file
 * systems of FreeBSD reject that flag, so the mark is the extended attribute
 * com.apple.rootless in the system namespace.  Design: docs/development/SIP.md.
 */
#include <sys/param.h>
#include <sys/conf.h>
#include <sys/eventhandler.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sysctl.h>
#include <sys/syslog.h>
#include <sys/systm.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/vnode.h>
#include <sys/imgact.h>

#include <fs/devfs/devfs_int.h>

#include <security/mac/mac_policy.h>

#include "csr.h"

#define	ENT_LEN		256
#define	LABEL_LEN	64

static MALLOC_DEFINE(M_ROOTLESS, "rootless", "System Integrity Protection");

SYSCTL_DECL(_security_mac);
static SYSCTL_NODE(_security_mac, OID_AUTO, rootless, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "System Integrity Protection");

static u_int csr_config;	/* 0: everything is protected */
SYSCTL_UINT(_security_mac_rootless, OID_AUTO, active_config, CTLFLAG_RD, &csr_config, 0,
    "csr-active-config that was read when the policy was loaded");

static int unloadable;
SYSCTL_INT(_security_mac_rootless, OID_AUTO, unloadable, CTLFLAG_RDTUN, &unloadable, 0,
    "the policy may be unloaded (tests only)");

/* "pattern:entitlement;pattern:entitlement", e.g. "video*:com.apple.private.camera" */
static char devices[512];
SYSCTL_STRING(_security_mac_rootless, OID_AUTO, devices, CTLFLAG_RDTUN, devices, sizeof(devices),
    "device nodes that only an entitled program may open");

static u_long unmarked;
SYSCTL_ULONG(_security_mac_rootless, OID_AUTO, unmarked, CTLFLAG_RD, &unmarked, 0,
    "objects an entitled program made in a protected directory since boot: they have no mark until mkrootless runs again");

static u_long denials;
SYSCTL_ULONG(_security_mac_rootless, OID_AUTO, denials, CTLFLAG_RD, &denials, 0, "operations refused");

/* ---------------------------------------------------------------- processes */

struct rproc {
	LIST_ENTRY(rproc) link;
	struct proc	*p;
	bool		 restricted;	/* runs a protected executable */
	char		 ent[ENT_LEN];	/* its entitlements */
};

#define	NBUCKET	256
static LIST_HEAD(, rproc) procs[NBUCKET];
static struct mtx procs_mtx;
static eventhandler_tag tag_exec, tag_fork, tag_exit, tag_mounted;

#define	BUCKET(p)	(&procs[((uintptr_t)(p) >> 8) % NBUCKET])

static struct rproc *
rproc_find(struct proc *p)
{
	struct rproc *r;

	mtx_assert(&procs_mtx, MA_OWNED);
	LIST_FOREACH(r, BUCKET(p), link)
		if (r->p == p)
			return (r);
	return (NULL);
}

/* replace the record of p by n (n may be NULL) */
static void
rproc_set(struct proc *p, struct rproc *n)
{
	struct rproc *old;

	mtx_lock(&procs_mtx);
	old = rproc_find(p);
	if (old != NULL)
		LIST_REMOVE(old, link);
	if (n != NULL) {
		n->p = p;
		LIST_INSERT_HEAD(BUCKET(p), n, link);
	}
	mtx_unlock(&procs_mtx);
	free(old, M_ROOTLESS);
}

/* is word one of the space separated words of list */
static bool
has_word(const char *list, const char *word)
{
	size_t n = strlen(word);
	const char *s = list;

	while (*s != '\0') {
		while (*s == ' ' || *s == '\n')
			s++;
		if (strncmp(s, word, n) == 0 && (s[n] == '\0' || s[n] == ' ' || s[n] == '\n'))
			return (true);
		while (*s != '\0' && *s != ' ' && *s != '\n')
			s++;
	}
	return (false);
}

static bool
entitled(struct proc *p, const char *what)
{
	struct rproc *r;
	bool yes;

	mtx_lock(&procs_mtx);
	r = rproc_find(p);
	yes = r != NULL && has_word(r->ent, what);
	mtx_unlock(&procs_mtx);
	return (yes);
}

/* ---------------------------------------------------------------- marks */

/* Read a system extended attribute of a locked vnode; false when it has none. */
static bool
mark_get(struct vnode *vp, const char *name, char *buf, size_t size)
{
	int len = size - 1;

	if (vp == NULL || vp->v_type == VCHR || vp->v_type == VBLK)
		return (false);
	if (vn_extattr_get(vp, IO_NODELOCKED, EXTATTR_NAMESPACE_SYSTEM, name, &len, buf,
	    curthread) != 0)
		return (false);
	buf[len] = '\0';
	return (true);
}

static bool
restricted(struct vnode *vp, char *label)
{
	char tmp[LABEL_LEN];

	return (mark_get(vp, ROOTLESS_XATTR, label != NULL ? label : tmp, LABEL_LEN));
}

/* may the current process change an object that carries this label */
static bool
may_write(const char *label)
{
	char ent[sizeof("com.apple.rootless.storage.") + LABEL_LEN];

	if (entitled(curproc, "com.apple.rootless.install"))
		return (true);
	if (label[0] == '\0')
		return (false);
	snprintf(ent, sizeof(ent), "com.apple.rootless.storage.%s", label);
	return (entitled(curproc, ent));
}

static int
refuse(const char *what)
{
	atomic_add_long(&denials, 1);
	log(LOG_NOTICE, "rootless: deny %s by %s[%d] uid %u\n", what, curproc->p_comm,
	    curproc->p_pid, curthread->td_ucred->cr_uid);
	return (EPERM);
}

/* 0 when vp is not protected or the caller may change it */
static int
check_fs(struct vnode *vp, const char *what)
{
	char label[LABEL_LEN];

	if ((csr_config & CSR_ALLOW_UNRESTRICTED_FS) != 0)
		return (0);
	if (!restricted(vp, label) || may_write(label))
		return (0);
	return (refuse(what));
}

/* as check_fs, and vp may also be only "no unlink" */
static int
check_name(struct vnode *vp, const char *what)
{
	char tmp[2];
	int error;

	error = check_fs(vp, what);
	if (error == 0 && (csr_config & CSR_ALLOW_UNRESTRICTED_FS) == 0 &&
	    mark_get(vp, ROOTLESS_XATTR_SUNLNK, tmp, sizeof(tmp)) &&
	    !entitled(curproc, "com.apple.rootless.install"))
		error = refuse(what);
	return (error);
}

/* ---------------------------------------------------------------- devices */

static int
check_device(struct vnode *vp, accmode_t accmode)
{
	char rule[ENT_LEN];
	const char *name, *s, *e;
	char *colon;

	if (vp->v_rdev == NULL)
		return (0);
	name = devtoname(vp->v_rdev);

	/* raw access to memory, I/O ports and firmware goes around every other rule */
	if ((accmode & (VWRITE | VAPPEND)) != 0) {
		if ((csr_config & CSR_ALLOW_KERNEL_DEBUGGER) == 0 &&
		    (strcmp(name, "mem") == 0 || strcmp(name, "kmem") == 0 ||
		    strcmp(name, "io") == 0 || strcmp(name, "pci") == 0))
			return (refuse("write access to a raw device"));
		if ((csr_config & CSR_ALLOW_UNRESTRICTED_NVRAM) == 0 && strcmp(name, "efi") == 0)
			return (refuse("write access to the firmware variables"));
		if ((csr_config & CSR_ALLOW_UNRESTRICTED_DTRACE) == 0 &&
		    strncmp(name, "dtrace/", 7) == 0)
			return (refuse("DTrace"));
	}

	/* the rules of the owner (privacy devices): any access */
	for (s = devices; *s != '\0'; s = *e != '\0' ? e + 1 : e) {
		e = strchrnul(s, ';');
		if ((size_t)(e - s) >= sizeof(rule))
			continue;
		memcpy(rule, s, e - s);
		rule[e - s] = '\0';
		colon = strchr(rule, ':');
		if (colon == NULL)
			continue;
		*colon = '\0';
		if (fnmatch(rule, name, 0) == 0 && !entitled(curproc, colon + 1) &&
		    (csr_config & CSR_ALLOW_UNRESTRICTED_FS) == 0)
			return (refuse("access to a reserved device"));
	}
	return (0);
}

/* ---------------------------------------------------------------- vnode hooks */

static int
r_open(struct ucred *cred, struct vnode *vp, struct label *l, accmode_t accmode)
{
	if (vp->v_type == VCHR)
		return (check_device(vp, accmode));
	if ((accmode & (VWRITE | VAPPEND | VADMIN_PERMS)) == 0)
		return (0);
	return (check_fs(vp, "open for writing"));
}

/* only truncate(2) comes without a file credential; writes were checked at open */
static int
r_write(struct ucred *cred, struct ucred *file_cred, struct vnode *vp, struct label *l)
{
	return (file_cred == NOCRED ? check_fs(vp, "truncate") : 0);
}

/*
 * A new object in a protected directory should be protected too (macOS: it takes the flag of its
 * directory).  mac(9) gives no hook that sees the new vnode on every file system, so the policy cannot
 * mark it: it counts what an entitled program made and the installer runs "mkrootless -r / rootless.conf
 * <dir>" for the directories it changed (docs/development/SIP.md, "Updates").
 */
static void
note_unmarked(struct vnode *dvp, const char *what)
{
	char tmp[LABEL_LEN];

	if ((csr_config & CSR_ALLOW_UNRESTRICTED_FS) == 0 && restricted(dvp, tmp)) {
		atomic_add_long(&unmarked, 1);
		log(LOG_NOTICE, "rootless: %s in a protected directory by %s[%d]: no mark until mkrootless runs\n",
		    what, curproc->p_comm, curproc->p_pid);
	}
}

static int
r_create(struct ucred *cred, struct vnode *dvp, struct label *l, struct componentname *cnp,
    struct vattr *vap)
{
	int error = check_fs(dvp, "create");

	if (error == 0)
		note_unmarked(dvp, "create");
	return (error);
}

static int
r_unlink(struct ucred *cred, struct vnode *dvp, struct label *dl, struct vnode *vp,
    struct label *l, struct componentname *cnp)
{
	int error = check_fs(dvp, "unlink");

	return (error != 0 ? error : check_name(vp, "unlink"));
}

static int
r_rename_from(struct ucred *cred, struct vnode *dvp, struct label *dl, struct vnode *vp,
    struct label *l, struct componentname *cnp)
{
	int error = check_fs(dvp, "rename");

	return (error != 0 ? error : check_name(vp, "rename"));
}

static int
r_rename_to(struct ucred *cred, struct vnode *dvp, struct label *dl, struct vnode *vp,
    struct label *l, int samedir, struct componentname *cnp)
{
	int error = check_fs(dvp, "rename into");

	if (error == 0 && vp != NULL)
		error = check_name(vp, "rename over");
	if (error == 0)
		note_unmarked(dvp, "rename");
	return (error);
}

static int
r_link(struct ucred *cred, struct vnode *dvp, struct label *dl, struct vnode *vp,
    struct label *l, struct componentname *cnp)
{
	int error = check_fs(dvp, "link");

	return (error != 0 ? error : check_fs(vp, "link"));
}

static int
r_setflags(struct ucred *c, struct vnode *vp, struct label *l, u_long flags)
{
	return (check_fs(vp, "chflags"));
}

static int
r_setmode(struct ucred *c, struct vnode *vp, struct label *l, mode_t mode)
{
	return (check_fs(vp, "chmod"));
}

static int
r_setowner(struct ucred *c, struct vnode *vp, struct label *l, uid_t uid, gid_t gid)
{
	return (check_fs(vp, "chown"));
}

static int
r_setutimes(struct ucred *c, struct vnode *vp, struct label *l, struct timespec atime,
    struct timespec mtime)
{
	return (check_fs(vp, "utimes"));
}

static int
r_setacl(struct ucred *c, struct vnode *vp, struct label *l, acl_type_t type, struct acl *acl)
{
	return (check_fs(vp, "setacl"));
}

static int
r_deleteacl(struct ucred *c, struct vnode *vp, struct label *l, acl_type_t type)
{
	return (check_fs(vp, "deleteacl"));
}

/* the marks themselves can only be changed with protection off or by the installer */
static int
check_xattr(struct vnode *vp, int ns, const char *name)
{
	if (ns == EXTATTR_NAMESPACE_SYSTEM && name != NULL &&
	    strncmp(name, ROOTLESS_XATTR, sizeof(ROOTLESS_XATTR) - 1) == 0) {
		if ((csr_config & CSR_ALLOW_UNRESTRICTED_FS) != 0 ||
		    entitled(curproc, "com.apple.rootless.install"))
			return (0);
		return (refuse("change of a protection attribute"));
	}
	return (check_fs(vp, "change of an extended attribute"));
}

static int
r_setextattr(struct ucred *c, struct vnode *vp, struct label *l, int ns, const char *name)
{
	return (check_xattr(vp, ns, name));
}

static int
r_deleteextattr(struct ucred *c, struct vnode *vp, struct label *l, int ns, const char *name)
{
	return (check_xattr(vp, ns, name));
}

/* ---------------------------------------------------------------- kernel, processes */

/* a module is loaded only from a protected file (stand-in for the code signature) */
static int
r_kld_load(struct ucred *cred, struct vnode *vp, struct label *l)
{
	if ((csr_config & CSR_ALLOW_UNTRUSTED_KEXTS) != 0 || restricted(vp, NULL))
		return (0);
	return (refuse("load of an unprotected kernel module"));
}

static int
r_kenv_set(struct ucred *cred, char *name, char *value)
{
	if ((csr_config & CSR_ALLOW_UNRESTRICTED_NVRAM) == 0 &&
	    (strcmp(name, "csr-active-config") == 0 ||
	    strncmp(name, "security.mac.rootless.", 22) == 0 || strcmp(name, "pearos.recovery") == 0))
		return (refuse("change of a protected kernel environment variable"));
	return (0);
}

static int
r_kenv_unset(struct ucred *cred, char *name)
{
	return (r_kenv_set(cred, name, NULL));
}

/* kern.geom.debugflags=0x10 allows writing to the disk under a mounted volume */
static int
r_sysctl(struct ucred *cred, struct sysctl_oid *oidp, void *arg1, int arg2,
    struct sysctl_req *req)
{
	if (req->newptr != NULL && (csr_config & CSR_ALLOW_UNRESTRICTED_FS) == 0 &&
	    strcmp(oidp->oid_name, "debugflags") == 0)
		return (refuse("change of kern.geom.debugflags"));
	return (0);
}

static int
r_debug(struct ucred *cred, struct proc *p)
{
	struct rproc *r;
	bool protected;

	if ((csr_config & CSR_ALLOW_TASK_FOR_PID) != 0 || p == curproc)
		return (0);
	mtx_lock(&procs_mtx);
	r = rproc_find(p);
	protected = r != NULL && (r->restricted || r->ent[0] != '\0');
	mtx_unlock(&procs_mtx);
	return (protected ? refuse("debugging of a protected process") : 0);
}

/* a traced process must not become a protected one */
static int
r_exec(struct ucred *cred, struct vnode *vp, struct label *l, struct image_params *imgp,
    struct label *execlabel)
{
	if ((csr_config & CSR_ALLOW_TASK_FOR_PID) == 0 && (curproc->p_flag & P_TRACED) != 0 &&
	    restricted(vp, NULL))
		return (refuse("exec of a protected program under a debugger"));
	return (0);
}

/*
 * An entitled program is treated like a set-uid one (P_SUGID), so that rtld
 * ignores LD_PRELOAD and the like and the entitlement cannot be borrowed.
 */
static int
r_will_transition(struct ucred *old, struct vnode *vp, struct label *l, struct label *il,
    struct image_params *imgp, struct label *execlabel)
{
	char ent[ENT_LEN];

	return (mark_get(vp, ROOTLESS_XATTR_ENTITLEMENTS, ent, sizeof(ent)));
}

static void
r_transition(struct ucred *old, struct ucred *new, struct vnode *vp, struct label *l,
    struct label *il, struct image_params *imgp, struct label *execlabel)
{
}

static void
on_exec(void *arg __unused, struct proc *p, struct image_params *imgp)
{
	struct rproc *n;
	bool locked;

	n = malloc(sizeof(*n), M_ROOTLESS, M_WAITOK | M_ZERO);
	locked = VOP_ISLOCKED(imgp->vp) != 0;
	if (!locked)
		vn_lock(imgp->vp, LK_SHARED | LK_RETRY);
	n->restricted = restricted(imgp->vp, NULL);
	/* an entitlement counts only on an executable that cannot itself be changed */
	if (n->restricted && (p->p_flag & P_TRACED) == 0)
		(void)mark_get(imgp->vp, ROOTLESS_XATTR_ENTITLEMENTS, n->ent, sizeof(n->ent));
	if (!locked)
		VOP_UNLOCK(imgp->vp);
	if (!n->restricted) {
		free(n, M_ROOTLESS);
		n = NULL;
	}
	rproc_set(p, n);
}

static void
on_fork(void *arg __unused, struct proc *p1, struct proc *p2, int flags __unused)
{
	struct rproc *n, *r;

	n = malloc(sizeof(*n), M_ROOTLESS, M_WAITOK | M_ZERO);
	mtx_lock(&procs_mtx);
	r = rproc_find(p1);
	if (r != NULL) {
		n->restricted = r->restricted;
		memcpy(n->ent, r->ent, sizeof(n->ent));
	}
	mtx_unlock(&procs_mtx);
	if (r == NULL) {
		free(n, M_ROOTLESS);
		n = NULL;
	}
	rproc_set(p2, n);
}

static void
on_exit_proc(void *arg __unused, struct proc *p)
{
	rproc_set(p, NULL);
}

/* ---------------------------------------------------------------- mounts */

/*
 * mac(9) has no mount hook, so a mount that covers a protected directory is
 * taken away again right after it was made.
 */
struct mtask {
	struct task	 task;
	struct mount	*mp;
};
static u_int mtasks;

static void
undo_mount(void *arg, int pending __unused)
{
	struct mtask *m = arg;
	struct vnode *vp;
	bool protected = false;

	vp = m->mp->mnt_vnodecovered;
	if (vp != NULL && vn_lock(vp, LK_SHARED) == 0) {
		protected = restricted(vp, NULL);
		VOP_UNLOCK(vp);
	}
	if (protected) {
		atomic_add_long(&denials, 1);
		log(LOG_NOTICE, "rootless: unmount %s: it covers a protected directory\n",
		    m->mp->mnt_stat.f_mntonname);
		(void)dounmount(m->mp, MNT_FORCE, curthread);	/* takes our reference */
	} else
		vfs_rel(m->mp);
	free(m, M_ROOTLESS);
	atomic_subtract_int(&mtasks, 1);
}

static void
on_mounted(void *arg __unused, struct mount *mp, struct vnode *newdp __unused,
    struct thread *td)
{
	struct mtask *m;

	if ((csr_config & CSR_ALLOW_UNRESTRICTED_FS) != 0 ||
	    entitled(td->td_proc, "com.apple.rootless.install"))
		return;
	m = malloc(sizeof(*m), M_ROOTLESS, M_WAITOK | M_ZERO);
	m->mp = mp;
	vfs_ref(mp);
	atomic_add_int(&mtasks, 1);
	TASK_INIT(&m->task, 0, undo_mount, m);
	taskqueue_enqueue(taskqueue_thread, &m->task);
}

/* ---------------------------------------------------------------- policy */

static void
r_init(struct mac_policy_conf *mpc)
{
	u_int i, v;

	v = 0;
	if (getenv_uint("csr-active-config", &v))
		csr_config = v & CSR_VALID_FLAGS;
	TUNABLE_INT_FETCH("security.mac.rootless.unloadable", &unloadable);
	TUNABLE_STR_FETCH("security.mac.rootless.devices", devices, sizeof(devices));
	if (unloadable)
		mpc->mpc_loadtime_flags |= MPC_LOADTIME_FLAG_UNLOADOK;
	else
		mpc->mpc_loadtime_flags &= ~MPC_LOADTIME_FLAG_UNLOADOK;

	mtx_init(&procs_mtx, "rootless procs", NULL, MTX_DEF);
	for (i = 0; i < NBUCKET; i++)
		LIST_INIT(&procs[i]);
	tag_exec = EVENTHANDLER_REGISTER(process_exec, on_exec, NULL, EVENTHANDLER_PRI_ANY);
	tag_fork = EVENTHANDLER_REGISTER(process_fork, on_fork, NULL, EVENTHANDLER_PRI_ANY);
	tag_exit = EVENTHANDLER_REGISTER(process_exit, on_exit_proc, NULL, EVENTHANDLER_PRI_ANY);
	tag_mounted = EVENTHANDLER_REGISTER(vfs_mounted, on_mounted, NULL, EVENTHANDLER_PRI_ANY);
	printf("rootless: System Integrity Protection, csr-active-config %#x\n", csr_config);
}

static void
r_destroy(struct mac_policy_conf *mpc)
{
	struct rproc *r;
	u_int i;

	EVENTHANDLER_DEREGISTER(process_exec, tag_exec);
	EVENTHANDLER_DEREGISTER(process_fork, tag_fork);
	EVENTHANDLER_DEREGISTER(process_exit, tag_exit);
	EVENTHANDLER_DEREGISTER(vfs_mounted, tag_mounted);
	while (atomic_load_int(&mtasks) != 0)
		pause("rootls", hz / 10);
	for (i = 0; i < NBUCKET; i++)
		while ((r = LIST_FIRST(&procs[i])) != NULL) {
			LIST_REMOVE(r, link);
			free(r, M_ROOTLESS);
		}
	mtx_destroy(&procs_mtx);
}

static struct mac_policy_ops rootless_ops = {
	.mpo_init = r_init,
	.mpo_destroy = r_destroy,
	.mpo_kenv_check_set = r_kenv_set,
	.mpo_kenv_check_unset = r_kenv_unset,
	.mpo_kld_check_load = r_kld_load,
	.mpo_proc_check_debug = r_debug,
	.mpo_system_check_sysctl = r_sysctl,
	.mpo_vnode_check_create = r_create,
	.mpo_vnode_check_deleteacl = r_deleteacl,
	.mpo_vnode_check_deleteextattr = r_deleteextattr,
	.mpo_vnode_check_exec = r_exec,
	.mpo_vnode_check_link = r_link,
	.mpo_vnode_check_open = r_open,
	.mpo_vnode_check_rename_from = r_rename_from,
	.mpo_vnode_check_rename_to = r_rename_to,
	.mpo_vnode_check_setacl = r_setacl,
	.mpo_vnode_check_setextattr = r_setextattr,
	.mpo_vnode_check_setflags = r_setflags,
	.mpo_vnode_check_setmode = r_setmode,
	.mpo_vnode_check_setowner = r_setowner,
	.mpo_vnode_check_setutimes = r_setutimes,
	.mpo_vnode_check_unlink = r_unlink,
	.mpo_vnode_check_write = r_write,
	.mpo_vnode_execve_transition = r_transition,
	.mpo_vnode_execve_will_transition = r_will_transition,
};

MAC_POLICY_SET(&rootless_ops, mac_rootless, "pearOS System Integrity Protection", 0, NULL);
