/*
 * System Integrity Protection as seen by Mac programs (docs/development/SIP.md).
 *
 * The marks live in the "system" extended attribute namespace (written by
 * rootless/mac_rootless.ko's mkrootless).  A Mac shows them as file flags
 * (SF_RESTRICTED in st_flags, "ls -O" says "restricted") and as the attribute
 * com.apple.rootless (readable by everybody, changeable only through the
 * policy).  Nothing here refuses anything: that is the policy's job.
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
#include <sys/kernel.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/vnode.h>

#include "darwinator.h"

#define	RL_PREFIX	"com.apple.rootless"
#define	RL_SUNLNK	"com.apple.rootless.sunlnk"
#define	RL_ENT		"com.apple.rootless.entitlements"

/* is the policy loaded: asked once it is there, at most every 5 seconds before */
static bool
rl_active(struct thread *td)
{
	static volatile int on;
	static volatile time_t last;
	u_int v;
	size_t len = sizeof(v);

	if (on != 0)
		return (true);
	if (last != 0 && time_uptime - last < 5)
		return (false);
	last = time_uptime;
	if (kernel_sysctlbyname(td, "security.mac.rootless.active_config", &v, &len, NULL, 0, NULL, 0) != 0)
		return (false);
	on = 1;
	return (true);
}

/* the vnode of a path (as stat would find it) or of a descriptor, locked shared; NULL if not there */
static struct vnode *
rl_vnode(struct thread *td, int fd, int dfd, const char *path, enum uio_seg seg, bool nofollow, struct file **fpp)
{
	struct nameidata nd;

	*fpp = NULL;
	if (path == NULL) {
		if (getvnode(td, fd, &cap_fstat_rights, fpp) != 0)
			return (NULL);
		if (vn_lock((*fpp)->f_vnode, LK_SHARED) != 0) {
			fdrop(*fpp, td);
			*fpp = NULL;
			return (NULL);
		}
		return ((*fpp)->f_vnode);
	}
	NDINIT_ATRIGHTS(&nd, LOOKUP, (nofollow ? NOFOLLOW : FOLLOW) | LOCKSHARED | LOCKLEAF, seg, path, dfd,
	    &cap_fstat_rights);
	if (namei(&nd) != 0)
		return (NULL);
	NDFREE_PNBUF(&nd);
	return (nd.ni_vp);
}

static void
rl_release(struct thread *td, struct vnode *vp, struct file *fp)
{
	if (fp != NULL) {
		VOP_UNLOCK(vp);
		fdrop(fp, td);
	} else
		vput(vp);
}

/* the kernel reads the attribute (no credential: everybody may see a mark) */
static int
rl_get(struct vnode *vp, const char *name, char *buf, int *len)
{
	if (vp->v_type == VCHR || vp->v_type == VBLK)
		return (ENOATTR);
	return (vn_extattr_get(vp, IO_NODELOCKED, EXTATTR_NAMESPACE_SYSTEM, name, len, buf, curthread));
}

/* The entries of "/" a Mac marks UF_HIDDEN (measured with ls -lAO / on macOS 26.7: .vol bin cores dev etc home opt private sbin tmp usr var Volumes).  The ISO's root is read only
 * (cd9660 keeps no BSD flags) and /dev is devfs, so the flag is answered here; DesktopServicesPriv makes no node for a hidden /dev (+[FINode fiNodeFromURL:/dev] is nil on a Mac;
 * the open panel's view service died in TNode::GetPermissions on the node pearOS made for it).  Only for a path given by name (stat, lstat, getattrlist). */
static uint32_t
rl_hidden(const char *path, enum uio_seg seg)
{
	static const char *const names[] = { ".vol", "bin", "cores", "dev", "etc", "home", "opt", "private", "sbin", "tmp", "usr", "var", "Volumes" };
	char kp[PATH_MAX];
	size_t l;
	u_int i;

	if (path == NULL)
		return (0);
	if (seg == UIO_USERSPACE) {
		if (copyinstr(path, kp, sizeof(kp), NULL) != 0)
			return (0);
	} else
		strlcpy(kp, path, sizeof(kp));
	l = strlen(kp);
	while (l > 1 && kp[l - 1] == '/')
		kp[--l] = '\0';
	if (kp[0] != '/')
		return (0);
	for (l = 0; kp[l] == '/'; l++)		/* "//dev" (CFURL asks that) is "/dev" */
		;
	for (i = 0; i < nitems(names); i++)
		if (strcmp(kp + l, names[i]) == 0)
			return (UF_HIDDEN);
	return (0);
}

/* SF_RESTRICTED / SF_NOUNLINK of an object, 0 when the policy is not loaded */
uint32_t
darwin_rootless_flags(struct thread *td, int fd, int dfd, const char *path, enum uio_seg seg, bool nofollow)
{
	struct vnode *vp;
	struct file *fp;
	char buf[2];
	int len;
	uint32_t flags = 0;

	flags |= rl_hidden(path, seg);
	if (!rl_active(td))
		return (flags);
	if ((vp = rl_vnode(td, fd, dfd, path, seg, nofollow, &fp)) == NULL)
		return (0);
	len = sizeof(buf);
	if (rl_get(vp, RL_PREFIX, buf, &len) == 0)
		flags |= DARWIN_SF_RESTRICTED;
	len = sizeof(buf);
	if (rl_get(vp, RL_SUNLNK, buf, &len) == 0)
		flags |= SF_NOUNLINK;
	rl_release(td, vp, fp);
	return (flags);
}

/* does Darwin's attribute name belong to the protection (read from the system namespace, set through the policy) */
bool
darwin_rootless_name(const char *name)
{
	size_t n = sizeof(RL_PREFIX) - 1;

	return (strncmp(name, RL_PREFIX, n) == 0 && (name[n] == '\0' || name[n] == '.'));
}

/* getxattr of such an attribute: size in td_retval, the value copied out when ubuf is not NULL */
int
darwin_rootless_getxattr(struct thread *td, int fd, int dfd, const char *path, bool nofollow, const char *name,
    void *ubuf, size_t usize)
{
	char buf[256];
	struct vnode *vp;
	struct file *fp;
	int len = sizeof(buf), error;

	if ((vp = rl_vnode(td, fd, dfd, path, UIO_USERSPACE, nofollow, &fp)) == NULL)
		return (ENOATTR);
	error = rl_get(vp, name, buf, &len);
	rl_release(td, vp, fp);
	if (error != 0)
		return (ENOATTR);
	if (ubuf != NULL) {
		if (usize < (size_t)len)
			return (ERANGE);
		if ((error = copyout(buf, ubuf, len)) != 0)
			return (error);
	}
	td->td_retval[0] = len;
	return (0);
}

/* listxattr: add the names of the marks to a FreeBSD style list (length byte, name); returns the new length */
size_t
darwin_rootless_listxattr(struct thread *td, int fd, int dfd, const char *path, bool nofollow, char *kbuf, size_t klen,
    size_t kmax)
{
	static const char *const names[] = { RL_PREFIX, RL_SUNLNK, RL_ENT };
	char buf[8];
	struct vnode *vp;
	struct file *fp;
	int i, len;

	if (!rl_active(td) || (vp = rl_vnode(td, fd, dfd, path, UIO_USERSPACE, nofollow, &fp)) == NULL)
		return (klen);
	for (i = 0; i < 3; i++) {
		size_t n = strlen(names[i]);

		len = sizeof(buf);
		if (rl_get(vp, names[i], buf, &len) != 0 || klen + 1 + n > kmax)
			continue;
		kbuf[klen] = (char)n;
		memcpy(kbuf + klen + 1, names[i], n);
		klen += n + 1;
	}
	rl_release(td, vp, fp);
	return (klen);
}

/*
 * dyld's question to AMFI (amfi_check_dyld_policy_self): may this process take DYLD_* variables, @-paths and so on.
 * With System Integrity Protection on, a restricted process (its executable carries the mark, or it is set-uid/set-gid)
 * gets what Apple gives a platform binary: @-paths only; DYLD_INSERT_LIBRARIES, the path variables, the custom shared
 * cache, fallback paths, print variables and interposing are ignored.  Without the policy (csrutil disable) nothing is
 * restricted by us.  Returns true when the process is restricted.
 */
bool
darwin_rootless_dyld_restricted(struct thread *td)
{
	struct proc *p = td->td_proc;
	struct vnode *vp;
	char buf[2];
	int len;
	bool restricted;

	if (!rl_active(td))
		return (false);
	if ((p->p_flag & P_SUGID) != 0)
		return (true);
	PROC_LOCK(p);
	vp = p->p_textvp;
	if (vp != NULL)
		vrefact(vp);
	PROC_UNLOCK(p);
	if (vp == NULL)
		return (false);
	if (vn_lock(vp, LK_SHARED) != 0) {
		vrele(vp);
		return (false);
	}
	len = sizeof(buf);
	restricted = (rl_get(vp, RL_PREFIX, buf, &len) == 0);
	vput(vp);
	return (restricted);
}
