/*
 * pearOS: Darwin's access control lists (the kauth_filesec of the *_extended system calls, chmod +a and ls -le).
 *
 * The list of a file is kept as macOS keeps it on file systems without a native place for it: the whole struct kauth_filesec in the extended
 * attribute com.apple.system.Security, here in FreeBSD's "system" namespace, so neither side lists it and only the kernel writes it.
 * The layout and the meaning of the arguments are XNU's (bsd/sys/kauth.h, kauth_copyinfilesec and fstatat_internal).
 *
 * Kept and reported only: the entries are not consulted when a file is opened, removed or executed.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/capsicum.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/mount.h>

#include "darwinator_acl.h"

#define	ACL_XATTR		"com.apple.system.Security"
#define	FILESEC_MAGIC		0x012cc16d
#define	FILESEC_HDR		44		/* magic, owner guid, group guid, entry count, flags */
#define	FILESEC_ACE		24		/* guid, flags, rights */
#define	FILESEC_NOACL		0xffffffffU
#define	FILESEC_MAX_ENTRIES	128
#define	FILESEC_MAX		(FILESEC_HDR + FILESEC_MAX_ENTRIES * FILESEC_ACE)
#define	XSEC_REMOVE		((uintptr_t)1)	/* _FILESEC_REMOVE_ACL */

/* the vnode of a path or of a descriptor, referenced and unlocked */
static int
acl_vnode(struct thread *td, const char *upath, int fd, bool follow, struct vnode **vpp)
{
	struct nameidata nd;
	struct file *fp;
	int error;

	if (upath != NULL) {
		NDINIT(&nd, LOOKUP, follow ? FOLLOW : NOFOLLOW, UIO_USERSPACE, upath);
		if ((error = namei(&nd)) != 0)
			return (error);
		NDFREE_PNBUF(&nd);
		*vpp = nd.ni_vp;
		return (0);
	}
	if ((error = getvnode(td, fd, &cap_no_rights, &fp)) != 0)
		return (error);
	*vpp = fp->f_vnode;
	vref(*vpp);
	fdrop(fp, td);
	return (0);
}

static int
acl_store(struct thread *td, struct vnode *vp, void *buf, size_t len)
{
	struct mount *mp = NULL;
	struct iovec iov;
	struct uio uio;
	int error;

	if ((error = vn_start_write(vp, &mp, V_WAIT | V_PCATCH)) != 0)
		return (error);
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	/* changing the list is for the owner and root, as chmod is */
	error = VOP_ACCESS(vp, VADMIN, td->td_ucred, td);
	if (error == 0 && buf == NULL) {
		error = VOP_DELETEEXTATTR(vp, EXTATTR_NAMESPACE_SYSTEM, ACL_XATTR, NOCRED, td);
		if (error == EOPNOTSUPP)
			error = VOP_SETEXTATTR(vp, EXTATTR_NAMESPACE_SYSTEM, ACL_XATTR, NULL, NOCRED, td);
		if (error == ENOATTR)
			error = 0;
	} else if (error == 0) {
		iov.iov_base = buf;
		iov.iov_len = len;
		uio = (struct uio){ .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = len, .uio_segflg = UIO_SYSSPACE,
		    .uio_rw = UIO_WRITE, .uio_td = td };
		error = VOP_SETEXTATTR(vp, EXTATTR_NAMESPACE_SYSTEM, ACL_XATTR, &uio, NOCRED, td);
	}
	VOP_UNLOCK(vp);
	vn_finished_write(mp);
	return (error);
}

/* xsecurity of chmod_extended and friends: 0 leaves the list, 1 removes it, else a struct kauth_filesec of the caller */
int
darwin_acl_set(struct thread *td, const char *upath, int fd, bool follow, const void *xsec)
{
	struct vnode *vp;
	uint8_t *buf = NULL;
	uint32_t magic, count;
	size_t len = 0;
	int error;

	if (xsec == NULL)
		return (0);
	if ((uintptr_t)xsec != XSEC_REMOVE) {
		buf = malloc(FILESEC_MAX, M_TEMP, M_WAITOK);
		if ((error = copyin(xsec, buf, FILESEC_HDR)) != 0)
			goto out;
		memcpy(&magic, buf, 4);
		memcpy(&count, buf + 36, 4);
		if (magic != FILESEC_MAGIC || (count != FILESEC_NOACL && count > FILESEC_MAX_ENTRIES)) {
			error = EINVAL;
			goto out;
		}
		if (count == FILESEC_NOACL) {	/* no list: the same as removing it */
			free(buf, M_TEMP);
			buf = NULL;
		} else {
			len = FILESEC_HDR + count * FILESEC_ACE;
			if (count > 0 && (error = copyin((const char *)xsec + FILESEC_HDR, buf + FILESEC_HDR, len - FILESEC_HDR)) != 0)
				goto out;
		}
	}
	if ((error = acl_vnode(td, upath, fd, follow, &vp)) == 0) {
		error = acl_store(td, vp, buf, len);
		vrele(vp);
	}
out:
	free(buf, M_TEMP);
	return (error);
}

/* the answer of the *_extended stat calls: the size of the stored list, and the list itself when the caller's buffer holds it; 0 when there is none */
int
darwin_acl_get(struct thread *td, const char *upath, int fd, bool follow, void *ubuf, size_t *usize)
{
	struct vnode *vp;
	struct iovec iov;
	struct uio uio;
	uint8_t *buf;
	size_t len = 0, room = 0;
	int error;

	if (usize == NULL)
		return (0);
	if (acl_vnode(td, upath, fd, follow, &vp) != 0)	/* a socket, a pipe: no list */
		return (copyout(&len, usize, sizeof(len)));
	buf = malloc(FILESEC_MAX, M_TEMP, M_WAITOK);
	iov.iov_base = buf;
	iov.iov_len = FILESEC_MAX;
	uio = (struct uio){ .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = FILESEC_MAX, .uio_segflg = UIO_SYSSPACE,
	    .uio_rw = UIO_READ, .uio_td = td };
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETEXTATTR(vp, EXTATTR_NAMESPACE_SYSTEM, ACL_XATTR, &uio, NULL, NOCRED, td);
	VOP_UNLOCK(vp);
	vrele(vp);
	if (error == 0)
		len = FILESEC_MAX - uio.uio_resid;
	if (len < FILESEC_HDR)
		len = 0;
	error = 0;
	if (len != 0 && ubuf != NULL)
		error = copyin(usize, &room, sizeof(room));
	if (error == 0)
		error = copyout(&len, usize, sizeof(len));
	if (error == 0 && len != 0 && ubuf != NULL && room >= len)
		error = copyout(buf, ubuf, len);
	free(buf, M_TEMP);
	return (error);
}
