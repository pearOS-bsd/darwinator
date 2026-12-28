/*
 * pearOS: Darwin's access control lists (the kauth_filesec of the *_extended system calls, chmod +a and ls -le).
 *
 * The list of a file is kept as macOS keeps it on file systems without a native place for it: the whole struct kauth_filesec in the extended
 * attribute com.apple.system.Security, here in FreeBSD's "system" namespace, so neither side lists it and only the kernel writes it.
 * The layout and the meaning of the arguments are XNU's (bsd/sys/kauth.h, kauth_copyinfilesec and fstatat_internal).
 *
 * Enforced by a MAC policy, with the order of evaluation of XNU (kauth_acl_evaluate and vnode_authorize_delete, bsd/kern/kern_authorization.c and
 * bsd/vfs/vfs_subr.c): the entries are read in order, a permit takes its rights out of the request, a deny that names a requested right fails it, and root is
 * not held by them.  Only the refusals are enforced: a permit does not give what the mode bits refuse (FreeBSD's MAC framework can only restrict), and
 * entries are not inherited by new files.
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
#include <sys/endian.h>
#include <sys/module.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/mount.h>

#include <security/mac/mac_policy.h>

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

/* ---- enforcement ---- */

/* the rights of an entry (KAUTH_VNODE_*) */
#define	R_READ_DATA		(1U << 1)	/* list a directory */
#define	R_WRITE_DATA		(1U << 2)	/* add a file to a directory */
#define	R_EXECUTE		(1U << 3)	/* search a directory */
#define	R_DELETE		(1U << 4)
#define	R_APPEND_DATA		(1U << 5)	/* add a subdirectory */
#define	R_DELETE_CHILD		(1U << 6)
#define	R_WRITE_ATTRIBUTES	(1U << 8)
#define	R_READ_EXTATTRIBUTES	(1U << 9)
#define	R_WRITE_EXTATTRIBUTES	(1U << 10)
#define	R_WRITE_SECURITY	(1U << 12)
#define	R_TAKE_OWNERSHIP	(1U << 13)
#define	R_GENERIC_ALL		(1U << 21)
#define	R_GENERIC_EXECUTE	(1U << 22)
#define	R_GENERIC_WRITE		(1U << 23)
#define	R_GENERIC_READ		(1U << 24)
#define	R_ALL_READ		(R_READ_DATA | (1U << 7) | R_READ_EXTATTRIBUTES | (1U << 11))
#define	R_ALL_WRITE		(R_WRITE_DATA | R_APPEND_DATA | R_DELETE | R_DELETE_CHILD | R_WRITE_ATTRIBUTES | R_WRITE_EXTATTRIBUTES | R_WRITE_SECURITY)

#define	ACE_KINDMASK		0xf
#define	ACE_PERMIT		1
#define	ACE_DENY		2
#define	ACE_ONLY_INHERIT	(1U << 8)

#define	ACL_DEFER		0
#define	ACL_ALLOWED		1
#define	ACL_DENIED		2

/*
 * The GUIDs: opendirectoryd of pearOS gives a user FFFFEEEE-DDDD-CCCC-BBBB-AAAA<uid> and a group ABCDEFAB-CDEF-ABCD-EFAB-CDEF<gid> (the form macOS gives to its own
 * accounts); XNU's well-known ones have the group form: 12 everybody, 16 the group of the file, 10 its owner, 0xfffffffe nobody.
 */
static const uint8_t user_guid[12] = { 0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa };
static const uint8_t group_guid[12] = { 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef };

static bool
acl_applies(struct ucred *cred, const uint8_t *guid, uid_t owner, gid_t group)
{
	uint32_t id = be32dec(guid + 12);

	if (memcmp(guid, user_guid, 12) == 0)
		return (cred->cr_uid == (uid_t)id);
	if (memcmp(guid, group_guid, 12) != 0)
		return (false);
	switch (id) {
	case 12:
		return (true);
	case 10:
		return (cred->cr_uid == owner);
	case 16:
		return (groupmember(group, cred) != 0);
	case 0xfffffffe:
		return (false);
	}
	return (groupmember((gid_t)id, cred) != 0);
}

/* what the list of the locked vnode says about the rights `requested`: ACL_DENIED, ACL_ALLOWED (a permit covers all of them) or ACL_DEFER (no list, or no word) */
static int
acl_eval(struct ucred *cred, struct vnode *vp, uint32_t requested)
{
	uint8_t small[FILESEC_HDR + 8 * FILESEC_ACE], *buf = small;
	struct vattr va;
	struct iovec iov;
	struct uio uio;
	uint32_t count, flags, rights, residual = requested;
	size_t size = sizeof(small), len;
	int error, i, result = ACL_DEFER;
	bool have_va = false;

	if (cred->cr_uid == 0 || requested == 0)
		return (ACL_DEFER);
	for (;;) {
		iov.iov_base = buf;
		iov.iov_len = size;
		uio = (struct uio){ .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = size, .uio_segflg = UIO_SYSSPACE,
		    .uio_rw = UIO_READ, .uio_td = curthread };
		error = VOP_GETEXTATTR(vp, EXTATTR_NAMESPACE_SYSTEM, ACL_XATTR, &uio, NULL, NOCRED, curthread);
		len = error == 0 ? size - uio.uio_resid : 0;
		if (len < FILESEC_HDR)
			goto out;
		memcpy(&count, buf + 36, 4);
		if (count == FILESEC_NOACL || count > FILESEC_MAX_ENTRIES)
			goto out;
		if (len >= FILESEC_HDR + count * FILESEC_ACE)
			break;
		if (buf != small)
			goto out;
		size = FILESEC_MAX;
		buf = malloc(size, M_TEMP, M_WAITOK);
	}
	for (i = 0; i < count; i++) {
		const uint8_t *ace = buf + FILESEC_HDR + i * FILESEC_ACE;

		memcpy(&flags, ace + 16, 4);
		memcpy(&rights, ace + 20, 4);
		if (flags & ACE_ONLY_INHERIT)
			continue;
		if (rights & R_GENERIC_ALL)
			rights |= R_ALL_READ | R_ALL_WRITE | R_EXECUTE;
		if (rights & R_GENERIC_READ)
			rights |= R_ALL_READ;
		if (rights & R_GENERIC_WRITE)
			rights |= R_ALL_WRITE;
		if (rights & R_GENERIC_EXECUTE)
			rights |= R_EXECUTE;
		if ((flags & ACE_KINDMASK) == ACE_PERMIT) {
			if ((residual & rights) == 0)
				continue;
		} else if ((flags & ACE_KINDMASK) != ACE_DENY || (requested & rights) == 0)
			continue;
		if (!have_va) {
			if (VOP_GETATTR(vp, &va, cred) != 0)
				break;
			have_va = true;
		}
		if (!acl_applies(cred, ace, va.va_uid, va.va_gid))
			continue;
		if ((flags & ACE_KINDMASK) == ACE_DENY) {
			result = ACL_DENIED;
			break;
		}
		residual &= ~rights;
		if (residual == 0) {
			result = ACL_ALLOWED;
			break;
		}
	}
out:
	if (buf != small)
		free(buf, M_TEMP);
	return (result);
}

static int
acl_need(struct ucred *cred, struct vnode *vp, uint32_t requested)
{
	return (acl_eval(cred, vp, requested) == ACL_DENIED ? EACCES : 0);
}

/* the same for an operation that the owner may always do (chmod, chown, and chflags:
 * observed on macOS 26.7.2, where a deny writeattr stops the owner's touch -t but not their chflags) */
static int
acl_need_unless_owner(struct ucred *cred, struct vnode *vp, uint32_t requested)
{
	struct vattr va;

	if (acl_need(cred, vp, requested) == 0)
		return (0);
	return (VOP_GETATTR(vp, &va, cred) == 0 && va.va_uid == cred->cr_uid ? 0 : EACCES);
}

/* XNU's vnode_authorize_delete: the file's own list speaks first, then the delete_child of the directory's */
static int
acl_need_delete(struct ucred *cred, struct vnode *dvp, struct vnode *vp)
{
	switch (acl_eval(cred, vp, R_DELETE)) {
	case ACL_DENIED:
		return (EACCES);
	case ACL_ALLOWED:
		return (0);
	}
	return (acl_need(cred, dvp, R_DELETE_CHILD));
}

static uint32_t
acl_rights_of(accmode_t accmode)
{
	uint32_t r = 0;

	if (accmode & VREAD)
		r |= R_READ_DATA;
	if (accmode & VWRITE)
		r |= (accmode & VAPPEND) ? R_APPEND_DATA : R_WRITE_DATA;
	if (accmode & VEXEC)
		r |= R_EXECUTE;
	return (r);
}

static int
acl_check_open(struct ucred *cred, struct vnode *vp, struct label *label __unused, accmode_t accmode)
{
	return (acl_need(cred, vp, acl_rights_of(accmode)));
}

static int
acl_check_lookup(struct ucred *cred, struct vnode *dvp, struct label *label __unused, struct componentname *cnp __unused)
{
	return (acl_need(cred, dvp, R_EXECUTE));
}

static int
acl_check_readdir(struct ucred *cred, struct vnode *dvp, struct label *label __unused)
{
	return (acl_need(cred, dvp, R_READ_DATA));
}

static int
acl_check_exec(struct ucred *cred, struct vnode *vp, struct label *label __unused, struct image_params *imgp __unused, struct label *execlabel __unused)
{
	return (acl_need(cred, vp, R_EXECUTE));
}

static int
acl_check_create(struct ucred *cred, struct vnode *dvp, struct label *label __unused, struct componentname *cnp __unused, struct vattr *vap)
{
	return (acl_need(cred, dvp, vap->va_type == VDIR ? R_APPEND_DATA : R_WRITE_DATA));
}

static int
acl_check_unlink(struct ucred *cred, struct vnode *dvp, struct label *dlabel __unused, struct vnode *vp, struct label *label __unused,
    struct componentname *cnp __unused)
{
	return (acl_need_delete(cred, dvp, vp));
}

static int
acl_check_rename_from(struct ucred *cred, struct vnode *dvp, struct label *dlabel __unused, struct vnode *vp, struct label *label __unused,
    struct componentname *cnp __unused)
{
	return (acl_need_delete(cred, dvp, vp));
}

static int
acl_check_rename_to(struct ucred *cred, struct vnode *dvp, struct label *dlabel __unused, struct vnode *vp, struct label *label __unused,
    int samedir, struct componentname *cnp __unused)
{
	int error;

	if (vp != NULL && (error = acl_need_delete(cred, dvp, vp)) != 0)
		return (error);
	/* the type of what moves in is not told here: a directory is asked for add_file too */
	return (samedir ? 0 : acl_need(cred, dvp, R_WRITE_DATA));
}

static int
acl_check_link(struct ucred *cred, struct vnode *dvp, struct label *dlabel __unused, struct vnode *vp __unused, struct label *label __unused,
    struct componentname *cnp __unused)
{
	return (acl_need(cred, dvp, R_WRITE_DATA));
}

static int
acl_check_setmode(struct ucred *cred, struct vnode *vp, struct label *label __unused, mode_t mode __unused)
{
	return (acl_need_unless_owner(cred, vp, R_WRITE_SECURITY));
}

static int
acl_check_setowner(struct ucred *cred, struct vnode *vp, struct label *label __unused, uid_t uid __unused, gid_t gid __unused)
{
	return (acl_need_unless_owner(cred, vp, R_TAKE_OWNERSHIP));
}

static int
acl_check_setflags(struct ucred *cred, struct vnode *vp, struct label *label __unused, u_long flags __unused)
{
	return (acl_need_unless_owner(cred, vp, R_WRITE_ATTRIBUTES));
}

static int
acl_check_setutimes(struct ucred *cred, struct vnode *vp, struct label *label __unused, struct timespec atime __unused, struct timespec mtime __unused)
{
	return (acl_need(cred, vp, R_WRITE_ATTRIBUTES));
}

static int
acl_check_getextattr(struct ucred *cred, struct vnode *vp, struct label *label __unused, int attrnamespace, const char *name __unused)
{
	return (attrnamespace == EXTATTR_NAMESPACE_USER ? acl_need(cred, vp, R_READ_EXTATTRIBUTES) : 0);
}

static int
acl_check_listextattr(struct ucred *cred, struct vnode *vp, struct label *label __unused, int attrnamespace)
{
	return (attrnamespace == EXTATTR_NAMESPACE_USER ? acl_need(cred, vp, R_READ_EXTATTRIBUTES) : 0);
}

static int
acl_check_setextattr(struct ucred *cred, struct vnode *vp, struct label *label __unused, int attrnamespace, const char *name __unused)
{
	return (attrnamespace == EXTATTR_NAMESPACE_USER ? acl_need(cred, vp, R_WRITE_EXTATTRIBUTES) : 0);
}

static struct mac_policy_ops acl_mac_ops = {
	.mpo_vnode_check_open = acl_check_open,
	.mpo_vnode_check_access = acl_check_open,
	.mpo_vnode_check_lookup = acl_check_lookup,
	.mpo_vnode_check_readdir = acl_check_readdir,
	.mpo_vnode_check_exec = acl_check_exec,
	.mpo_vnode_check_create = acl_check_create,
	.mpo_vnode_check_unlink = acl_check_unlink,
	.mpo_vnode_check_rename_from = acl_check_rename_from,
	.mpo_vnode_check_rename_to = acl_check_rename_to,
	.mpo_vnode_check_link = acl_check_link,
	.mpo_vnode_check_setmode = acl_check_setmode,
	.mpo_vnode_check_setowner = acl_check_setowner,
	.mpo_vnode_check_setflags = acl_check_setflags,
	.mpo_vnode_check_setutimes = acl_check_setutimes,
	.mpo_vnode_check_getextattr = acl_check_getextattr,
	.mpo_vnode_check_listextattr = acl_check_listextattr,
	.mpo_vnode_check_setextattr = acl_check_setextattr,
	.mpo_vnode_check_deleteextattr = acl_check_setextattr,
};

MAC_POLICY_SET(&acl_mac_ops, mac_darwinator_acl, "pearOS Darwin access control lists", MPC_LOADTIME_FLAG_UNLOADOK, NULL);
