/*
 * The file calls of APFS: renameatx_np (RENAME_SWAP, RENAME_EXCL), clonefileat, fclonefileat, copyfile, exchangedata, searchfs, fs_snapshot,
 * openbyid_np and freadlink.  The order of the checks and the errors are XNU's (bsd/vfs/vfs_syscalls.c, xnu-12377) and what macOS 26.7.2 answers
 * (tests/c/apfscalls.c runs on both).  What a file system cannot do answers ENOTSUP, as an HFS+ volume does on a Mac:
 *   rename with a flag	atomic in tmpfs, UFS and ZFS of the PEAROS kernel (AT_RENAME_NOREPLACE / AT_RENAME_EXCHANGE, base/patches)
 *   clonefile		ZFS only (block cloning through copy_file_range), of regular files and symbolic links
 *   snapshots, searchfs, exchangedata (APFS has none either), copyfile (APFS has none either): ENOTSUP
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/errno.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/libkern.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "darwinator_acl.h"

#define	DARWIN_AT_FDCWD			(-2)

#define	DARWIN_RENAME_SECLUDE		0x01
#define	DARWIN_RENAME_SWAP		0x02
#define	DARWIN_RENAME_EXCL		0x04
#define	DARWIN_RENAME_NOFOLLOW_ANY	0x10
#define	DARWIN_RENAME_RESOLVE_BENEATH	0x20

#define	DARWIN_CLONE_NOFOLLOW		0x01
#define	DARWIN_CLONE_NOOWNERCOPY	0x02
#define	DARWIN_CLONE_ACL		0x04
#define	DARWIN_CLONE_NOFOLLOW_ANY	0x08
#define	DARWIN_CLONE_RESOLVE_BENEATH	0x10

#define	DARWIN_CPF_OVERWRITE		0x01
#define	DARWIN_CPF_IGNORE_MODE		0x02

#define	DARWIN_FSOPT_NOFOLLOW		0x01

static int
darwin_dfd(register_t r)
{
	return ((int)r == DARWIN_AT_FDCWD ? AT_FDCWD : (int)r);
}

/* Does the kernel rename with AT_RENAME_NOREPLACE / AT_RENAME_EXCHANGE?  Decided when the module is built: it does not load into a kernel without it. */
bool
darwin_has_rename_flags(void)
{
#ifdef AT_RENAME_EXCHANGE
	return (true);
#else
	return (false);
#endif
}

static int
darwin_renameatx(struct thread *td, struct darwin_args *uap)	/* (fromfd, from, tofd, to, flags) */
{
	uint32_t flags = (uint32_t)uap->a[4];
	int from = darwin_dfd(uap->a[0]), to = darwin_dfd(uap->a[2]), error;

	/* SECLUDE, NOFOLLOW_ANY and RESOLVE_BENEATH only restrict: they are accepted and not enforced */
	if ((flags & ~(DARWIN_RENAME_SECLUDE | DARWIN_RENAME_SWAP | DARWIN_RENAME_EXCL | DARWIN_RENAME_NOFOLLOW_ANY | DARWIN_RENAME_RESOLVE_BENEATH)) != 0 ||
	    (flags & (DARWIN_RENAME_SWAP | DARWIN_RENAME_EXCL)) == (DARWIN_RENAME_SWAP | DARWIN_RENAME_EXCL))
		return (EINVAL);
#ifdef AT_RENAME_EXCHANGE
	error = kern_renameat_flags(td, from, (const char *)uap->a[1], to, (const char *)uap->a[3], UIO_USERSPACE,
	    (flags & DARWIN_RENAME_SWAP) != 0 ? AT_RENAME_EXCHANGE : (flags & DARWIN_RENAME_EXCL) != 0 ? AT_RENAME_NOREPLACE : 0);
#else
	if ((flags & (DARWIN_RENAME_SWAP | DARWIN_RENAME_EXCL)) != 0)
		return (ENOTSUP);
	error = kern_renameat(td, from, (const char *)uap->a[1], to, (const char *)uap->a[3], UIO_USERSPACE);
#endif
	/* devfs refuses the lookup of a rename target (ENOTSUP) before anyone compares the volumes: XNU says EXDEV */
	if (error == EOPNOTSUPP) {
		struct stat a, b;

		if (kern_statat(td, AT_SYMLINK_NOFOLLOW, from, (const char *)uap->a[1], UIO_USERSPACE, &a) == 0 &&
		    kern_statat(td, AT_SYMLINK_NOFOLLOW, to, (const char *)uap->a[3], UIO_USERSPACE, &b) == 0 && a.st_dev != b.st_dev)
			error = EXDEV;
	}
	if (error == 0) {	/* F_GETPATH of the renamed files: see darwin_name_prime */
		darwin_name_prime(td, to, (const char *)uap->a[3]);
		if ((flags & DARWIN_RENAME_SWAP) != 0)
			darwin_name_prime(td, from, (const char *)uap->a[1]);
	}
	return (error);
}

/* ---- clonefileat, fclonefileat ---- */

/* The directory that holds PATH, in place: "a/b/c" -> "a/b", "c" -> ".", "/c" -> "/" */
static void
clone_parent(char *path)
{
	size_t l = strlen(path);
	char *s;

	while (l > 1 && path[l - 1] == '/')
		path[--l] = '\0';
	s = strrchr(path, '/');
	if (s == NULL)
		strcpy(path, ".");
	else if (s == path)
		path[1] = '\0';
	else
		*s = '\0';
}

/* the extended attributes of the source, all of the user namespace (Darwin's), and the ACL with CLONE_ACL */
static int
clone_xattrs(struct thread *td, int sfd, int dfd, uint32_t flags)
{
	struct file *sfp = NULL, *dfp = NULL;
	struct vnode *svp, *dvp;
	struct uio uio;
	struct iovec iov;
	char *list, *data = NULL, name[256];
	size_t i, listlen;
	int error, n;

	list = malloc(16 * 1024, M_DARWIN, M_WAITOK);
	if ((error = getvnode_path(td, sfd, &cap_no_rights, NULL, &sfp)) != 0 ||
	    (error = getvnode_path(td, dfd, &cap_no_rights, NULL, &dfp)) != 0)
		goto out;
	svp = sfp->f_vnode;
	dvp = dfp->f_vnode;
	iov.iov_base = list;
	iov.iov_len = 16 * 1024;
	uio = (struct uio){ .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = 16 * 1024, .uio_segflg = UIO_SYSSPACE, .uio_rw = UIO_READ, .uio_td = td };
	vn_lock(svp, LK_SHARED | LK_RETRY);
	error = VOP_LISTEXTATTR(svp, EXTATTR_NAMESPACE_USER, &uio, NULL, td->td_ucred, td);	/* with a size pointer only the size comes back */
	VOP_UNLOCK(svp);
	if (error != 0) {
		if (error == EOPNOTSUPP)
			error = 0;
		goto out;
	}
	listlen = 16 * 1024 - uio.uio_resid;
	data = malloc(128 * 1024, M_DARWIN, M_WAITOK);		/* a larger value fails the clone: nothing is lost silently */
	for (i = 0; error == 0 && i < listlen; i += 1 + (u_char)list[i]) {
		memcpy(name, list + i + 1, (u_char)list[i]);
		name[(u_char)list[i]] = '\0';
		n = 128 * 1024;
		vn_lock(svp, LK_SHARED | LK_RETRY);
		error = vn_extattr_get(svp, IO_NODELOCKED, EXTATTR_NAMESPACE_USER, name, &n, data, td);
		VOP_UNLOCK(svp);
		if (error == 0 && n == 128 * 1024)
			error = ENOTSUP;
		if (error == 0)
			error = vn_extattr_set(dvp, 0, EXTATTR_NAMESPACE_USER, name, n, data, td);
	}
	if (error == 0 && (flags & DARWIN_CLONE_ACL) != 0) {
		n = 128 * 1024;
		vn_lock(svp, LK_SHARED | LK_RETRY);
		error = vn_extattr_get(svp, IO_NODELOCKED, EXTATTR_NAMESPACE_SYSTEM, DARWIN_ACL_XATTR, &n, data, curthread);
		VOP_UNLOCK(svp);
		if (error == 0)
			error = vn_extattr_set(dvp, 0, EXTATTR_NAMESPACE_SYSTEM, DARWIN_ACL_XATTR, n, data, td);
		else if (error == ENOATTR || error == EPERM || error == EOPNOTSUPP)
			error = 0;
	}
out:
	if (sfp != NULL)
		fdrop(sfp, td);
	if (dfp != NULL)
		fdrop(dfp, td);
	free(list, M_DARWIN);
	free(data, M_DARWIN);
	return (error);
}

/*
 * A clone on ZFS of the open regular file SFD: a file of a hidden name in the target's directory gets the data (copy_file_range shares the blocks),
 * the attributes and the times, and then the target's name by link(2), which fails if the name exists.  So the target appears complete or not at all.
 */
static int
clone_regular(struct thread *td, int sfd, const struct stat *sb, int dstfd, const char *parent, const char *dst, uint32_t flags)
{
	struct timespec ts[2];
	char *tmp;
	off_t in = 0, out = 0;
	u_long bits;
	int dfd = -1, error, tries = 0;

	tmp = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	do {
		if (snprintf(tmp, MAXPATHLEN, "%s/.clone.%08x%08x", parent, arc4random(), arc4random()) >= MAXPATHLEN) {
			error = ENAMETOOLONG;
			goto out;
		}
		error = kern_openat(td, dstfd, tmp, UIO_SYSSPACE, O_RDWR | O_CREAT | O_EXCL, 0600);
	} while (error == EEXIST && ++tries < 8);
	if (error != 0)
		goto out;
	dfd = td->td_retval[0];
	for (;;) {
		error = kern_copy_file_range(td, sfd, &in, dfd, &out, SSIZE_MAX, 0);
		if (error != 0)
			goto remove;
		if (td->td_retval[0] == 0)
			break;
	}
	if ((error = clone_xattrs(td, sfd, dfd, flags)) != 0)
		goto remove;
	if ((flags & DARWIN_CLONE_NOOWNERCOPY) == 0 && td->td_ucred->cr_uid == 0 &&
	    (error = kern_fchownat(td, dstfd, tmp, UIO_SYSSPACE, sb->st_uid, sb->st_gid, AT_SYMLINK_NOFOLLOW)) != 0)
		goto remove;
	if ((error = kern_fchmodat(td, dstfd, tmp, UIO_SYSSPACE, sb->st_mode & (S_IRWXU | S_IRWXG | S_IRWXO | S_ISVTX), AT_SYMLINK_NOFOLLOW)) != 0)
		goto remove;
	/* the birth time first (a modification time before it lowers it), then access and modification */
	ts[0] = ts[1] = sb->st_birthtim;
	(void)kern_utimensat(td, dstfd, tmp, UIO_SYSSPACE, ts, UIO_SYSSPACE, AT_SYMLINK_NOFOLLOW);
	ts[0] = sb->st_atim;
	ts[1] = sb->st_mtim;
	if ((error = kern_utimensat(td, dstfd, tmp, UIO_SYSSPACE, ts, UIO_SYSSPACE, AT_SYMLINK_NOFOLLOW)) != 0)
		goto remove;
	if ((error = kern_linkat(td, dstfd, dstfd, tmp, dst, UIO_SYSSPACE, 0)) != 0)
		goto remove;
	(void)kern_funlinkat(td, dstfd, tmp, FD_NONE, UIO_SYSSPACE, 0, 0);
	/* the flags last: an immutable file can neither be linked nor renamed */
	bits = sb->st_flags & (UF_NODUMP | UF_HIDDEN | UF_IMMUTABLE | UF_APPEND | UF_NOUNLINK | UF_READONLY | UF_SYSTEM | UF_OFFLINE);
	if (bits != 0) {
		struct fchflags_args fa = { .fd = dfd, .flags = bits };

		(void)sys_fchflags(td, &fa);
	}
	goto out;
remove:
	(void)kern_funlinkat(td, dstfd, tmp, FD_NONE, UIO_SYSSPACE, 0, 0);
out:
	if (dfd >= 0)
		(void)kern_close(td, dfd);
	free(tmp, M_DARWIN);
	return (error);
}

/* the part of clonefileat and fclonefileat after the source is known: the checks of the target, then the file system */
static int
clone_to(struct thread *td, int sfd, const char *spath, int sdfd, const struct stat *sb, int dstfd, const char *udst, uint32_t flags)
{
	struct stat dsb, psb;
	struct statfs *fs = NULL;
	char *dst, *parent, *link = NULL;
	int error, pfd;

	if (!S_ISREG(sb->st_mode) && !S_ISLNK(sb->st_mode) && !S_ISDIR(sb->st_mode))
		return (EINVAL);
	dst = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	parent = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	if ((error = copyinstr(udst, dst, MAXPATHLEN, NULL)) != 0)
		goto out;
	error = kern_statat(td, AT_SYMLINK_NOFOLLOW, dstfd, dst, UIO_SYSSPACE, &dsb);
	if (error == 0)
		error = EEXIST;
	if (error != ENOENT)
		goto out;
	strlcpy(parent, dst, MAXPATHLEN);
	clone_parent(parent);
	if ((error = kern_statat(td, 0, dstfd, parent, UIO_SYSSPACE, &psb)) != 0)
		goto out;
	if (psb.st_dev != sb->st_dev) {
		error = EXDEV;
		goto out;
	}
	if ((error = kern_openat(td, dstfd, parent, UIO_SYSSPACE, O_RDONLY | O_DIRECTORY, 0)) != 0)
		goto out;
	pfd = td->td_retval[0];
	fs = malloc(sizeof(*fs), M_DARWIN, M_WAITOK);
	error = kern_fstatfs(td, pfd, fs);
	(void)kern_close(td, pfd);
	if (error != 0)
		goto out;
	/* directories are not cloned: a tree that appears at once is more than link(2) can do */
	if (strcmp(fs->f_fstypename, "zfs") != 0 || S_ISDIR(sb->st_mode)) {
		error = ENOTSUP;
		goto out;
	}
	if (S_ISLNK(sb->st_mode)) {
		size_t len;

		link = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK | M_ZERO);
		error = kern_readlinkat(td, sdfd, spath, UIO_SYSSPACE, link, UIO_SYSSPACE, MAXPATHLEN - 1);
		if (error != 0)
			goto out;
		len = td->td_retval[0];
		link[len] = '\0';
		error = kern_symlinkat(td, link, dstfd, dst, UIO_SYSSPACE);
	} else
		error = clone_regular(td, sfd, sb, dstfd, parent, dst, flags);
	if (error == 0)
		darwin_name_prime(td, dstfd, udst);
out:
	free(link, M_DARWIN);
	free(fs, M_DARWIN);
	free(parent, M_DARWIN);
	free(dst, M_DARWIN);
	td->td_retval[0] = 0;
	return (error);
}

#define	DARWIN_CLONE_FLAGS	(DARWIN_CLONE_NOFOLLOW | DARWIN_CLONE_NOOWNERCOPY | DARWIN_CLONE_ACL | DARWIN_CLONE_NOFOLLOW_ANY | DARWIN_CLONE_RESOLVE_BENEATH)

static int
darwin_clonefileat(struct thread *td, struct darwin_args *uap)	/* (src_dirfd, src, dst_dirfd, dst, flags) */
{
	uint32_t flags = (uint32_t)uap->a[4];
	int sdfd = darwin_dfd(uap->a[0]), sfd = -1, error;
	struct stat sb;
	char *src;

	if ((flags & ~DARWIN_CLONE_FLAGS) != 0)
		return (EINVAL);
	src = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	if ((error = copyinstr((const void *)uap->a[1], src, MAXPATHLEN, NULL)) != 0)
		goto out;
	error = kern_statat(td, (flags & DARWIN_CLONE_NOFOLLOW) != 0 ? AT_SYMLINK_NOFOLLOW : 0, sdfd, src, UIO_SYSSPACE, &sb);
	if (error != 0)
		goto out;
	if (S_ISREG(sb.st_mode)) {	/* the source must be readable */
		if ((error = kern_openat(td, sdfd, src, UIO_SYSSPACE, O_RDONLY | O_NONBLOCK, 0)) != 0)
			goto out;
		sfd = td->td_retval[0];
		if ((error = kern_fstat(td, sfd, &sb)) != 0)
			goto out;
	}
	error = clone_to(td, sfd, src, sdfd, &sb, darwin_dfd(uap->a[2]), (const char *)uap->a[3], flags);
out:
	if (sfd >= 0)
		(void)kern_close(td, sfd);
	free(src, M_DARWIN);
	td->td_retval[0] = 0;
	return (error);
}

static int
darwin_fclonefileat(struct thread *td, struct darwin_args *uap)	/* (src_fd, dst_dirfd, dst, flags) */
{
	uint32_t flags = (uint32_t)uap->a[3];
	int sfd = (int)uap->a[0], error;
	struct file *fp;
	struct stat sb;

	if ((flags & ~DARWIN_CLONE_FLAGS) != 0)
		return (EINVAL);
	if ((error = fget(td, sfd, &cap_no_rights, &fp)) != 0)
		return (error);
	if (fp->f_type != DTYPE_VNODE)
		error = ENOTSUP;
	else if ((fp->f_flag & FREAD) == 0)
		error = EBADF;
	fdrop(fp, td);
	if (error != 0 || (error = kern_fstat(td, sfd, &sb)) != 0)
		return (error);
	return (clone_to(td, sfd, "", sfd, &sb, darwin_dfd(uap->a[1]), (const char *)uap->a[2], flags));
}

/* ---- copyfile, exchangedata, searchfs: APFS has none of the first two either; the checks before ENOTSUP are XNU's ---- */

static int
darwin_copyfile(struct thread *td, struct darwin_args *uap)	/* (from, to, mode, flags) */
{
	struct stat fsb, tsb;
	int error;

	if ((uap->a[3] & ~(DARWIN_CPF_OVERWRITE | DARWIN_CPF_IGNORE_MODE)) != 0)
		return (EINVAL);
	if ((error = kern_statat(td, 0, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &fsb)) != 0)
		return (error);
	error = kern_statat(td, AT_SYMLINK_NOFOLLOW, AT_FDCWD, (const char *)uap->a[1], UIO_USERSPACE, &tsb);
	if (error != 0 && error != ENOENT)
		return (error);
	if (error == 0) {
		if ((uap->a[3] & DARWIN_CPF_OVERWRITE) == 0)
			return (EEXIST);
		if (S_ISDIR(tsb.st_mode))
			return (EISDIR);
		if (tsb.st_dev == fsb.st_dev && tsb.st_ino == fsb.st_ino)
			return (0);
	}
	return (S_ISDIR(fsb.st_mode) ? EISDIR : ENOTSUP);
}

static int
darwin_exchangedata(struct thread *td, struct darwin_args *uap)	/* (path1, path2, options) */
{
	int atflag = (uap->a[2] & DARWIN_FSOPT_NOFOLLOW) != 0 ? AT_SYMLINK_NOFOLLOW : 0;
	struct stat a, b;
	int error;

	if ((error = kern_statat(td, atflag, AT_FDCWD, (const char *)uap->a[0], UIO_USERSPACE, &a)) != 0 ||
	    (error = kern_statat(td, atflag, AT_FDCWD, (const char *)uap->a[1], UIO_USERSPACE, &b)) != 0)
		return (error);
	if (a.st_dev == b.st_dev && a.st_ino == b.st_ino)
		return (EINVAL);
	if (a.st_dev != b.st_dev)
		return (EXDEV);
	if (!S_ISREG(a.st_mode) || !S_ISREG(b.st_mode))
		return (EINVAL);
	return (ENOTSUP);
}

static int
darwin_searchfs(struct thread *td __unused, struct darwin_args *uap)	/* (path, searchblock, ...): the volume does not have VOL_CAP_INT_SEARCHFS */
{
	char c;

	if (copyin((const void *)uap->a[1], &c, 1) != 0)
		return (EFAULT);
	return (ENOTSUP);
}

/* ---- fs_snapshot(op, dirfd, name1, name2, data, flags): the entitlement first, as XNU; no file system here takes snapshots through it ---- */

static int
darwin_fs_snapshot(struct thread *td, struct darwin_args *uap)
{
	struct file *fp;
	int error;

	if (!darwin_entitled(td, "com.apple.private.vfs.snapshot") && !darwin_entitled(td, "com.apple.developer.vfs.snapshot") &&
	    !darwin_entitled(td, "com.apple.private.apfs.arv.limited.snapshot"))
		return (EPERM);
	if ((error = fget(td, (int)uap->a[1], &cap_no_rights, &fp)) != 0)
		return (error);
	fdrop(fp, td);
	return (ENOTSUP);
}

/* ---- openbyid_np(fsid_t *, fsobj_id_t *, flags): the file of an id that stat and getattrlist give, for an entitled program only (root is not enough) ---- */

static int
darwin_openbyid(struct thread *td, struct darwin_args *uap)
{
	uint32_t fsid[2], obj[2];
	struct stat sb;
	char *path;
	uint64_t id;
	int error, fd, tries;

	if (!darwin_entitled(td, "com.apple.private.vfs.open-by-id"))
		return (EPERM);
	if ((error = copyin((const void *)uap->a[0], fsid, sizeof(fsid))) != 0 ||
	    (error = copyin((const void *)uap->a[1], obj, sizeof(obj))) != 0)
		return (error);
	id = obj[0];		/* the ids here have 32 bits; the other word of an fsobj_id_t is the generation */
	path = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK);
	for (tries = 0; tries < 10; tries++) {
		if ((error = darwin_path_of_id(td, fsid[0], id, path, MAXPATHLEN)) != 0)
			break;
		error = darwin_kopen(td, AT_FDCWD, path, 0, 0);
		if (error != 0)
			break;
		fd = td->td_retval[0];
		(void)kern_close(td, fd);
		/* open with the caller's flags only after the path is known to name this id, and look again: it may have been renamed */
		if ((error = kern_openat(td, AT_FDCWD, path, UIO_SYSSPACE, darwin_oflags((int)uap->a[2] & ~0x200 /* O_CREAT */), 0)) != 0)
			break;
		fd = td->td_retval[0];
		if ((error = kern_fstat(td, fd, &sb)) == 0 && darwin_file_id(&sb) == id) {
			td->td_retval[0] = fd;
			break;
		}
		(void)kern_close(td, fd);
		error = ENOENT;
	}
	free(path, M_DARWIN);
	return (error);
}

/* ---- freadlink(fd, buf, size): the link an O_SYMLINK descriptor is ---- */

static int
darwin_freadlink(struct thread *td, struct darwin_args *uap)
{
	struct file *fp;
	struct vnode *vp;
	struct iovec iov;
	struct uio uio;
	size_t size = (size_t)uap->a[2];
	int error;

	if ((error = getvnode_path(td, (int)uap->a[0], &cap_no_rights, NULL, &fp)) != 0)
		return (error);
	vp = fp->f_vnode;
	if (size > INT_MAX)
		size = INT_MAX;
	iov.iov_base = (void *)uap->a[1];
	iov.iov_len = size;
	uio = (struct uio){ .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = size, .uio_segflg = UIO_USERSPACE, .uio_rw = UIO_READ, .uio_td = td };
	vn_lock(vp, LK_SHARED | LK_RETRY);
	if (vp->v_type != VLNK)
		error = EINVAL;
	else
		error = VOP_READLINK(vp, &uio, td->td_ucred);
	VOP_UNLOCK(vp);
	if (error == 0)
		td->td_retval[0] = size - uio.uio_resid;
	fdrop(fp, td);
	return (error);
}

static const struct { int num, nargs; sy_call_t *fn; au_event_t event; const char *name; } darwin_apfs_calls[] = {
	{ 223, 3, (sy_call_t *)darwin_exchangedata,	AUE_NULL,	"exchangedata" },
	{ 225, 6, (sy_call_t *)darwin_searchfs,		AUE_NULL,	"searchfs" },
	{ 227, 4, (sy_call_t *)darwin_copyfile,		AUE_NULL,	"copyfile" },
	{ 462, 5, (sy_call_t *)darwin_clonefileat,	AUE_NULL,	"clonefileat" },
	{ 479, 3, (sy_call_t *)darwin_openbyid,		AUE_NULL,	"openbyid_np" },
	{ 488, 5, (sy_call_t *)darwin_renameatx,	AUE_RENAMEAT,	"renameatx_np" },
	{ 517, 4, (sy_call_t *)darwin_fclonefileat,	AUE_NULL,	"fclonefileat" },
	{ 518, 6, (sy_call_t *)darwin_fs_snapshot,	AUE_NULL,	"fs_snapshot" },
	{ 551, 3, (sy_call_t *)darwin_freadlink,	AUE_NULL,	"freadlink" },
};

void
darwin_apfs_syscalls_init(void)
{
	for (u_int i = 0; i < nitems(darwin_apfs_calls); i++) {
		int n = darwin_apfs_calls[i].num;

		darwin_sysent[n] = (struct sysent){ .sy_narg = darwin_apfs_calls[i].nargs, .sy_call = darwin_apfs_calls[i].fn,
		    .sy_auevent = darwin_apfs_calls[i].event, .sy_thrcnt = SY_THR_STATIC };
		darwin_syscallnames[n] = darwin_apfs_calls[i].name;
	}
}
