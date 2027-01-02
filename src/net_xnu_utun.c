/*
 * net_xnu_utun.c: XNU's user tunnel, the kernel control "com.apple.net.utun_control" (bsd/net/if_utun.c).  A program (WireGuard, Tailscale, OpenVPN) makes
 * socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL), asks the control's id with CTLIOCGINFO and connects to it; that makes the interface utun<sc_unit - 1> (unit 0: the
 * first free one).  Every read and write is one packet behind 4 bytes with its address family in network order; UTUN_OPT_IFNAME gives the interface's name; the
 * interface goes away with the socket.  Here the interface is a tun(4) of FreeBSD in its TUNSIFHEAD mode (the same 4 bytes; AF_INET6 is 28 there and 30 on XNU),
 * renamed to utunN.  The socket becomes this file at connect (net_xnu_agent.c makes it).
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysent.h>
#include <sys/syscallsubr.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_clone.h>
#include <net/if_private.h>
#include <net/if_tun.h>
#include <net/vnet.h>

#include "darwinator.h"
#include "net_xnu.h"

static MALLOC_DEFINE(M_UTUN, "darwin_utun", "darwinator utun");

#define	UTUN_PACKET_MAX		(65535 + 4)
#define	UTUN_OPT_FLAGS		1
#define	UTUN_OPT_IFNAME		2
#define	UTUN_OPT_MAX_PENDING_PACKETS 16

struct utun {
	struct file	*tfp;		/* the tun(4) device */
	char		name[IFNAMSIZ];	/* utunN */
	int		flags, maxpending;
};

static struct fileops utun_fileops;

/* the tun device follows the socket's O_NONBLOCK */
static void
utun_nonblock(struct file *fp, struct utun *u)
{
	atomic_clear_int(&u->tfp->f_flag, FNONBLOCK);
	atomic_set_int(&u->tfp->f_flag, fp->f_flag & FNONBLOCK);
}

/* one packet of the tun device into or out of a kernel buffer */
static int
utun_io(struct file *tfp, uint8_t *buf, size_t len, size_t *done, bool write, struct thread *td)
{
	struct iovec iov = { .iov_base = buf, .iov_len = len };
	struct uio auio = { .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = len, .uio_segflg = UIO_SYSSPACE, .uio_rw = write ? UIO_WRITE : UIO_READ, .uio_td = td };
	int error;

	error = write ? fo_write(tfp, &auio, td->td_ucred, 0, td) : fo_read(tfp, &auio, td->td_ucred, 0, td);
	*done = len - auio.uio_resid;
	return (error);
}

static int
utun_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct utun *u = fp->f_data;
	uint8_t *b = malloc(UTUN_PACKET_MAX, M_UTUN, M_WAITOK);
	size_t n = 0;
	uint32_t af;
	int error;

	utun_nonblock(fp, u);
	error = utun_io(u->tfp, b, UTUN_PACKET_MAX, &n, false, td);
	if (error == 0 && n >= 4) {
		memcpy(&af, b, 4);
		if (ntohl(af) == AF_INET6) {
			af = htonl(NXNU_AF_INET6);
			memcpy(b, &af, 4);
		}
	}
	if (error == 0)
		error = uiomove(b, MIN(n, (size_t)uio->uio_resid), uio);
	free(b, M_UTUN);
	return (error);
}

static int
utun_write(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct utun *u = fp->f_data;
	size_t len = uio->uio_resid, n = 0;
	uint8_t *b;
	uint32_t af;
	int error;

	if (len > UTUN_PACKET_MAX)
		return (EMSGSIZE);
	if (len < 4) {			/* accepted and dropped, as on macOS 26.7.2 */
		uio->uio_resid = 0;
		return (0);
	}
	b = malloc(len, M_UTUN, M_WAITOK);
	if ((error = uiomove(b, len, uio)) == 0) {
		memcpy(&af, b, 4);
		if (ntohl(af) == NXNU_AF_INET6) {
			af = htonl(AF_INET6);
			memcpy(b, &af, 4);
		}
		utun_nonblock(fp, u);
		error = utun_io(u->tfp, b, len, &n, true, td);
	}
	free(b, M_UTUN);
	return (error);
}

static int
utun_ioctl(struct file *fp, u_long com, void *data, struct ucred *cred, struct thread *td)
{
	struct utun *u = fp->f_data;

	switch (com) {
	case FIONBIO:
	case FIOASYNC:
		return (0);
	case FIONREAD:
		return (fo_ioctl(u->tfp, com, data, cred, td));
	}
	return (ENOTTY);
}

static int
utun_poll(struct file *fp, int events, struct ucred *cred, struct thread *td)
{
	struct utun *u = fp->f_data;

	return (fo_poll(u->tfp, events, cred, td));
}

static int
utun_kqfilter(struct file *fp, struct knote *kn)
{
	struct utun *u = fp->f_data;

	return (fo_kqfilter(u->tfp, kn));
}

/* the interface goes with the socket */
static void
utun_destroy(struct utun *u, struct thread *td)
{
	struct vnet *vnet = TD_TO_VNET(td);

	fdrop(u->tfp, td);		/* closes the device: a tun that is open cannot be destroyed */
	if (u->name[0] != 0) {
		CURVNET_SET_QUIET(vnet);
		(void)if_clone_destroy(u->name);
		CURVNET_RESTORE();
	}
	free(u, M_UTUN);
}

static int
utun_close(struct file *fp, struct thread *td)
{
	struct utun *u = fp->f_data;

	fp->f_ops = &badfileops;
	fp->f_data = NULL;
	utun_destroy(u, td != NULL ? td : curthread);
	return (0);
}

static int
utun_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{
	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFSOCK | 0600;
	return (0);
}

static int
utun_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{
	kif->kf_type = KF_TYPE_UNKNOWN;
	return (0);
}

static int
utun_truncate(struct file *fp, off_t length, struct ucred *cred, struct thread *td)
{
	return (EINVAL);
}

static struct fileops utun_fileops = {
	.fo_read = utun_read,
	.fo_write = utun_write,
	.fo_truncate = utun_truncate,
	.fo_ioctl = utun_ioctl,
	.fo_poll = utun_poll,
	.fo_kqfilter = utun_kqfilter,
	.fo_stat = utun_stat,
	.fo_close = utun_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = utun_kinfo,
};

/* the interface of the open tun device becomes utun<unit>, or the first free one (unit < 0) */
static int
utun_name(struct utun *u, int unit, struct thread *td)
{
	struct ifreq ifr;
	struct ifnet *ifp;
	char name[IFNAMSIZ];
	int error, i, one = 1;

	if ((error = fo_ioctl(u->tfp, TUNSIFHEAD, &one, td->td_ucred, td)) != 0)
		return (error);
	memset(&ifr, 0, sizeof(ifr));
	if ((error = fo_ioctl(u->tfp, TUNGIFNAME, &ifr, td->td_ucred, td)) != 0)
		return (error);
	strlcpy(u->name, ifr.ifr_name, sizeof(u->name));
	CURVNET_SET_QUIET(TD_TO_VNET(td));
	if (unit >= 0)
		snprintf(name, sizeof(name), "utun%d", unit);
	else
		for (i = 0; i < 256; i++) {
			snprintf(name, sizeof(name), "utun%d", i);
			if ((ifp = ifunit_ref(name)) == NULL)
				break;
			if_rele(ifp);
		}
	error = EBUSY;
	if ((ifp = ifunit_ref(name)) != NULL)
		if_rele(ifp);
	else if ((ifp = ifunit_ref(u->name)) != NULL) {
		error = if_rename(ifp, name);
		if_rele(ifp);
		if (error == 0)
			strlcpy(u->name, name, sizeof(u->name));
	}
	CURVNET_RESTORE();
	return (error);
}

/* connect(2) of the control socket fp with sc_unit: fp becomes the tunnel */
int
nxnu_utun_connect(struct thread *td, struct file *fp, uint32_t sc_unit)
{
	cap_rights_t rights;
	register_t retval = td->td_retval[0];
	struct utun *u;
	int error, fd;

	if (priv_check(td, PRIV_NET_IFCREATE) != 0)
		return (EPERM);
	if (sc_unit > 256)
		return (EINVAL);
	if ((error = kern_openat(td, AT_FDCWD, "/dev/tun", UIO_SYSSPACE, O_RDWR, 0)) != 0) {
		td->td_retval[0] = retval;
		return (error);
	}
	fd = td->td_retval[0];
	td->td_retval[0] = retval;
	u = malloc(sizeof(*u), M_UTUN, M_WAITOK | M_ZERO);
	u->maxpending = 1;
	error = fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &u->tfp);
	(void)kern_close(td, fd);
	if (error != 0) {
		free(u, M_UTUN);
		return (error);
	}
	if ((error = utun_name(u, (int)sc_unit - 1, td)) != 0) {
		/* the device's own interface goes away as well */
		utun_destroy(u, td);
		return (error);
	}
	fp->f_data = u;
	atomic_thread_fence_rel();
	fp->f_ops = &utun_fileops;
	return (0);
}

bool
nxnu_is_utun(struct thread *td, int fd)
{
	struct file *fp;
	cap_rights_t rights;
	bool r;

	if (fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp) != 0)
		return (false);
	r = fp->f_ops == &utun_fileops;
	fdrop(fp, td);
	return (r);
}

/* getsockopt / setsockopt at SYSPROTO_CONTROL */
int
nxnu_utun_sockopt(struct thread *td, int fd, int level, int name, void *uval, uint32_t len, void *ulen, bool set)
{
	struct file *fp;
	cap_rights_t rights;
	struct utun *u;
	int error, v = 0, *field;
	uint32_t n;

	if ((error = fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp)) != 0)
		return (error);
	if (fp->f_ops != &utun_fileops) {
		error = EBADF;
		goto out;
	}
	u = fp->f_data;
	if (!set && (error = copyin(ulen, &len, 4)) != 0)
		goto out;
	if (level != 2 /* SYSPROTO_CONTROL */) {		/* buffer sizes and the like: accepted, read as 0 */
		if (!set) {
			n = MIN(len, 4);
			if ((error = copyout(&v, uval, n)) == 0)
				error = copyout(&n, ulen, 4);
		}
		goto out;
	}
	switch (name) {
	case UTUN_OPT_IFNAME:
		if (set) {
			error = ENOPROTOOPT;
			break;
		}
		n = MIN(len, strlen(u->name) + 1);
		if ((error = copyout(u->name, uval, n)) == 0)
			error = copyout(&n, ulen, 4);
		break;
	case UTUN_OPT_FLAGS:
	case UTUN_OPT_MAX_PENDING_PACKETS:
		field = name == UTUN_OPT_FLAGS ? &u->flags : &u->maxpending;
		if (set)
			error = len != 4 ? EMSGSIZE : copyin(uval, field, 4);
		else {
			n = MIN(len, 4);
			if ((error = copyout(field, uval, n)) == 0)
				error = copyout(&n, ulen, 4);
		}
		break;
	default:
		error = ENOPROTOOPT;
	}
out:
	fdrop(fp, td);
	return (error);
}
