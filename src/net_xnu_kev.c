/*
 * net_xnu_kev.c: kernel event sockets of XNU (socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT)) with the events of the network stack that configd's KernelEventMonitor and
 * IPMonitor wait for: KEV_DL_* (interface attached, detaching, link on/off, flags changed), KEV_INET_* (IPv4 address added, changed, deleted) and KEV_INET6_*.
 *
 * XNU posts them from its stack (dlil, in_ifaddr, in6_ifaddr).  FreeBSD has no such socket and the events are its EVENTHANDLERs (ifnet_arrival_event, ifnet_departure_event,
 * ifnet_link_event, ifnet_event, ifaddr_event_ext): each one is turned into the message of XNU (struct kern_event_msg followed by struct net_event_data / kev_in_data /
 * kev_in6_data) and queued on every socket whose filter (vendor, class, subclass; 0 is "any", SIOCSKEVFILT sets it) matches.  The socket is a file of its own (the way
 * /dev/fsevents is): read() gives one message, poll and kqueue work, SIOCGKEVID / SIOCSKEVFILT / SIOCGKEVFILT are answered.
 * Layouts: xnu bsd/sys/kern_event.h, net/net_kev.h, netinet/in_var.h, netinet6/in6_var.h (APSL 2.0, numbers and layouts only; checked with tests/net/layout.mac.txt).
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/event.h>
#include <sys/capsicum.h>
#include <sys/user.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/selinfo.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysent.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/poll.h>
#include <sys/uio.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/vnet.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>

#include "darwinator.h"
#include "net_xnu.h"

static MALLOC_DEFINE(M_NXNU_KEV, "darwin_netxnukev", "darwinator XNU kernel events");

#define	KEV_VENDOR_APPLE	1
#define	KEV_NETWORK_CLASS	1
#define	KEV_INET_SUBCLASS	1
#define	KEV_DL_SUBCLASS		2
#define	KEV_INET6_SUBCLASS	6

#define	KEV_INET_NEW_ADDR	1
#define	KEV_INET_ADDR_DELETED	3
#define	KEV_DL_SIFFLAGS		1
#define	KEV_DL_IF_ATTACHED	9
#define	KEV_DL_IF_DETACHING	10
#define	KEV_DL_IF_DETACHED	11
#define	KEV_DL_LINK_OFF		12
#define	KEV_DL_LINK_ON		13
#define	KEV_INET6_NEW_USER_ADDR	1
#define	KEV_INET6_ADDR_DELETED	3
#define	KEV_INET6_NEW_LL_ADDR	4

struct nxnu_kev_request {
	uint32_t	vendor_code, kev_class, kev_subclass;
};

struct nxnu_net_event_data {		/* 24 */
	char		if_name[IFNAMSIZ];
	uint32_t	if_family, if_unit;
};

struct nxnu_kev_in_data {		/* 52 */
	struct nxnu_net_event_data link_data;
	uint32_t	ia_addr, ia_net, ia_netmask, ia_subnet, ia_subnetmask, ia_netbroadcast, ia_dstaddr;
};

struct nxnu_kev_in6_data {		/* 168 */
	struct nxnu_net_event_data link_data;
	struct sockaddr_in6 ia_addr, ia_net, ia_dstaddr, ia_prefixmask;
	uint32_t	ia_plen, ia6_flags;
	uint32_t	ia_lifetime[4];
	uint8_t		ia_mac[6];
} __attribute__((packed, aligned(4)));

#define	KEV_QMAX	256

struct nxnu_kev_msg {
	STAILQ_ENTRY(nxnu_kev_msg) link;
	size_t		len;
	uint8_t		data[];
};

struct nxnu_kev_sock {
	LIST_ENTRY(nxnu_kev_sock) link;
	struct nxnu_kev_request filt;
	STAILQ_HEAD(, nxnu_kev_msg) q;
	u_int		qlen;
	struct selinfo	si;
	bool		closing;
};

static struct mtx nxnu_kev_mtx;
MTX_SYSINIT(nxnu_kev, &nxnu_kev_mtx, "darwin kev", MTX_DEF);
static LIST_HEAD(, nxnu_kev_sock) nxnu_kev_socks = LIST_HEAD_INITIALIZER(nxnu_kev_socks);
static uint32_t nxnu_kev_id;
static bool nxnu_kev_registered;
static eventhandler_tag nxnu_kev_tags[6];
static struct fileops nxnu_kev_fileops;

/* post one event to every socket whose filter matches */
void
nxnu_kev_post(uint32_t cls, uint32_t sub, uint32_t code, const void *data, size_t datalen)
{
	struct nxnu_kev_sock *s;
	size_t total = 24 + datalen;
	uint32_t id;

	mtx_lock(&nxnu_kev_mtx);
	id = ++nxnu_kev_id;
	LIST_FOREACH(s, &nxnu_kev_socks, link) {
		struct nxnu_kev_msg *m;
		uint32_t *h;

		if (s->closing || (s->filt.vendor_code != 0 && s->filt.vendor_code != KEV_VENDOR_APPLE) || (s->filt.kev_class != 0 && s->filt.kev_class != cls) ||
		    (s->filt.kev_subclass != 0 && s->filt.kev_subclass != sub))
			continue;
		if (s->qlen >= KEV_QMAX)
			continue;			/* a program that does not read loses events (ENOBUFS on XNU) */
		m = malloc(sizeof(*m) + total, M_NXNU_KEV, M_NOWAIT | M_ZERO);
		if (m == NULL)
			continue;
		m->len = total;
		h = (uint32_t *)m->data;
		h[0] = total;
		h[1] = KEV_VENDOR_APPLE;
		h[2] = cls;
		h[3] = sub;
		h[4] = id;
		h[5] = code;
		memcpy(m->data + 24, data, datalen);
		STAILQ_INSERT_TAIL(&s->q, m, link);
		s->qlen++;
		selwakeup(&s->si);
		KNOTE_LOCKED(&s->si.si_note, 0);
		wakeup(s);
	}
	mtx_unlock(&nxnu_kev_mtx);
}

/* ---- the events of FreeBSD ---- */

static void
nxnu_ndata(struct nxnu_net_event_data *d, struct ifnet *ifp)
{
	memset(d, 0, sizeof(*d));
	/* the name without its number ("en" of en0) and the number: from the name the interface has now (it can have been renamed) */
	{
		const char *x = ifp->if_xname;
		size_t n = strlen(x);

		while (n > 0 && x[n - 1] >= '0' && x[n - 1] <= '9')
			n--;
		memcpy(d->if_name, x, MIN(n, sizeof(d->if_name) - 1));
		d->if_unit = n < strlen(x) ? (uint32_t)strtoul(x + n, NULL, 10) : 0;
	}
	/* IFNET_FAMILY_* of XNU: LOOPBACK 1, ETHERNET 2 */
	d->if_family = ifp->if_type == IFT_ETHER ? 2 : ifp->if_type == IFT_LOOP ? 1 : 0;
}

static void
nxnu_ev_arrival(void *arg, if_t ifp)
{
	struct nxnu_net_event_data d;

	nxnu_ndata(&d, ifp);
	nxnu_kev_post(KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_IF_ATTACHED, &d, sizeof(d));
}

static void
nxnu_ev_departure(void *arg, if_t ifp)
{
	struct nxnu_net_event_data d;

	nxnu_ndata(&d, ifp);
	nxnu_kev_post(KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_IF_DETACHING, &d, sizeof(d));
	nxnu_kev_post(KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_IF_DETACHED, &d, sizeof(d));
}

static void
nxnu_ev_link(void *arg, if_t ifp, int state)
{
	struct nxnu_net_event_data d;

	nxnu_ndata(&d, ifp);
	if (state == LINK_STATE_UP)
		nxnu_kev_post(KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, &d, sizeof(d));
	else if (state == LINK_STATE_DOWN)
		nxnu_kev_post(KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_LINK_OFF, &d, sizeof(d));
}

static void
nxnu_ev_ifevent(void *arg, if_t ifp, int event)
{
	struct nxnu_net_event_data d;

	if (event != IFNET_EVENT_UP && event != IFNET_EVENT_DOWN)
		return;
	nxnu_ndata(&d, ifp);
	nxnu_kev_post(KEV_NETWORK_CLASS, KEV_DL_SUBCLASS, KEV_DL_SIFFLAGS, &d, sizeof(d));
}

static void
nxnu_ev_ifaddr(void *arg, if_t ifp, struct ifaddr *ifa, int event)
{
	if (ifa->ifa_addr->sa_family == AF_INET) {
		struct nxnu_kev_in_data d;
		const struct sockaddr_in *a = (const struct sockaddr_in *)ifa->ifa_addr, *m = (const struct sockaddr_in *)ifa->ifa_netmask;
		const struct sockaddr_in *b = (const struct sockaddr_in *)ifa->ifa_broadaddr;

		memset(&d, 0, sizeof(d));
		nxnu_ndata(&d.link_data, ifp);
		d.ia_addr = a->sin_addr.s_addr;
		if (m != NULL && m->sin_len != 0) {
			d.ia_netmask = d.ia_subnetmask = m->sin_addr.s_addr;
			d.ia_net = d.ia_subnet = a->sin_addr.s_addr & m->sin_addr.s_addr;
		}
		if (b != NULL && b->sin_len != 0 && (ifp->if_flags & IFF_BROADCAST) != 0)
			d.ia_netbroadcast = b->sin_addr.s_addr;
		else if (ifa->ifa_dstaddr != NULL && (ifp->if_flags & IFF_POINTOPOINT) != 0)
			d.ia_dstaddr = ((const struct sockaddr_in *)ifa->ifa_dstaddr)->sin_addr.s_addr;
		nxnu_kev_post(KEV_NETWORK_CLASS, KEV_INET_SUBCLASS, event == IFADDR_EVENT_ADD ? KEV_INET_NEW_ADDR : KEV_INET_ADDR_DELETED, &d, sizeof(d));
	} else if (ifa->ifa_addr->sa_family == AF_INET6) {
		struct nxnu_kev_in6_data d;
		const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ifa->ifa_addr, *m = (const struct sockaddr_in6 *)ifa->ifa_netmask;
		uint32_t code;

		memset(&d, 0, sizeof(d));
		nxnu_ndata(&d.link_data, ifp);
		memcpy(&d.ia_addr, a, sizeof(d.ia_addr));
		d.ia_addr.sin6_family = NXNU_AF_INET6;
		if (IN6_IS_ADDR_LINKLOCAL(&d.ia_addr.sin6_addr) && d.ia_addr.sin6_addr.s6_addr[2] == 0) {	/* the scope in the address, as XNU */
			d.ia_addr.sin6_addr.s6_addr[2] = ifp->if_index >> 8;
			d.ia_addr.sin6_addr.s6_addr[3] = ifp->if_index & 0xff;
			d.ia_addr.sin6_scope_id = 0;
		}
		if (m != NULL && m->sin6_len != 0) {
			int i, plen = 0;

			memcpy(&d.ia_prefixmask, m, sizeof(d.ia_prefixmask));
			d.ia_prefixmask.sin6_family = NXNU_AF_INET6;
			for (i = 0; i < 16; i++) {
				uint8_t b = m->sin6_addr.s6_addr[i];

				while (b & 0x80) {
					plen++;
					b <<= 1;
				}
				if (b != 0 || m->sin6_addr.s6_addr[i] != 0xff)
					break;
			}
			d.ia_plen = plen;
		}
		code = event == IFADDR_EVENT_ADD ? (IN6_IS_ADDR_LINKLOCAL(&a->sin6_addr) ? KEV_INET6_NEW_LL_ADDR : KEV_INET6_NEW_USER_ADDR) : KEV_INET6_ADDR_DELETED;
		nxnu_kev_post(KEV_NETWORK_CLASS, KEV_INET6_SUBCLASS, code, &d, sizeof(d));
	}
}

/* ---- the file ---- */

static int
nxnu_kev_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	struct nxnu_kev_sock *s = fp->f_data;
	struct nxnu_kev_msg *m;
	int error = 0;

	mtx_lock(&nxnu_kev_mtx);
	while ((m = STAILQ_FIRST(&s->q)) == NULL) {
		if ((fp->f_flag & FNONBLOCK) != 0 || (flags & O_NONBLOCK) != 0) {
			mtx_unlock(&nxnu_kev_mtx);
			return (EWOULDBLOCK);
		}
		error = msleep(s, &nxnu_kev_mtx, PCATCH | PSOCK, "kevrd", 0);
		if (error != 0) {
			mtx_unlock(&nxnu_kev_mtx);
			return (error);
		}
	}
	STAILQ_REMOVE_HEAD(&s->q, link);
	s->qlen--;
	mtx_unlock(&nxnu_kev_mtx);
	error = uiomove(m->data, MIN(m->len, (size_t)uio->uio_resid), uio);	/* a short buffer cuts the message, as a datagram socket does */
	free(m, M_NXNU_KEV);
	return (error);
}

static int
nxnu_kev_write(struct file *fp, struct uio *uio, struct ucred *cred, int flags, struct thread *td)
{
	return (EOPNOTSUPP);
}

static int
nxnu_kev_truncate(struct file *fp, off_t length, struct ucred *cred, struct thread *td)
{
	return (EINVAL);
}

static int
nxnu_kev_ioctl(struct file *fp, u_long com, void *data, struct ucred *cred, struct thread *td)
{
	struct nxnu_kev_sock *s = fp->f_data;

	switch (com) {
	case FIONBIO:
	case FIOASYNC:
		return (0);
	case FIONREAD: {
		struct nxnu_kev_msg *m;

		mtx_lock(&nxnu_kev_mtx);
		m = STAILQ_FIRST(&s->q);
		*(int *)data = m != NULL ? (int)m->len : 0;
		mtx_unlock(&nxnu_kev_mtx);
		return (0);
	}
	}
	if (IOCGROUP(com) == 'e') {
		switch (com & 0xff) {
		case 1:		/* SIOCGKEVID */
			mtx_lock(&nxnu_kev_mtx);
			*(uint32_t *)data = nxnu_kev_id;
			mtx_unlock(&nxnu_kev_mtx);
			return (0);
		case 2:		/* SIOCSKEVFILT */
			mtx_lock(&nxnu_kev_mtx);
			s->filt = *(struct nxnu_kev_request *)data;
			mtx_unlock(&nxnu_kev_mtx);
			return (0);
		case 3:		/* SIOCGKEVFILT */
			mtx_lock(&nxnu_kev_mtx);
			*(struct nxnu_kev_request *)data = s->filt;
			mtx_unlock(&nxnu_kev_mtx);
			return (0);
		}
	}
	return (ENOTTY);
}

static int
nxnu_kev_poll(struct file *fp, int events, struct ucred *cred, struct thread *td)
{
	struct nxnu_kev_sock *s = fp->f_data;
	int revents = 0;

	mtx_lock(&nxnu_kev_mtx);
	if ((events & (POLLIN | POLLRDNORM)) != 0) {
		if (!STAILQ_EMPTY(&s->q))
			revents |= events & (POLLIN | POLLRDNORM);
		else
			selrecord(td, &s->si);
	}
	revents |= events & (POLLOUT | POLLWRNORM);
	mtx_unlock(&nxnu_kev_mtx);
	return (revents);
}

static int
nxnu_kev_kqread(struct knote *kn, long hint)
{
	struct nxnu_kev_sock *s = kn->kn_hook;
	struct nxnu_kev_msg *m = STAILQ_FIRST(&s->q);

	kn->kn_data = m != NULL ? m->len : 0;
	return (m != NULL);
}

static void
nxnu_kev_kqdetach(struct knote *kn)
{
	struct nxnu_kev_sock *s = kn->kn_hook;

	knlist_remove(&s->si.si_note, kn, 0);
}

static const struct filterops nxnu_kev_filtops = {
	.f_isfd = 1,
	.f_detach = nxnu_kev_kqdetach,
	.f_event = nxnu_kev_kqread,
};

static int
nxnu_kev_kqfilter(struct file *fp, struct knote *kn)
{
	struct nxnu_kev_sock *s = fp->f_data;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	kn->kn_fop = &nxnu_kev_filtops;
	kn->kn_hook = s;
	mtx_lock(&nxnu_kev_mtx);
	knlist_add(&s->si.si_note, kn, 1);
	mtx_unlock(&nxnu_kev_mtx);
	return (0);
}

static int
nxnu_kev_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{
	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFSOCK;
	return (0);
}

static int
nxnu_kev_close(struct file *fp, struct thread *td)
{
	struct nxnu_kev_sock *s = fp->f_data;
	struct nxnu_kev_msg *m;

	fp->f_data = NULL;
	mtx_lock(&nxnu_kev_mtx);
	s->closing = true;
	LIST_REMOVE(s, link);
	while ((m = STAILQ_FIRST(&s->q)) != NULL) {
		STAILQ_REMOVE_HEAD(&s->q, link);
		free(m, M_NXNU_KEV);
	}
	knlist_clear(&s->si.si_note, 1);
	mtx_unlock(&nxnu_kev_mtx);
	seldrain(&s->si);
	knlist_destroy(&s->si.si_note);
	free(s, M_NXNU_KEV);
	return (0);
}

static int nxnu_kev_chmod(struct file *fp, mode_t mode, struct ucred *cred, struct thread *td) { return (EINVAL); }
static int nxnu_kev_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *cred, struct thread *td) { return (EINVAL); }
static int nxnu_kev_seek(struct file *fp, off_t offset, int whence, struct thread *td) { return (ESPIPE); }

static int
nxnu_kev_fill_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{
	kif->kf_type = KF_TYPE_NONE;
	return (0);
}

static void
nxnu_kev_init_ops(void)
{
	nxnu_kev_fileops.fo_read = nxnu_kev_read;
	nxnu_kev_fileops.fo_write = nxnu_kev_write;
	nxnu_kev_fileops.fo_truncate = nxnu_kev_truncate;
	nxnu_kev_fileops.fo_ioctl = nxnu_kev_ioctl;
	nxnu_kev_fileops.fo_poll = nxnu_kev_poll;
	nxnu_kev_fileops.fo_kqfilter = nxnu_kev_kqfilter;
	nxnu_kev_fileops.fo_stat = nxnu_kev_stat;
	nxnu_kev_fileops.fo_close = nxnu_kev_close;
	nxnu_kev_fileops.fo_chmod = nxnu_kev_chmod;
	nxnu_kev_fileops.fo_chown = nxnu_kev_chown;
	nxnu_kev_fileops.fo_sendfile = invfo_sendfile;
	nxnu_kev_fileops.fo_seek = nxnu_kev_seek;
	nxnu_kev_fileops.fo_fill_kinfo = nxnu_kev_fill_kinfo;
}

/* the first socket makes the connection to the events of FreeBSD */
static void
nxnu_kev_register(void)
{
	if (nxnu_kev_registered)
		return;
	nxnu_kev_registered = true;
	nxnu_kev_init_ops();
	nxnu_kev_tags[0] = EVENTHANDLER_REGISTER(ifnet_arrival_event, nxnu_ev_arrival, NULL, EVENTHANDLER_PRI_ANY);
	nxnu_kev_tags[1] = EVENTHANDLER_REGISTER(ifnet_departure_event, nxnu_ev_departure, NULL, EVENTHANDLER_PRI_ANY);
	nxnu_kev_tags[2] = EVENTHANDLER_REGISTER(ifnet_link_event, nxnu_ev_link, NULL, EVENTHANDLER_PRI_ANY);
	nxnu_kev_tags[3] = EVENTHANDLER_REGISTER(ifnet_event, nxnu_ev_ifevent, NULL, EVENTHANDLER_PRI_ANY);
	nxnu_kev_tags[4] = EVENTHANDLER_REGISTER(ifaddr_event_ext, nxnu_ev_ifaddr, NULL, EVENTHANDLER_PRI_ANY);
}

/* the module goes away: drop the handlers (called when the module unloads) */
void
nxnu_kev_unregister(void)
{
	if (!nxnu_kev_registered)
		return;
	EVENTHANDLER_DEREGISTER(ifnet_arrival_event, nxnu_kev_tags[0]);
	EVENTHANDLER_DEREGISTER(ifnet_departure_event, nxnu_kev_tags[1]);
	EVENTHANDLER_DEREGISTER(ifnet_link_event, nxnu_kev_tags[2]);
	EVENTHANDLER_DEREGISTER(ifnet_event, nxnu_kev_tags[3]);
	EVENTHANDLER_DEREGISTER(ifaddr_event_ext, nxnu_kev_tags[4]);
	nxnu_kev_registered = false;
}

/*
 * socket(PF_SYSTEM, type, protocol): SYSPROTO_EVENT (1) with SOCK_RAW is the kernel event socket; SYSPROTO_CONTROL (2) (the control sockets: utun, necp, network statistics)
 * is not done yet.  Returns the descriptor in td_retval[0].
 */
int
nxnu_socket_system(struct thread *td, int type, int proto)
{
	struct nxnu_kev_sock *s;
	struct file *fp;
	int error, fd;

	if (proto == 2 && type == SOCK_DGRAM)		/* SYSPROTO_CONTROL: the network agent control only (net_xnu_agent.c) */
		return (nxnu_agent_socket(td));
	if (proto != 1)
		return (EPROTONOSUPPORT);
	if (type != SOCK_RAW)
		return (EPROTOTYPE);
	nxnu_kev_register();
	s = malloc(sizeof(*s), M_NXNU_KEV, M_WAITOK | M_ZERO);
	STAILQ_INIT(&s->q);
	knlist_init_mtx(&s->si.si_note, &nxnu_kev_mtx);
	if ((error = falloc(td, &fp, &fd, 0)) != 0) {
		knlist_destroy(&s->si.si_note);
		free(s, M_NXNU_KEV);
		return (error);
	}
	mtx_lock(&nxnu_kev_mtx);
	LIST_INSERT_HEAD(&nxnu_kev_socks, s, link);
	mtx_unlock(&nxnu_kev_mtx);
	finit(fp, FREAD | FWRITE, DTYPE_NONE, s, &nxnu_kev_fileops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	return (0);
}

/* is the descriptor one of ours (so that setsockopt and the like can be accepted) */
bool
nxnu_is_kev(struct thread *td, int fd)
{
	struct file *fp;
	cap_rights_t rights;
	bool r;

	if (fget(td, fd, cap_rights_init_one(&rights, CAP_READ), &fp) != 0)
		return (false);
	r = fp->f_ops == &nxnu_kev_fileops;
	fdrop(fp, td);
	return (r);
}

/* recv, recvfrom and recvmsg on the event socket: a read of one message */
int
nxnu_kev_recv(struct thread *td, int fd, void *buf, size_t len)
{
	struct iovec iov = { .iov_base = buf, .iov_len = len };
	struct uio auio = { .uio_iov = &iov, .uio_iovcnt = 1, .uio_resid = len, .uio_segflg = UIO_USERSPACE, .uio_rw = UIO_READ, .uio_td = td };

	return (kern_readv(td, fd, &auio));
}

int
nxnu_kev_recvmsg(struct thread *td, int fd, void *umsg)
{
	struct msghdr msg;
	struct iovec *iov;
	struct uio auio;
	int error;

	if ((error = copyin(umsg, &msg, sizeof(msg))) != 0)
		return (error);
	if ((error = copyiniov(msg.msg_iov, msg.msg_iovlen, &iov, EMSGSIZE)) != 0)
		return (error);
	auio.uio_iov = iov;
	auio.uio_iovcnt = msg.msg_iovlen;
	auio.uio_segflg = UIO_USERSPACE;
	auio.uio_rw = UIO_READ;
	auio.uio_td = td;
	auio.uio_offset = 0;
	auio.uio_resid = 0;
	{
		int i;

		for (i = 0; i < msg.msg_iovlen; i++)
			auio.uio_resid += iov[i].iov_len;
	}
	error = kern_readv(td, fd, &auio);
	free(iov, M_IOV);
	return (error);
}
