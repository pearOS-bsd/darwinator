/*
 * net_xnu_ioctl.c: the socket ioctls of XNU's network stack (group 'i': SIOCGIFFLAGS, SIOCGIFCONF, SIOCAIFADDR, SIOCGIFMEDIA, SIOCGIFINFO_IN6 ...), answered from FreeBSD's.
 *
 * The request numbers carry the size of the argument (_IOWR('i', 17, struct ifreq)): XNU's struct ifreq is 32 bytes, FreeBSD's 40, so a Darwin request number is never a
 * FreeBSD one even when the 'i' and the number are equal, and a Darwin program that reaches FreeBSD's ioctl gets ENOTTY or a wrong answer.  Every request that Apple's
 * ifconfig, netstat, route, scutil and configd make is translated here: the Darwin structure is read, the interface is looked up (or FreeBSD's ioctl is called with the structure of
 * FreeBSD), and the answer is made in XNU's form.  What FreeBSD has no state for (the "functional type", the link quality metric, the Wake-on-LAN flags ...) answers with what
 * macOS 26.7.2 answers on an Ethernet interface or on the loopback (src/net_xnu_ifreq_tab.h, made by tests/net/gen-ifreq-table.py from ioprobe runs on the Mac).
 * Numbers and layouts: xnu bsd/sys/sockio.h, net/if.h, netinet6/in6_var.h (APSL 2.0, numbers only) and tests/net/layout.mac.txt.
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/capsicum.h>
#include <sys/ioccom.h>
#include <sys/jail.h>
#include <sys/epoch.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/vnet.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>

#include "darwinator.h"
#include "darwin_abi.h"
#include "net_xnu.h"
#include "net_xnu_ifreq_tab.h"

static MALLOC_DEFINE(M_NXNU_IO, "darwin_netxnuio", "darwinator XNU network ioctl");

SYSCTL_DECL(_kern_darwinator);
static int nxnu_net_trace;
SYSCTL_INT(_kern_darwinator, OID_AUTO, net_trace, CTLFLAG_RW, &nxnu_net_trace, 0, "1: log every Darwin interface ioctl that is not translated, 2: every one");

#define	NXNU_IFNAMSIZ	16

/* struct ifreq of XNU: 32 bytes */
struct nxnu_ifreq {
	char		ifr_name[NXNU_IFNAMSIZ];
	union {
		struct sockaddr	addr;
		short		flags;
		int		metric, mtu, phys, media, intval;
		uint8_t		raw[16];
	} u;
};

/* struct ifdevmtu / ifkpi are inside the union; the commands that need them use raw bytes */
struct nxnu_ifaliasreq {		/* 64 */
	char		ifra_name[NXNU_IFNAMSIZ];
	struct sockaddr_in addr, broadaddr, mask;
};

struct nxnu_ifconf {			/* 12 (packed to 4) */
	int32_t		ifc_len;
	uint64_t	cbuf;
} __attribute__((packed, aligned(4)));

struct nxnu_ifmediareq {		/* 44 (packed to 4) */
	char		ifm_name[NXNU_IFNAMSIZ];
	int32_t		ifm_current, ifm_mask, ifm_status, ifm_active, ifm_count;
	uint64_t	ifm_ulist;
} __attribute__((packed, aligned(4)));

struct nxnu_nd_ifinfo {
	uint32_t	linkmtu, maxmtu, basereachable, reachable, retrans, flags;
	int32_t		recalctm;
	uint8_t		chlim, receivedra, randomseed0[8], randomseed1[8], randomid[8];
};

struct nxnu_in6_ndireq {		/* 72: also in6_ondireq */
	char		ifname[NXNU_IFNAMSIZ];
	struct nxnu_nd_ifinfo ndi;
};

/* XNU's IFCAP_* */
#define	NXNU_IFCAP_RXCSUM	0x00001
#define	NXNU_IFCAP_TXCSUM	0x00002
#define	NXNU_IFCAP_VLAN_MTU	0x00004
#define	NXNU_IFCAP_VLAN_HWTAGGING 0x00008
#define	NXNU_IFCAP_JUMBO_MTU	0x00010
#define	NXNU_IFCAP_TSO4		0x00020
#define	NXNU_IFCAP_TSO6		0x00040
#define	NXNU_IFCAP_LRO		0x00080

/* the 'i' requests of XNU (the number; the direction and size are in the request) */
enum {
	NI_SIOCSIFFLAGS = 16, NI_SIOCGIFFLAGS = 17, NI_SIOCSIFBRDADDR = 19, NI_SIOCSIFNETMASK = 22, NI_SIOCGIFMETRIC = 23, NI_SIOCSIFMETRIC = 24,
	NI_SIOCDIFADDR = 25, NI_SIOCAIFADDR = 26, NI_SIOCGIFADDR = 33, NI_SIOCGIFDSTADDR = 34, NI_SIOCGIFBRDADDR = 35, NI_SIOCGIFCONF = 36,
	NI_SIOCGIFNETMASK = 37, NI_SIOCADDMULTI = 49, NI_SIOCDELMULTI = 50, NI_SIOCGIFMTU = 51, NI_SIOCSIFMTU = 52, NI_SIOCGIFMEDIA = 56,
	NI_SIOCSIFMEDIA = 55, NI_SIOCSIFLLADDR = 60, NI_SIOCGIFDEVMTU = 68, NI_SIOCGIFXMEDIA = 72, NI_SIOCGIFAFLAG_IN6 = 73, NI_SIOCGIFINFO_IN6 = 76,
	NI_SIOCGIFALIFETIME_IN6 = 81, NI_SIOCGIFSTAT_IN6 = 83, NI_SIOCGIFSTAT_ICMP6 = 84, NI_SIOCGIFCAP = 91, NI_SIOCSIFCAP = 90, NI_SIOCIFCREATE = 120,
	NI_SIOCIFDESTROY = 121, NI_SIOCIFCREATE2 = 122, NI_SIOCGIFLLADDR = 158, NI_SIOCGIFTYPE = 159, NI_SIOCGIFEFLAGS = 142, NI_SIOCGIFFUNCTIONALTYPE = 173,
	NI_SIOCSIFINFO_FLAGS = 87,
};

static void
nxnu_trace(struct thread *td, const char *what, u_long com, int error)
{
	if (nxnu_net_trace)
		printf("darwinator: %s[%d]: net ioctl %s %#lx (group %c num %lu size %lu) -> %d\n", td->td_proc->p_comm, td->td_proc->p_pid, what, com,
		    (char)IOCGROUP(com), com & 0xff, IOCPARM_LEN(com), error);
}

/* the interface flags a program of XNU sees */
static int
nxnu_ifp_flags(struct ifnet *ifp)
{
	int f = (ifp->if_flags | ifp->if_drv_flags) & 0xffff;

	if (ifp->if_type == IFT_ETHER)
		f |= 0x20;
	return (f);
}

static uint32_t
nxnu_caps_from_bsd(int c)
{
	uint32_t d = 0;

	if (c & IFCAP_RXCSUM)		d |= NXNU_IFCAP_RXCSUM;
	if (c & IFCAP_TXCSUM)		d |= NXNU_IFCAP_TXCSUM;
	if (c & IFCAP_VLAN_MTU)		d |= NXNU_IFCAP_VLAN_MTU;
	if (c & IFCAP_VLAN_HWTAGGING)	d |= NXNU_IFCAP_VLAN_HWTAGGING;
	if (c & IFCAP_JUMBO_MTU)	d |= NXNU_IFCAP_JUMBO_MTU;
	if (c & IFCAP_TSO4)		d |= NXNU_IFCAP_TSO4;
	if (c & IFCAP_TSO6)		d |= NXNU_IFCAP_TSO6;
	if (c & IFCAP_LRO)		d |= NXNU_IFCAP_LRO;
	return (d);
}

static int
nxnu_caps_to_bsd(uint32_t d)
{
	int c = 0;

	if (d & NXNU_IFCAP_RXCSUM)	c |= IFCAP_RXCSUM;
	if (d & NXNU_IFCAP_TXCSUM)	c |= IFCAP_TXCSUM;
	if (d & NXNU_IFCAP_VLAN_MTU)	c |= IFCAP_VLAN_MTU;
	if (d & NXNU_IFCAP_VLAN_HWTAGGING) c |= IFCAP_VLAN_HWTAGGING;
	if (d & NXNU_IFCAP_JUMBO_MTU)	c |= IFCAP_JUMBO_MTU;
	if (d & NXNU_IFCAP_TSO4)	c |= IFCAP_TSO4;
	if (d & NXNU_IFCAP_TSO6)	c |= IFCAP_TSO6;
	if (d & NXNU_IFCAP_LRO)		c |= IFCAP_LRO;
	return (c);
}

/* the netmask of an AF_INET address as XNU writes it: cut after the last non-zero byte */
static void
nxnu_sin_mask(struct sockaddr_in *sin)
{
	const uint8_t *a = (const uint8_t *)&sin->sin_addr;
	int i;

	for (i = 3; i >= 0 && a[i] == 0; i--)
		;
	sin->sin_len = i < 0 ? 0 : 4 + i + 1;
}

/* The first address of a family on an interface (copied into *out, sockaddr_in or sockaddr_in6), by `which`: 0 address, 1 destination, 2 broadcast, 3 netmask */
static int
nxnu_ifa_get(struct ifnet *ifp, int family, int which, struct sockaddr_storage *out)
{
	struct epoch_tracker et;
	struct ifaddr *ifa;
	int error = EADDRNOTAVAIL;

	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
		struct sockaddr *sa = NULL;

		if (ifa->ifa_addr->sa_family != family)
			continue;
		switch (which) {
		case 0: sa = ifa->ifa_addr; break;
		case 1: sa = ifa->ifa_dstaddr; error = EINVAL; break;
		case 2: sa = ifa->ifa_broadaddr; error = EINVAL; break;
		case 3: sa = ifa->ifa_netmask; break;
		}
		if (sa == NULL || sa->sa_len == 0 || sa->sa_len > sizeof(*out)) {
			if (which == 1 || which == 2)
				error = EINVAL;
			break;
		}
		if (which == 1 && (ifp->if_flags & IFF_POINTOPOINT) == 0)
			break;
		if (which == 2 && (ifp->if_flags & IFF_BROADCAST) == 0)
			break;
		memset(out, 0, sizeof(*out));
		memcpy(out, sa, sa->sa_len);
		error = 0;
		break;
	}
	NET_EPOCH_EXIT(et);
	return (error);
}

static const struct nxnu_ifr_default *
nxnu_default_for(u_long com)
{
	u_int i;

	for (i = 0; i < nitems(nxnu_ifr_defaults); i++)
		if (nxnu_ifr_defaults[i].num == (com & 0xff) && nxnu_ifr_defaults[i].size == IOCPARM_LEN(com))
			return (&nxnu_ifr_defaults[i]);
	return (NULL);
}

/* ---- reads of struct ifreq ---- */

static int
nxnu_ifreq_get(struct thread *td, u_long com, struct nxnu_ifreq *r)
{
	struct ifnet *ifp;
	struct sockaddr_storage ss;
	const struct nxnu_ifr_default *d;
	char name[NXNU_IFNAMSIZ + 1];
	int error = 0;
	bool loop;

	memcpy(name, r->ifr_name, NXNU_IFNAMSIZ);
	name[NXNU_IFNAMSIZ] = '\0';
	ifp = ifunit_ref(name);
	if (ifp == NULL)
		return (ENXIO);
	loop = ifp->if_type == IFT_LOOP;
	switch (com & 0xff) {
	case NI_SIOCGIFFLAGS:
		memset(&r->u, 0, sizeof(r->u));
		r->u.flags = nxnu_ifp_flags(ifp);
		break;
	case NI_SIOCGIFMETRIC:
		memset(&r->u, 0, sizeof(r->u));
		r->u.metric = ifp->if_metric;
		break;
	case NI_SIOCGIFMTU:
		memset(&r->u, 0, sizeof(r->u));
		r->u.mtu = ifp->if_mtu;
		break;
	case NI_SIOCGIFDEVMTU:
		if (loop) {
			error = NXNU_EOPNOTSUPP;
			break;
		}
		memset(&r->u, 0, sizeof(r->u));
		((int *)r->u.raw)[0] = ifp->if_mtu;		/* ifdm_current, ifdm_min, ifdm_max */
		((int *)r->u.raw)[1] = 46;
		((int *)r->u.raw)[2] = ifp->if_mtu;
		break;
	case NI_SIOCGIFADDR:
	case NI_SIOCGIFDSTADDR:
	case NI_SIOCGIFBRDADDR:
	case NI_SIOCGIFNETMASK:
		error = nxnu_ifa_get(ifp, AF_INET, (com & 0xff) == NI_SIOCGIFADDR ? 0 : (com & 0xff) == NI_SIOCGIFDSTADDR ? 1 : (com & 0xff) == NI_SIOCGIFBRDADDR ? 2 : 3, &ss);
		if (error == 0) {
			if ((com & 0xff) == NI_SIOCGIFNETMASK)
				nxnu_sin_mask((struct sockaddr_in *)&ss);
			memset(&r->u, 0, sizeof(r->u));
			memcpy(&r->u, &ss, MIN(ss.ss_len ? ss.ss_len : sizeof(struct sockaddr_in), sizeof(r->u)));
		}
		break;
	case NI_SIOCGIFLLADDR: {
		struct sockaddr_dl *sdl;
		struct epoch_tracker et;

		if (loop) {
			error = EADDRNOTAVAIL;
			break;
		}
		memset(&r->u, 0, sizeof(r->u));
		NET_EPOCH_ENTER(et);
		sdl = (struct sockaddr_dl *)ifp->if_addr->ifa_addr;
		if (sdl->sdl_alen == 0 || sdl->sdl_alen > 6) {
			error = EADDRNOTAVAIL;
		} else {
			r->u.raw[0] = sdl->sdl_alen;		/* sa_len */
			r->u.raw[1] = AF_LINK;
			memcpy(&r->u.raw[2], LLADDR(sdl), sdl->sdl_alen);
		}
		NET_EPOCH_EXIT(et);
		break;
	}
	case NI_SIOCGIFTYPE:
		memset(&r->u, 0, sizeof(r->u));
		((uint32_t *)r->u.raw)[0] = ifp->if_type;
		((uint32_t *)r->u.raw)[1] = loop ? 1 : ifp->if_type == IFT_ETHER ? 2 : 0;	/* family, subfamily as XNU names them (IFRTYPE_FAMILY_*) */
		break;
	case NI_SIOCGIFFUNCTIONALTYPE:
		memset(&r->u, 0, sizeof(r->u));
		((uint32_t *)r->u.raw)[0] = loop ? 1 : ifp->if_type == IFT_ETHER ? 2 : 0;
		break;
	case NI_SIOCGIFCAP:
		memset(&r->u, 0, sizeof(r->u));
		if (loop) {
			((uint32_t *)r->u.raw)[0] = 0x1203;
			((uint32_t *)r->u.raw)[1] = 0x1203;
		} else {
			((uint32_t *)r->u.raw)[0] = nxnu_caps_from_bsd(ifp->if_capabilities);
			((uint32_t *)r->u.raw)[1] = nxnu_caps_from_bsd(ifp->if_capenable);
		}
		break;
	case NI_SIOCGIFEFLAGS:
		d = nxnu_default_for(com);
		memset(&r->u, 0, sizeof(r->u));
		if (d != NULL)
			memcpy(r->u.raw, loop ? d->loop : d->ether, 8);
		break;
	default:
		d = nxnu_default_for(com);
		if (d == NULL) {
			error = ENOTTY;
			break;
		}
		if ((loop ? d->loop_err : d->ether_err) != 0) {
			error = loop ? d->loop_err : d->ether_err;
			break;
		}
		memset(&r->u, 0, sizeof(r->u));
		memcpy(r->u.raw, loop ? d->loop : d->ether, 16);
		break;
	}
	if_rele(ifp);
	return (error);
}

/* ---- struct ifreq writes: the ones with a FreeBSD counterpart of the same meaning ---- */

static int
nxnu_ifreq_set(struct thread *td, int fd, u_long com, struct nxnu_ifreq *r)
{
	struct ifreq ifr;
	u_long bcom;
	int error;

	memset(&ifr, 0, sizeof(ifr));
	memcpy(ifr.ifr_name, r->ifr_name, NXNU_IFNAMSIZ);
	switch (com & 0xff) {
	case NI_SIOCSIFFLAGS: {
		struct ifnet *ifp;
		char name[NXNU_IFNAMSIZ + 1];
		int f;

		memcpy(name, r->ifr_name, NXNU_IFNAMSIZ);
		name[NXNU_IFNAMSIZ] = '\0';
		if ((ifp = ifunit_ref(name)) == NULL)
			return (ENXIO);
		f = (ifp->if_flags | ifp->if_drv_flags) & 0xffff0000;	/* the high bits stay (FreeBSD's own) */
		if_rele(ifp);
		(void)f;
		ifr.ifr_flags = (short)(r->u.flags & 0xffff & ~0x20);	/* SMART is not a flag here */
		ifr.ifr_flagshigh = 0;
		bcom = SIOCSIFFLAGS;
		break;
	}
	case NI_SIOCSIFMTU:
		ifr.ifr_mtu = r->u.mtu;
		bcom = SIOCSIFMTU;
		break;
	case NI_SIOCSIFMETRIC:
		ifr.ifr_metric = r->u.metric;
		bcom = SIOCSIFMETRIC;
		break;
	case NI_SIOCSIFNETMASK:
	case NI_SIOCSIFBRDADDR: {
		struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;

		memset(sin, 0, sizeof(*sin));
		memcpy(sin, &r->u.addr, MIN(r->u.addr.sa_len ? r->u.addr.sa_len : sizeof(*sin), sizeof(*sin)));
		sin->sin_len = sizeof(*sin);
		sin->sin_family = AF_INET;
		bcom = (com & 0xff) == NI_SIOCSIFNETMASK ? SIOCSIFNETMASK : SIOCSIFBRDADDR;
		break;
	}
	case NI_SIOCDIFADDR: {
		struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;

		memset(sin, 0, sizeof(*sin));
		memcpy(sin, &r->u.addr, MIN(r->u.addr.sa_len ? r->u.addr.sa_len : sizeof(*sin), sizeof(*sin)));
		sin->sin_len = sizeof(*sin);
		bcom = SIOCDIFADDR;
		break;
	}
	case NI_SIOCADDMULTI:
	case NI_SIOCDELMULTI:
		memcpy(&ifr.ifr_addr, &r->u.addr, MIN(sizeof(ifr.ifr_addr), sizeof(r->u.addr)));
		bcom = (com & 0xff) == NI_SIOCADDMULTI ? SIOCADDMULTI : SIOCDELMULTI;
		break;
	case NI_SIOCSIFCAP:
		ifr.ifr_reqcap = nxnu_caps_to_bsd(((uint32_t *)r->u.raw)[0]);
		bcom = SIOCSIFCAP;
		break;
	default:
		return (ENOTTY);
	}
	error = kern_ioctl(td, fd, bcom, (caddr_t)&ifr);
	return (error);
}

/* ---- SIOCGIFCONF ---- */

static int
nxnu_ifconf(struct thread *td, struct nxnu_ifconf *ifc)
{
	struct epoch_tracker et;
	struct ifnet *ifp;
	struct ifaddr *ifa;
	char *kbuf, *p;
	size_t cap = ifc->ifc_len > 0 ? (size_t)ifc->ifc_len : 0, used = 0, want = 0;
	int error;

	if (cap > (1u << 20))
		cap = 1u << 20;
	kbuf = malloc(cap + 1, M_NXNU_IO, M_WAITOK | M_ZERO);
	p = kbuf;
	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link) {
		CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
			struct sockaddr *sa = ifa->ifa_addr;
			size_t sz;
			struct nxnu_ifreq r;

			if (sa->sa_family != AF_INET && sa->sa_family != AF_LINK)
				continue;
			sz = NXNU_IFNAMSIZ + MAX((size_t)sa->sa_len, sizeof(r.u));
			want += sz;
			if (used + sz > cap)
				continue;
			memset(p, 0, sz);
			strlcpy(p, ifp->if_xname, NXNU_IFNAMSIZ);
			memcpy(p + NXNU_IFNAMSIZ, sa, sa->sa_len);
			p += sz;
			used += sz;
		}
	}
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	if (ifc->cbuf == 0)
		ifc->ifc_len = want;
	else {
		error = copyout(kbuf, (void *)(uintptr_t)ifc->cbuf, used);
		ifc->ifc_len = used;
		free(kbuf, M_NXNU_IO);
		return (error);
	}
	free(kbuf, M_NXNU_IO);
	return (0);
}

/* ---- media ---- */

static int
nxnu_media(struct thread *td, int fd, u_long com, void *uaddr)
{
	struct nxnu_ifmediareq m;
	struct ifmediareq bm;
	int error, list[8], n;

	if ((error = copyin(uaddr, &m, sizeof(m))) != 0)
		return (error);
	memset(&bm, 0, sizeof(bm));
	memcpy(bm.ifm_name, m.ifm_name, NXNU_IFNAMSIZ);
	bm.ifm_count = 0;
	error = kern_ioctl(td, fd, SIOCGIFMEDIA, (caddr_t)&bm);
	if (error != 0)
		return (error);
	(void)list;
	(void)n;
	/* subtypes of FreeBSD that XNU names differently become "autoselect"; the type (Ethernet 0x20) and the duplex bit are the same */
	m.ifm_current = IFM_ETHER | IFM_AUTO | (bm.ifm_active & IFM_FDX) | ((bm.ifm_active & IFM_FDX) != 0 ? 0x400000 : 0);
	m.ifm_mask = bm.ifm_mask;
	m.ifm_status = bm.ifm_status;
	m.ifm_active = IFM_ETHER | IFM_AUTO | (bm.ifm_active & IFM_FDX);
	if ((bm.ifm_active & IFM_FDX) != 0)
		m.ifm_active |= 0x400000;			/* IFM_FLOW: "flow-control", as the Mac's virtual NIC shows */
	m.ifm_count = 1;
	if (m.ifm_ulist != 0) {
		int one = IFM_ETHER | IFM_AUTO;

		if ((error = copyout(&one, (void *)(uintptr_t)m.ifm_ulist, sizeof(one))) != 0)
			return (error);
	}
	(void)com;
	return (copyout(&m, uaddr, sizeof(m)));
}

/* ---- IPv6 ---- */

static uint32_t
nxnu_nd6_flags_from_bsd(uint32_t f)
{
	uint32_t d = f & 0x1f;		/* PERFORMNUD, ACCEPT_RTADV, PREFER_SOURCE, IFDISABLED, DONT_SET_IFROUTE are the same */

	if ((f & ND6_IFF_NO_DAD) == 0)
		d |= 0x200;			/* ND6_IFF_DAD */
	return (d);
}

static int
nxnu_ifinfo6(struct thread *td, int fd, u_long com, void *uaddr)
{
	struct nxnu_in6_ndireq m;
	struct in6_ndireq b;
	int error;

	if ((error = copyin(uaddr, &m, sizeof(m))) != 0)
		return (error);
	memset(&b, 0, sizeof(b));
	memcpy(b.ifname, m.ifname, NXNU_IFNAMSIZ);
	error = kern_ioctl(td, fd, SIOCGIFINFO_IN6, (caddr_t)&b);
	if (error != 0)
		return (error);
	memset(&m.ndi, 0, sizeof(m.ndi));
	m.ndi.linkmtu = b.ndi.linkmtu;
	m.ndi.maxmtu = b.ndi.maxmtu;
	m.ndi.basereachable = b.ndi.basereachable;
	m.ndi.reachable = b.ndi.reachable;
	m.ndi.retrans = b.ndi.retrans;
	m.ndi.flags = nxnu_nd6_flags_from_bsd(b.ndi.flags);
	m.ndi.recalctm = b.ndi.recalctm;
	m.ndi.chlim = b.ndi.chlim;
	(void)com;
	return (copyout(&m, uaddr, sizeof(m)));
}

/* an in6_ifreq of XNU (288 bytes) with a sockaddr_in6 at 16: for the requests that ask about one address of the interface */
static int
nxnu_in6_ifreq(struct thread *td, int fd, u_long com, void *uaddr)
{
	uint8_t buf[288];
	struct in6_ifreq b;
	u_long bcom;
	int error;

	if (IOCPARM_LEN(com) != sizeof(buf))
		return (ENOTTY);
	if ((error = copyin(uaddr, buf, sizeof(buf))) != 0)
		return (error);
	memset(&b, 0, sizeof(b));
	memcpy(b.ifr_name, buf, NXNU_IFNAMSIZ);
	memcpy(&b.ifr_ifru, buf + 16, sizeof(struct sockaddr_in6));
	if (b.ifr_ifru.ifru_addr.sin6_family == NXNU_AF_INET6)
		b.ifr_ifru.ifru_addr.sin6_family = AF_INET6;
	if (b.ifr_ifru.ifru_addr.sin6_len != 0) {		/* the scope of a link-local address is in the address on XNU */
		struct in6_addr *a = &b.ifr_ifru.ifru_addr.sin6_addr;

		if (IN6_IS_ADDR_LINKLOCAL(a) && (a->s6_addr[2] != 0 || a->s6_addr[3] != 0)) {
			b.ifr_ifru.ifru_addr.sin6_scope_id = (a->s6_addr[2] << 8) | a->s6_addr[3];
			a->s6_addr[2] = a->s6_addr[3] = 0;
		}
	}
	switch (com & 0xff) {
	case NI_SIOCGIFAFLAG_IN6:	bcom = SIOCGIFAFLAG_IN6; break;
	case NI_SIOCGIFALIFETIME_IN6:	bcom = SIOCGIFALIFETIME_IN6; break;
	case NI_SIOCGIFSTAT_IN6:	bcom = SIOCGIFSTAT_IN6; break;
	case NI_SIOCGIFSTAT_ICMP6:	bcom = SIOCGIFSTAT_ICMP6; break;
	default:
		return (ENOTTY);
	}
	error = kern_ioctl(td, fd, bcom, (caddr_t)&b);
	if (error != 0)
		return (error);
	switch (com & 0xff) {
	case NI_SIOCGIFAFLAG_IN6:
		memset(buf + 16, 0, sizeof(buf) - 16);
		*(int *)(buf + 16) = b.ifr_ifru.ifru_flags6;
		break;
	case NI_SIOCGIFALIFETIME_IN6:
		memset(buf + 16, 0, sizeof(buf) - 16);
		memcpy(buf + 16, &b.ifr_ifru.ifru_lifetime, sizeof(b.ifr_ifru.ifru_lifetime));
		break;
	case NI_SIOCGIFSTAT_IN6:
		memset(buf + 16, 0, sizeof(buf) - 16);
		memcpy(buf + 16, &b.ifr_ifru.ifru_stat, MIN(sizeof(b.ifr_ifru.ifru_stat), sizeof(buf) - 16));
		break;
	case NI_SIOCGIFSTAT_ICMP6:
		memset(buf + 16, 0, sizeof(buf) - 16);
		memcpy(buf + 16, &b.ifr_ifru.ifru_icmp6stat, MIN(sizeof(b.ifr_ifru.ifru_icmp6stat), sizeof(buf) - 16));
		break;
	}
	return (copyout(buf, uaddr, sizeof(buf)));
}

/* ---- struct ifaliasreq: SIOCAIFADDR (add an IPv4 address) ---- */

static int
nxnu_aifaddr(struct thread *td, int fd, void *uaddr)
{
	struct nxnu_ifaliasreq m;
	struct in_aliasreq b;
	int error;

	if ((error = copyin(uaddr, &m, sizeof(m))) != 0)
		return (error);
	memset(&b, 0, sizeof(b));
	memcpy(b.ifra_name, m.ifra_name, NXNU_IFNAMSIZ);
	memcpy(&b.ifra_addr, &m.addr, sizeof(b.ifra_addr));
	memcpy(&b.ifra_broadaddr, &m.broadaddr, sizeof(b.ifra_broadaddr));
	memcpy(&b.ifra_mask, &m.mask, sizeof(b.ifra_mask));
	b.ifra_addr.sin_len = b.ifra_broadaddr.sin_len = b.ifra_mask.sin_len = sizeof(struct sockaddr_in);
	if (m.broadaddr.sin_family == 0)
		b.ifra_broadaddr.sin_len = 0;
	return (kern_ioctl(td, fd, SIOCAIFADDR, (caddr_t)&b));
}

/* ---- the entry point ---- */

/*
 * The requests with which configd's IPConfiguration (and IPMonitor) set an interface up.  On XNU IPv4 and IPv6 are attached to an interface on request; FreeBSD has them
 * attached from the start, so attaching (and arming the ARP of an IPv4 link-local address) succeeds as it does there.  What FreeBSD does have a switch for is applied:
 * SIOCPROTOATTACH_IN6 / SIOCLL_START turn IPv6 on (IFDISABLED off, AUTO_LINKLOCAL on), SIOCAUTOCONF_START / _STOP the router advertisements, SIOCSIFINFO_FLAGS the
 * flags both kernels have.  Returns -1 for a request that is not one of these.
 */
static int
nxnu_attach(struct thread *td, int fd, u_long com, void *uaddr)
{
	struct in6_ndireq b;
	struct nxnu_in6_ndireq m;
	struct ifnet *ifp;
	char name[NXNU_IFNAMSIZ + 1];
	u_long op = com & 0xff, len = IOCPARM_LEN(com);
	uint32_t set = 0, clear = 0;
	int error;

	if (len == sizeof(struct nxnu_ifreq) && (op == 38 || op == 39 || op == 40 || op == 80 || op == 81 || op == 181))
		;	/* SIOCAUTOADDR, SIOCAUTONETMASK, SIOCARPIPLL, SIOCPROTOATTACH, SIOCPROTODETACH, SIOCSQOSMARKINGENABLED */
	else if ((len == 24 && op == 85) || (len == 40 && op == 174) || (len == 16 && op == 178))
		;	/* SIOCSDEFIFACE_IN6, SIOCSIFNETSIGNATURE, SIOCSIFORDER: kept by XNU for its own path choice, nothing here reads them */
	else if (len == 128 && (op == 110 || op == 130))
		set = ND6_IFF_AUTO_LINKLOCAL, clear = ND6_IFF_IFDISABLED;	/* SIOCPROTOATTACH_IN6, SIOCLL_START */
	else if (len == 128 && (op == 111 || op == 131))
		;	/* SIOCPROTODETACH_IN6, SIOCLL_STOP: the addresses stay FreeBSD's */
	else if (len == 288 && op == 132)
		set = ND6_IFF_ACCEPT_RTADV, clear = ND6_IFF_IFDISABLED;	/* SIOCAUTOCONF_START */
	else if (len == 288 && op == 133)
		clear = ND6_IFF_ACCEPT_RTADV;	/* SIOCAUTOCONF_STOP */
	else if (len != sizeof(m) || op != NI_SIOCSIFINFO_FLAGS)
		return (-1);
	if (priv_check(td, PRIV_NET_SETIFFLAGS) != 0)
		return (EPERM);
	if (op == 178)		/* struct if_order: a list of indexes, no name */
		return (0);
	memset(name, 0, sizeof(name));
	if ((error = copyin(uaddr, name, NXNU_IFNAMSIZ)) != 0)
		return (error);
	if ((ifp = ifunit_ref(name)) == NULL)
		return (ENXIO);
	if_rele(ifp);
	if (set == 0 && clear == 0 && op != NI_SIOCSIFINFO_FLAGS)
		return (0);
	memset(&b, 0, sizeof(b));
	memcpy(b.ifname, name, NXNU_IFNAMSIZ);
	if ((error = kern_ioctl(td, fd, SIOCGIFINFO_IN6, (caddr_t)&b)) != 0)
		return (error == EAFNOSUPPORT || error == EPFNOSUPPORT ? 0 : error);
	if (op == NI_SIOCSIFINFO_FLAGS && len == sizeof(m)) {
		const uint32_t both = ND6_IFF_PERFORMNUD | ND6_IFF_ACCEPT_RTADV | ND6_IFF_PREFER_SOURCE | ND6_IFF_IFDISABLED;	/* the same bits on both */

		if ((error = copyin(uaddr, &m, sizeof(m))) != 0)
			return (error);
		set = m.ndi.flags & both;
		clear = ~m.ndi.flags & both;
	}
	b.ndi.flags = (b.ndi.flags & ~clear) | set;
	/* a socket of another family has no such request: the interface keeps what it has */
	error = kern_ioctl(td, fd, SIOCSIFINFO_FLAGS, (caddr_t)&b);
	return (error);
}

/*
 * Called by darwin_ioctl for a request of group 'i'.  *handled says whether it was a request that belongs to the interface layer (then the answer is the result);
 * a request on a descriptor that is not a socket is left to the caller.
 */
int
nxnu_ioctl(struct thread *td, int fd, u_long com, void *uaddr, bool *handled)
{
	struct file *fp;
	cap_rights_t rights;
	struct nxnu_ifreq r;
	int error = 0;
	u_long op = com & 0xff;

	*handled = false;
	if (IOCGROUP(com) != 'i')
		return (0);
	if (fget(td, fd, cap_rights_init_one(&rights, CAP_IOCTL), &fp) != 0)
		return (0);
	if (fp->f_type != DTYPE_SOCKET) {
		fdrop(fp, td);
		return (0);
	}
	fdrop(fp, td);
	{
		bool agent;

		CURVNET_SET(TD_TO_VNET(td));
		error = nxnu_agent_ioctl(td, com, uaddr, &agent);
		CURVNET_RESTORE();
		if (agent) {
			*handled = true;
			return (error);
		}
	}
	*handled = true;
	if (op == NI_SIOCGIFXMEDIA && IOCPARM_LEN(com) != sizeof(struct nxnu_ifmediareq))	/* 72 is also SIOCGIFALTMTU, an ifreq: the table */
		op = 1000;
	CURVNET_SET(TD_TO_VNET(td));
	if ((error = nxnu_attach(td, fd, com, uaddr)) >= 0) {
		CURVNET_RESTORE();
		if (nxnu_net_trace > 1 || (error != 0 && nxnu_net_trace))
			nxnu_trace(td, "attach", com, error);
		return (error);
	}
	error = 0;
	switch (op) {
	case NI_SIOCGIFCONF: {
		struct nxnu_ifconf ifc;

		if (IOCPARM_LEN(com) != sizeof(ifc) || (error = copyin(uaddr, &ifc, sizeof(ifc))) != 0)
			break;
		if ((error = nxnu_ifconf(td, &ifc)) == 0)
			error = copyout(&ifc, uaddr, sizeof(ifc));
		break;
	}
	case NI_SIOCGIFMEDIA:
	case NI_SIOCGIFXMEDIA:
		error = nxnu_media(td, fd, com, uaddr);
		break;
	case NI_SIOCGIFINFO_IN6:
		error = nxnu_ifinfo6(td, fd, com, uaddr);
		break;
	case NI_SIOCGIFAFLAG_IN6:
	case NI_SIOCGIFALIFETIME_IN6:
	case NI_SIOCGIFSTAT_IN6:
	case NI_SIOCGIFSTAT_ICMP6:
		error = nxnu_in6_ifreq(td, fd, com, uaddr);
		break;
	case NI_SIOCIFCREATE:
	case NI_SIOCIFCREATE2:
	case NI_SIOCIFDESTROY: {
		struct ifreq b;

		if (IOCPARM_LEN(com) != sizeof(r) || (error = copyin(uaddr, &r, sizeof(r))) != 0)
			break;
		memset(&b, 0, sizeof(b));
		memcpy(b.ifr_name, r.ifr_name, NXNU_IFNAMSIZ);
		/* XNU's numbers 120 (create), 122 (create with data) and 121 (destroy) are FreeBSD's 122, 124 and 121 */
		error = kern_ioctl(td, fd, op == NI_SIOCIFCREATE ? SIOCIFCREATE : op == NI_SIOCIFCREATE2 ? SIOCIFCREATE2 : SIOCIFDESTROY, (caddr_t)&b);
		if (error == 0 && op != NI_SIOCIFDESTROY) {		/* the name that was made ("lo" became lo1) */
			memcpy(r.ifr_name, b.ifr_name, NXNU_IFNAMSIZ);
			error = copyout(&r, uaddr, sizeof(r));
		}
		break;
	}
	case NI_SIOCAIFADDR:
		if (IOCPARM_LEN(com) == sizeof(struct nxnu_ifaliasreq))
			error = nxnu_aifaddr(td, fd, uaddr);
		else
			error = ENOTTY;
		break;
	default:
		if (IOCPARM_LEN(com) == 288 && (com & IOC_INOUT) == IOC_INOUT) {	/* struct in6_ifreq: what XNU answers where FreeBSD has no state */
			const struct nxnu_ifr_default *d = nxnu_default_for(com);
			uint8_t buf[288];

			if (d == NULL) {
				error = ENOTTY;
				break;
			}
			if ((error = copyin(uaddr, buf, sizeof(buf))) != 0)
				break;
			if (d->ether_err != 0) {
				error = d->ether_err;
				break;
			}
			memcpy(buf + 16, d->ether, 16);
			error = copyout(buf, uaddr, sizeof(buf));
			break;
		}
		if (IOCPARM_LEN(com) != sizeof(r) || (com & IOC_INOUT) == 0) {
			error = ENOTTY;
			break;
		}
		if ((error = copyin(uaddr, &r, sizeof(r))) != 0)
			break;
		if ((com & IOC_IN) != 0 && (com & IOC_OUT) == 0) {	/* a set: _IOW */
			error = nxnu_ifreq_set(td, fd, com, &r);
		} else {
			error = nxnu_ifreq_get(td, com, &r);
			if (error == ENOTTY)
				error = nxnu_ifreq_set(td, fd, com, &r);
			else if (error == 0)
				error = copyout(&r, uaddr, sizeof(r));
		}
		break;
	}
	CURVNET_RESTORE();
	if (error == ENOTTY) {
		nxnu_trace(td, "NOT TRANSLATED", com, error);
		/* what XNU answers for a request of an interface that it does not have a feature for: ENOENT for a NAT64 prefix or a CLAT46 address (there is none), else EOPNOTSUPP */
		error = (op == 193 || op == 201) ? ENOENT : NXNU_EOPNOTSUPP;
	} else if (nxnu_net_trace > 1)
		nxnu_trace(td, "done", com, error);
	return (error);
}
