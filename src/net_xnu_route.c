/*
 * net_xnu_route.c: sysctl(CTL_NET, PF_ROUTE, ...) as XNU answers it, made out of what FreeBSD's routing socket sysctl returns.
 *
 * What a program of macOS asks for here: getifaddrs() of Libinfo (NET_RT_IFLIST), the getifmaddrs() and netstat -i / -g (NET_RT_IFLIST2), netstat -r (NET_RT_DUMP, NET_RT_DUMP2,
 * NET_RT_FLAGS), arp -a (NET_RT_FLAGS with RTF_LLINFO), route(8) and configd.  FreeBSD answers the same mib with messages of another size (rt_msghdr 152 bytes, if_data with
 * 64 bit counters), sockaddrs padded to 8 bytes instead of 4, AF_INET6 as 28 and the scope of a link-local address outside of the address; XNU's layout is in net_xnu.h.
 * Each message of FreeBSD's answer is rebuilt as XNU's message of the same meaning.
 *
 * Differences that are kept on purpose (measured on macOS 26.7.2): the netmask of an AF_INET address is cut after its last non-zero byte, an interface sockaddr_dl is at least 20
 * bytes, the scope of a link-local IPv6 address is in the address (fe80:5::1 for interface 5) and sin6_scope_id is 0, IFLIST2 sends the multicast addresses of an interface after
 * its unicast addresses as RTM_NEWMADDR2.
 * BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/jail.h>
#include <sys/epoch.h>
#include <sys/sysent.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/route.h>
#include <net/vnet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_var.h>
#include <netinet/udp.h>
#include <netinet/udp_var.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <net/if_mib.h>

#include "darwinator.h"
#include "net_xnu.h"

static MALLOC_DEFINE(M_NXNU, "darwin_netxnu", "darwinator XNU network translation");

#define	NXNU_ROUNDUP(a)		((a) > 0 ? (1 + (((a) - 1) | (sizeof(uint32_t) - 1))) : sizeof(uint32_t))
#define	BSD_SA_SIZE(sa)		((sa)->sa_len ? roundup((sa)->sa_len, sizeof(long)) : sizeof(long))

/* ---- flags ---- */

/* the flags of an interface: the low 16 bits are the same; FreeBSD's extra bits (IFF_PPROMISC, IFF_LOWER_UP ...) are not XNU's */
static int
nxnu_ifflags(int bsd, int type)
{
	int f = bsd & 0xffff;

	f &= ~IFF_DRV_OACTIVE | IFF_DRV_OACTIVE;
	if (type == IFT_ETHER)
		f |= 0x20;		/* IFF_NOTRAILERS, which ifconfig of XNU prints as SMART: set on every Ethernet interface of XNU */
	return (f);
}

uint32_t
nxnu_flags_from_bsd(int bsd)
{
	uint32_t f = bsd & (RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_DYNAMIC | RTF_MODIFIED | RTF_DONE | RTF_XRESOLVE | RTF_LLINFO | RTF_STATIC | RTF_BLACKHOLE |
	    RTF_PROTO2 | RTF_PROTO1 | RTF_BROADCAST | RTF_MULTICAST);

	return (f);
}

/* XNU's flags of a dump: a route to a destination on the link is a "cloning" route there, a default route through a gateway is "global" and clones per protocol */
static uint32_t
nxnu_route_flags(int bsd, bool is_default)
{
	uint32_t f = nxnu_flags_from_bsd(bsd);

	if ((f & (RTF_GATEWAY | RTF_HOST | RTF_LLINFO)) == 0)
		f |= NXNU_RTF_CLONING | RTF_STATIC;
	if (is_default && (f & RTF_GATEWAY) != 0)
		f |= NXNU_RTF_PRCLONING | NXNU_RTF_GLOBAL;
	return (f);
}

/* the flags that a program of XNU passes to NET_RT_FLAGS, as FreeBSD's */
static int
nxnu_flags_to_bsd(int d)
{
	return (d & (RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_DYNAMIC | RTF_MODIFIED | RTF_DONE | RTF_XRESOLVE | RTF_LLINFO | RTF_STATIC | RTF_BLACKHOLE |
	    RTF_PROTO2 | RTF_PROTO1 | RTF_BROADCAST | RTF_MULTICAST));
}

/* ---- sockaddrs ---- */

/* one sockaddr of FreeBSD to the form of XNU; returns the bytes written (a multiple of 4) */
static size_t
nxnu_sa_out(const struct sockaddr *sa, int rtax, int index, char *dst)
{
	size_t len = sa->sa_len, n;

	if (len == 0) {				/* an empty one is 4 zero bytes */
		memset(dst, 0, sizeof(uint32_t));
		return (sizeof(uint32_t));
	}
	switch (sa->sa_family) {
	case AF_LINK: {
		const struct sockaddr_dl *d = (const struct sockaddr_dl *)sa;
		size_t want = offsetof(struct sockaddr_dl, sdl_data) + d->sdl_nlen + d->sdl_alen + d->sdl_slen;

		n = MAX(NXNU_ROUNDUP(want), (size_t)20);
		memset(dst, 0, n);
		memcpy(dst, sa, MIN(len, offsetof(struct sockaddr_dl, sdl_data) + d->sdl_nlen + d->sdl_alen + d->sdl_slen));
		dst[0] = (char)n;
		return (n);
	}
	case AF_INET: {
		size_t used = len;

		if (rtax == NXNU_RTAX_NETMASK || rtax == NXNU_RTAX_GENMASK) {	/* cut after the last non-zero byte of the address */
			const uint8_t *a = (const uint8_t *)sa;
			size_t i;

			for (i = MIN(len, sizeof(struct sockaddr_in)); i > offsetof(struct sockaddr_in, sin_addr) && a[i - 1] == 0; i--)
				;
			used = i > offsetof(struct sockaddr_in, sin_addr) ? i : 0;
			if (used == 0) {
				memset(dst, 0, sizeof(uint32_t));
				return (sizeof(uint32_t));
			}
		}
		n = NXNU_ROUNDUP(used);
		memset(dst, 0, n);
		memcpy(dst, sa, MIN(used, len));
		dst[0] = (char)used;
		return (n);
	}
	case AF_INET6: {
		struct sockaddr_in6 *s6;

		n = NXNU_ROUNDUP(len);
		memset(dst, 0, n);
		memcpy(dst, sa, MIN(len, n));
		dst[1] = NXNU_AF_INET6;
		s6 = (struct sockaddr_in6 *)dst;
		if (len >= sizeof(*s6) && (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr) || IN6_IS_ADDR_MC_LINKLOCAL(&s6->sin6_addr) || IN6_IS_ADDR_MC_INTFACELOCAL(&s6->sin6_addr)) &&
		    rtax != NXNU_RTAX_NETMASK) {
			uint32_t scope = s6->sin6_scope_id != 0 ? s6->sin6_scope_id : (uint32_t)index;

			if (scope != 0 && s6->sin6_addr.s6_addr[2] == 0 && s6->sin6_addr.s6_addr[3] == 0) {	/* KAME: the scope is in the address */
				s6->sin6_addr.s6_addr[2] = scope >> 8;
				s6->sin6_addr.s6_addr[3] = scope & 0xff;
			}
			s6->sin6_scope_id = 0;
		}
		return (n);
	}
	default:
		n = NXNU_ROUNDUP(len);
		memset(dst, 0, n);
		memcpy(dst, sa, MIN(len, n));
		return (n);
	}
}

/*
 * The sockaddrs that follow a message of FreeBSD (src, srclen bytes, the ones that `addrs` names, each padded to 8) become XNU's (padded to 4) in dst.  index is the interface of the
 * message (for the scope of an IPv6 link-local address).  Returns the bytes written; *newaddrs may drop or gain bits (it is the caller's rtm_addrs).
 */
size_t
nxnu_pack_sockaddrs(const char *src, size_t srclen, int addrs, int index, char *dst, size_t dstmax, int *newaddrs)
{
	size_t sp = 0, dp = 0;
	int i;

	for (i = 0; i < NXNU_RTAX_MAX; i++) {
		const struct sockaddr *sa;
		size_t sz;

		if ((addrs & (1 << i)) == 0)
			continue;
		if (sp + sizeof(struct sockaddr) > srclen && sp + 1 > srclen)
			break;
		sa = (const struct sockaddr *)(src + sp);
		sz = BSD_SA_SIZE(sa);
		if (sp + sz > srclen + 8 || dp + 64 > dstmax)
			break;
		dp += nxnu_sa_out(sa, i, index, dst + dp);
		sp += sz;
	}
	if (newaddrs != NULL)
		*newaddrs = addrs;
	return (dp);
}

/* ---- statistics ---- */

static void
nxnu_if_data(const struct if_data *f, struct nxnu_if_data *d)
{
	memset(d, 0, sizeof(*d));
	d->ifi_type = f->ifi_type;
	d->ifi_typelen = 0;
	d->ifi_physical = f->ifi_physical;
	d->ifi_addrlen = f->ifi_addrlen;
	d->ifi_hdrlen = f->ifi_hdrlen;
	d->ifi_mtu = f->ifi_mtu;
	d->ifi_metric = f->ifi_metric;
	d->ifi_baudrate = (uint32_t)f->ifi_baudrate;
	d->ifi_ipackets = (uint32_t)f->ifi_ipackets;
	d->ifi_ierrors = (uint32_t)f->ifi_ierrors;
	d->ifi_opackets = (uint32_t)f->ifi_opackets;
	d->ifi_oerrors = (uint32_t)f->ifi_oerrors;
	d->ifi_collisions = (uint32_t)f->ifi_collisions;
	d->ifi_ibytes = (uint32_t)f->ifi_ibytes;
	d->ifi_obytes = (uint32_t)f->ifi_obytes;
	d->ifi_imcasts = (uint32_t)f->ifi_imcasts;
	d->ifi_omcasts = (uint32_t)f->ifi_omcasts;
	d->ifi_iqdrops = (uint32_t)f->ifi_iqdrops;
	d->ifi_noproto = (uint32_t)f->ifi_noproto;
	d->ifi_lastchange_sec = (int32_t)f->ifi_lastchange.tv_sec;
	d->ifi_lastchange_usec = (int32_t)f->ifi_lastchange.tv_usec;
	d->ifi_hwassist = (uint32_t)f->ifi_hwassist;
}

static void
nxnu_if_data64(const struct if_data *f, struct nxnu_if_data64 *d)
{
	memset(d, 0, sizeof(*d));
	d->ifi_type = f->ifi_type;
	d->ifi_physical = f->ifi_physical;
	d->ifi_addrlen = f->ifi_addrlen;
	d->ifi_hdrlen = f->ifi_hdrlen;
	d->ifi_mtu = f->ifi_mtu;
	d->ifi_metric = f->ifi_metric;
	d->ifi_baudrate = f->ifi_baudrate;
	d->ifi_ipackets = f->ifi_ipackets;
	d->ifi_ierrors = f->ifi_ierrors;
	d->ifi_opackets = f->ifi_opackets;
	d->ifi_oerrors = f->ifi_oerrors;
	d->ifi_collisions = f->ifi_collisions;
	d->ifi_ibytes = f->ifi_ibytes;
	d->ifi_obytes = f->ifi_obytes;
	d->ifi_imcasts = f->ifi_imcasts;
	d->ifi_omcasts = f->ifi_omcasts;
	d->ifi_iqdrops = f->ifi_iqdrops;
	d->ifi_noproto = f->ifi_noproto;
	d->ifi_lastchange_sec = (int32_t)f->ifi_lastchange.tv_sec;
	d->ifi_lastchange_usec = (int32_t)f->ifi_lastchange.tv_usec;
}

/* ---- the buffer that grows ---- */


static int
nxnu_buf_room(struct nxnu_buf *b, size_t more)
{
	if (b->len + more <= b->cap)
		return (0);
	return (ENOMEM);
}

/* ---- one FreeBSD routing sysctl, in kernel memory ---- */

static int
nxnu_rtsysctl_n(struct thread *td, int fam, int op, int arg, int fib, u_int miblen, char **bufp, size_t *lenp)
{
	int mib[7] = { CTL_NET, PF_ROUTE, 0, fam, op, arg, fib };
	size_t need = 0, have = 0, ret = 0;
	char *buf = NULL;
	int error, tries;

	for (tries = 0; tries < 8; tries++) {
		ret = 0;
		{
			CURVNET_SET(TD_TO_VNET(td));	/* kernel_sysctl (unlike userland_sysctl) does not set the vnet: V_ifnet of the walk would be a NULL dereference */
			error = kernel_sysctl(td, mib, miblen, NULL, NULL, NULL, 0, &ret, 0);
			CURVNET_RESTORE();
		}
		if (error != 0)
			return (error);
		need = ret;
		have = need + need / 2 + 8192;		/* the table may grow between the two calls */
		buf = malloc(have, M_NXNU, M_WAITOK);
		ret = 0;
		{
			CURVNET_SET(TD_TO_VNET(td));
			error = kernel_sysctl(td, mib, miblen, buf, &have, NULL, 0, &ret, 0);
			CURVNET_RESTORE();
		}
		if (error == 0) {
			*bufp = buf;
			*lenp = ret;
			return (0);
		}
		free(buf, M_NXNU);
		if (error != ENOMEM)
			return (error);
	}
	return (ENOMEM);
}

static int
nxnu_bsd_rtsysctl(struct thread *td, int fam, int op, int arg, char **bufp, size_t *lenp)
{
	return (nxnu_rtsysctl_n(td, fam, op, arg, 0, 6, bufp, lenp));
}

int
nxnu_bsd_rtdump_fib(struct thread *td, int fam, int fib, char **bufp, size_t *lenp)
{
	return (nxnu_rtsysctl_n(td, fam, NET_RT_DUMP, 0, fib, 7, bufp, lenp));
}

void *
nxnu_alloc_rtbuf(size_t len)
{
	return (malloc(len, M_NXNU, M_WAITOK));
}

void
nxnu_free_rtbuf(void *p)
{
	free(p, M_NXNU);
}

/* the first address of a family on an interface (for rtm_addrs' RTAX_IFA of a route) */
static bool
nxnu_ifa_of(struct thread *td, int index, int family, char *out, size_t *outlen)
{
	struct epoch_tracker et;
	struct ifnet *ifp;
	struct ifaddr *ifa;
	bool found = false;

	CURVNET_SET(TD_TO_VNET(td));
	NET_EPOCH_ENTER(et);
	ifp = ifnet_byindex(index);
	if (ifp != NULL) {
		CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) {
			if (ifa->ifa_addr->sa_family != family)
				continue;
			if (family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr) && false)
				continue;
			*outlen = nxnu_sa_out(ifa->ifa_addr, NXNU_RTAX_IFA, index, out);
			found = true;
			break;
		}
	}
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	return (found);
}

/* ---- the conversions of whole answers ---- */

/* the multicast addresses of interface idx (FreeBSD's IFMALIST, RTM_NEWMADDR) as XNU's RTM_NEWMADDR2: gateway (the link-level group address, when there is one), the interface's sockaddr_dl, the group */
static int
nxnu_conv_maddrs(const char *mc, size_t mclen, int idx, const char *dl, size_t dllen, struct nxnu_buf *out)
{
	size_t q = 0;

	while (q + sizeof(struct ifma_msghdr) <= mclen) {
		const struct ifma_msghdr *m = (const struct ifma_msghdr *)(mc + q);
		const char *src;
		size_t srclen, k = 0, o = 0;
		char gw[64], grp[64], tmp[512];
		size_t gwl = 0, grpl = 0;
		struct nxnu_ifma_msghdr2 h;
		int i, bits = 0;

		if (m->ifmam_msglen == 0 || q + m->ifmam_msglen > mclen)
			break;
		if (m->ifmam_version != RTM_VERSION || m->ifmam_type != RTM_NEWMADDR || m->ifmam_index != idx) {
			q += m->ifmam_msglen;
			continue;
		}
		src = (const char *)(m + 1);
		srclen = m->ifmam_msglen - sizeof(*m);
		for (i = 0; i < NXNU_RTAX_MAX; i++) {
			const struct sockaddr *sa;

			if ((m->ifmam_addrs & (1 << i)) == 0)
				continue;
			if (k >= srclen)
				break;
			sa = (const struct sockaddr *)(src + k);
			if (i == NXNU_RTAX_GATEWAY)
				gwl = nxnu_sa_out(sa, i, idx, gw);
			else if (i == NXNU_RTAX_IFA)
				grpl = nxnu_sa_out(sa, i, idx, grp);
			k += BSD_SA_SIZE(sa);
		}
		if (gwl > 0) {
			memcpy(tmp + o, gw, gwl);
			o += gwl;
			bits |= 1 << NXNU_RTAX_GATEWAY;
		}
		if (dllen > 0) {
			memcpy(tmp + o, dl, dllen);
			o += dllen;
			bits |= 1 << NXNU_RTAX_IFP;
		}
		if (grpl > 0) {
			memcpy(tmp + o, grp, grpl);
			o += grpl;
			bits |= 1 << NXNU_RTAX_IFA;
		}
		memset(&h, 0, sizeof(h));
		h.ifmam_msglen = sizeof(h) + o;
		h.ifmam_version = RTM_VERSION;
		h.ifmam_type = NXNU_RTM_NEWMADDR2;
		h.ifmam_addrs = bits;
		h.ifmam_index = m->ifmam_index;
		h.ifmam_refcount = 1;
		if (nxnu_buf_room(out, h.ifmam_msglen) != 0)
			return (ENOMEM);
		memcpy(out->p + out->len, &h, sizeof(h));
		memcpy(out->p + out->len + sizeof(h), tmp, o);
		out->len += h.ifmam_msglen;
		q += m->ifmam_msglen;
	}
	return (0);
}

/*
 * NET_RT_IFLIST (and IFLIST2): FreeBSD's RTM_IFINFO and RTM_NEWADDR messages.  mc: FreeBSD's multicast list (IFMALIST), appended per interface when two is set.
 */
int
nxnu_conv_iflist(const char *in, size_t inlen, const char *mc, size_t mclen, bool two, struct nxnu_buf *out)
{
	size_t p = 0;
	char dlcopy[128];
	size_t dllen = 0;

	while (p + sizeof(struct rt_msghdr) / 8 <= inlen) {
		const struct rt_msghdr *rtm = (const struct rt_msghdr *)(in + p);
		u_short mlen = rtm->rtm_msglen;
		int newaddrs;

		if (mlen == 0 || p + mlen > inlen)
			break;
		if (rtm->rtm_version != RTM_VERSION) {
			p += mlen;
			continue;
		}
		if (rtm->rtm_type == RTM_IFINFO) {
			const struct if_msghdr *ifm = (const struct if_msghdr *)rtm;
			char tmp[512];
			size_t alen = nxnu_pack_sockaddrs((const char *)(ifm + 1), mlen - sizeof(*ifm), ifm->ifm_addrs, ifm->ifm_index, tmp, sizeof(tmp), &newaddrs);
			int flags = nxnu_ifflags(ifm->ifm_flags, ifm->ifm_data.ifi_type);

			if (two) {
				struct nxnu_if_msghdr2 h;
				size_t total = sizeof(h) + alen;

				if (nxnu_buf_room(out, total) != 0)
					return (ENOMEM);
				memset(&h, 0, sizeof(h));
				h.ifm_msglen = total;
				h.ifm_version = RTM_VERSION;
				h.ifm_type = NXNU_RTM_IFINFO2;
				h.ifm_addrs = newaddrs;
				h.ifm_flags = flags;
				h.ifm_index = ifm->ifm_index;
				h.ifm_snd_maxlen = ifm->ifm_data.ifi_type == IFT_LOOP ? 256 : ifm->ifm_data.ifi_type == IFT_ETHER ? 128 : 0;
				nxnu_if_data64(&ifm->ifm_data, &h.ifm_data);
				memcpy(out->p + out->len, &h, sizeof(h));
				memcpy(out->p + out->len + sizeof(h), tmp, alen);
				out->len += total;
			} else {
				struct nxnu_if_msghdr h;
				size_t total = sizeof(h) + alen;

				if (nxnu_buf_room(out, total) != 0)
					return (ENOMEM);
				memset(&h, 0, sizeof(h));
				h.ifm_msglen = total;
				h.ifm_version = RTM_VERSION;
				h.ifm_type = RTM_IFINFO;
				h.ifm_addrs = newaddrs;
				h.ifm_flags = flags;
				h.ifm_index = ifm->ifm_index;
				nxnu_if_data(&ifm->ifm_data, &h.ifm_data);
				memcpy(out->p + out->len, &h, sizeof(h));
				memcpy(out->p + out->len + sizeof(h), tmp, alen);
				out->len += total;
			}
			dllen = MIN(alen, sizeof(dlcopy));
			memcpy(dlcopy, tmp, dllen);
		} else if (rtm->rtm_type == RTM_NEWADDR || rtm->rtm_type == RTM_DELADDR) {
			const struct ifa_msghdr *ifam = (const struct ifa_msghdr *)rtm;
			char tmp[512];
			size_t alen = nxnu_pack_sockaddrs((const char *)(ifam + 1), mlen - sizeof(*ifam), ifam->ifam_addrs, ifam->ifam_index, tmp, sizeof(tmp), &newaddrs);
			struct nxnu_ifa_msghdr h;
			size_t total = sizeof(h) + alen;

			if (nxnu_buf_room(out, total) != 0)
				return (ENOMEM);
			memset(&h, 0, sizeof(h));
			h.ifam_msglen = total;
			h.ifam_version = RTM_VERSION;
			h.ifam_type = rtm->rtm_type;
			h.ifam_addrs = newaddrs;
			h.ifam_flags = nxnu_flags_from_bsd(ifam->ifam_flags);
			h.ifam_index = ifam->ifam_index;
			h.ifam_metric = ifam->ifam_metric;
			memcpy(out->p + out->len, &h, sizeof(h));
			memcpy(out->p + out->len + sizeof(h), tmp, alen);
			out->len += total;
		}
		/* after the last address of an interface (the next message is another interface's info, or the end) its multicast addresses follow */
		if (two && mc != NULL) {
			bool last = true;

			if (p + mlen < inlen)
				last = ((const struct rt_msghdr *)(in + p + mlen))->rtm_type == RTM_IFINFO;
			if (last) {
				int idx = rtm->rtm_type == RTM_IFINFO ? ((const struct if_msghdr *)rtm)->ifm_index : ((const struct ifa_msghdr *)rtm)->ifam_index, error;

				if ((error = nxnu_conv_maddrs(mc, mclen, idx, dlcopy, dllen, out)) != 0)
					return (error);
			}
		}
		p += mlen;
	}
	return (0);
}

/* NET_RT_DUMP / NET_RT_FLAGS / NET_RT_DUMP2: FreeBSD's RTM_GET messages (one per route) */
int
nxnu_conv_dump(struct thread *td, const char *in, size_t inlen, bool two, int msgtype, struct nxnu_buf *out)
{
	size_t p = 0;

	while (p + sizeof(struct rt_msghdr) <= inlen) {
		const struct rt_msghdr *rtm = (const struct rt_msghdr *)(in + p);
		u_short mlen = rtm->rtm_msglen;
		char tmp[640];
		size_t alen, total;
		int newaddrs;
		bool is_default;
		struct nxnu_rt_msghdr h;

		if (mlen == 0 || p + mlen > inlen)
			break;
		if (rtm->rtm_version != RTM_VERSION || (msgtype == 0 && rtm->rtm_type != RTM_GET)) {
			p += mlen;
			continue;
		}
		alen = nxnu_pack_sockaddrs((const char *)(rtm + 1), mlen - sizeof(*rtm), rtm->rtm_addrs, rtm->rtm_index, tmp, sizeof(tmp) - 64, &newaddrs);
		/* the destination of a default route is the zero address: is the first sockaddr's address all zero? */
		is_default = false;
		if ((rtm->rtm_addrs & RTA_DST) != 0 && alen >= 8) {
			const struct sockaddr *dst = (const struct sockaddr *)tmp;

			if (dst->sa_family == AF_INET)
				is_default = ((const struct sockaddr_in *)dst)->sin_addr.s_addr == 0;
			else if (dst->sa_family == NXNU_AF_INET6)
				is_default = IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)dst)->sin6_addr);
		}
		/* XNU names the address of the interface that owns the route as RTAX_IFA */
		if ((newaddrs & RTA_IFA) == 0 && (rtm->rtm_addrs & RTA_DST) != 0) {
			const struct sockaddr *dst = (const struct sockaddr *)(const char *)(rtm + 1);
			size_t il = 0;
			char ifa[64];
			int fam = dst->sa_family;

			if (rtm->rtm_index != 0 && nxnu_ifa_of(td, rtm->rtm_index, fam, ifa, &il) && alen + il <= sizeof(tmp)) {
				/* RTAX_IFA (5) comes after DST, GATEWAY, NETMASK (0..2) in the list: nothing of 3 and 4 is in a dump */
				memcpy(tmp + alen, ifa, il);
				alen += il;
				newaddrs |= RTA_IFA;
			}
		}
		total = sizeof(h) + alen;
		if (nxnu_buf_room(out, total) != 0)
			return (ENOMEM);
		memset(&h, 0, sizeof(h));
		h.rtm_msglen = total;
		h.rtm_version = RTM_VERSION;
		h.rtm_type = msgtype != 0 ? rtm->rtm_type : two ? NXNU_RTM_GET2 : RTM_GET;
		h.rtm_index = rtm->rtm_index;
		h.rtm_flags = nxnu_route_flags(rtm->rtm_flags, is_default) | (rtm->rtm_flags & NXNU_RTF_IFSCOPE);	/* the bit is free in FreeBSD: net_xnu_scope.c marks with it */
		if (msgtype == 0 && (rtm->rtm_flags & RTF_GATEWAY) == 0 && ((const struct sockaddr *)tmp)->sa_family == NXNU_AF_INET6 &&
		    IN6_IS_ADDR_LINKLOCAL(&((const struct sockaddr_in6 *)tmp)->sin6_addr) && (rtm->rtm_flags & RTF_HOST) == 0)
			h.rtm_flags |= NXNU_RTF_IFSCOPE;	/* fe80::%if/64 is a scoped route of its interface in XNU ("UCI") */
		h.rtm_addrs = newaddrs;
		h.rtm_pid = rtm->rtm_pid;
		h.rtm_seq = rtm->rtm_seq;
		h.rtm_errno = rtm->rtm_errno;
		h.rtm_use = (int32_t)rtm->rtm_rmx.rmx_pksent;
		h.rtm_inits = 0;
		h.rtm_rmx.rmx_mtu = (uint32_t)rtm->rtm_rmx.rmx_mtu;
		h.rtm_rmx.rmx_hopcount = (uint32_t)rtm->rtm_rmx.rmx_hopcount;
		h.rtm_rmx.rmx_expire = (int32_t)rtm->rtm_rmx.rmx_expire;
		h.rtm_rmx.rmx_pksent = (uint32_t)rtm->rtm_rmx.rmx_pksent;
		memcpy(out->p + out->len, &h, sizeof(h));
		if (two) {
			struct nxnu_rt_msghdr2 *h2 = (struct nxnu_rt_msghdr2 *)(out->p + out->len);

			h2->rtm_refcnt = 0;
			h2->rtm_parentflags = 0;
			h2->rtm_reserved = 0;
		}
		memcpy(out->p + out->len + sizeof(h), tmp, alen);
		out->len += total;
		p += mlen;
	}
	return (0);
}

static int
nxnu_family_to_bsd(int f)
{
	return (f == NXNU_AF_INET6 ? AF_INET6 : f);
}

static int
nxnu_copyout_sysctl(void *old, void *uoldlenp, const char *data, size_t len)
{
	size_t have = 0;
	int error;

	if (uoldlenp != NULL && (error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	if (old == NULL) {			/* only the size */
		if (uoldlenp == NULL)
			return (0);
		len += len / 8;			/* the table may grow before the second call (what XNU adds, too) */
		return (copyout(&len, uoldlenp, sizeof(len)));
	}
	if (uoldlenp == NULL)
		return (EFAULT);
	{
		size_t n = MIN(have, len);
		int err = copyout(data, old, n);

		if (err != 0)
			return (err);
		(void)copyout(&n, uoldlenp, sizeof(n));
		return (n < len ? ENOMEM : 0);
	}
}

/* a fixed-size answer: with no buffer the size, else the bytes (ENOMEM when the buffer is smaller) */
static int
nxnu_copyout_sysctl_exact(void *old, void *uoldlenp, const char *data, size_t len)
{
	size_t have = 0;
	int error;

	if (uoldlenp != NULL && (error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	if (old == NULL)
		return (uoldlenp == NULL ? 0 : copyout(&len, uoldlenp, sizeof(len)));
	if (uoldlenp == NULL)
		return (EFAULT);
	if ((error = copyout(data, old, MIN(have, len))) != 0)
		return (error);
	have = MIN(have, len);
	(void)copyout(&have, uoldlenp, sizeof(have));
	return (have < len ? ENOMEM : 0);
}

/*
 * sysctl(CTL_NET, PF_ROUTE, 0, family, op, arg).  mib has 6 entries.
 */
static int
nxnu_route_sysctl(struct thread *td, int *mib, void *old, void *uoldlenp)
{
	int fam = nxnu_family_to_bsd(mib[3]), op = mib[4], arg = mib[5];
	char *a = NULL, *b = NULL;
	size_t alen = 0, blen = 0;
	struct nxnu_buf out;
	int error;
	size_t cap;

	if (op == NXNU_NET_RT_STAT || op == NXNU_NET_RT_TRASH) {		/* statistics and the deleted routes: nothing to report */
		size_t zero = 0;

		return (nxnu_copyout_sysctl(old, uoldlenp, (const char *)&zero, 0));
	}
	switch (op) {
	case NXNU_NET_RT_DUMP:
	case NXNU_NET_RT_DUMP2:
	case NXNU_NET_RT_FLAGS:
	case NXNU_NET_RT_FLAGS_PRIV:
		error = nxnu_bsd_rtsysctl(td, fam, op == NXNU_NET_RT_FLAGS || op == NXNU_NET_RT_FLAGS_PRIV ? NET_RT_FLAGS : NET_RT_DUMP,
		    op == NXNU_NET_RT_FLAGS || op == NXNU_NET_RT_FLAGS_PRIV ? nxnu_flags_to_bsd(arg) : arg, &a, &alen);
		if (error != 0)
			return (error);
		if ((op == NXNU_NET_RT_DUMP || op == NXNU_NET_RT_DUMP2) && (error = nxnu_scope_dump(td, fam, &a, &alen)) != 0) {
			free(a, M_NXNU);
			return (error);
		}
		cap = alen * 2 + 4096;
		out.p = malloc(cap, M_NXNU, M_WAITOK);
		out.len = 0;
		out.cap = cap;
		error = nxnu_conv_dump(td, a, alen, op == NXNU_NET_RT_DUMP2, 0, &out);
		break;
	case NXNU_NET_RT_IFLIST:
	case NXNU_NET_RT_IFLIST2:
		error = nxnu_bsd_rtsysctl(td, fam, NET_RT_IFLIST, arg, &a, &alen);
		if (error != 0)
			return (error);
		if (op == NXNU_NET_RT_IFLIST2) {
			error = nxnu_bsd_rtsysctl(td, fam, NET_RT_IFMALIST, arg, &b, &blen);
			if (error != 0) {
				free(a, M_NXNU);
				return (error);
			}
		}
		cap = (alen + blen) * 3 + 8192;
		out.p = malloc(cap, M_NXNU, M_WAITOK);
		out.len = 0;
		out.cap = cap;
		error = nxnu_conv_iflist(a, alen, b, blen, op == NXNU_NET_RT_IFLIST2, &out);
		break;
	default:
		return (ENOENT);
	}
	free(a, M_NXNU);
	free(b, M_NXNU);
	if (error == 0)
		error = nxnu_copyout_sysctl(old, uoldlenp, out.p, out.len);
	free(out.p, M_NXNU);
	return (error);
}

/* ---- the rest of net.*: FreeBSD's own tree ---- */

/*
 * One sysctl of FreeBSD for a user buffer pair: mib (or name when mib is NULL) with the "old" and "new" buffers of the Darwin program.  Values that are plain integers or
 * strings have the same shape on both systems; structures that differ are not converted here (see NET-XNU.md).
 */
static int
nxnu_bsd_sysctl(struct thread *td, const int *mib, u_int miblen, const char *name, void *old, void *uoldlenp, void *new, size_t newlen)
{
	size_t have = 0, ret = 0;
	char *kold = NULL, *knew = NULL;
	int error;

	if (uoldlenp != NULL && (error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	if (old != NULL && uoldlenp == NULL)
		return (EFAULT);
	if (have > (16u << 20))
		have = 16u << 20;
	if (old != NULL && have > 0)
		kold = malloc(have, M_NXNU, M_WAITOK | M_ZERO);
	if (new != NULL && newlen > 0) {
		if (newlen > 65536) {
			free(kold, M_NXNU);
			return (EINVAL);
		}
		knew = malloc(newlen, M_NXNU, M_WAITOK);
		if ((error = copyin(new, knew, newlen)) != 0)
			goto out;
	}
	ret = have;
	CURVNET_SET(TD_TO_VNET(td));
	if (name != NULL)
		error = kernel_sysctlbyname(td, __DECONST(char *, name), kold, uoldlenp != NULL ? &ret : NULL, knew, newlen, &ret, 0);
	else
		error = kernel_sysctl(td, __DECONST(int *, mib), miblen, kold, uoldlenp != NULL ? &ret : NULL, knew, newlen, &ret, 0);
	CURVNET_RESTORE();
	if (error == 0 || error == ENOMEM) {
		int e2 = 0;

		if (kold != NULL && ret > 0)
			e2 = copyout(kold, old, MIN(ret, have));
		if (e2 == 0 && uoldlenp != NULL)
			e2 = copyout(&ret, uoldlenp, sizeof(ret));
		if (e2 != 0)
			error = e2;
		else if (old != NULL && ret > have)
			error = ENOMEM;
	}
out:
	free(kold, M_NXNU);
	free(knew, M_NXNU);
	return (error);
}

/* ---- net.link.generic (PF_LINK, NETLINK_GENERIC): netstat -i's per-interface counters ---- */

struct nxnu_ifmibdata {			/* 180 */
	char		ifmd_name[IFNAMSIZ];
	uint32_t	ifmd_pcount, ifmd_flags, ifmd_snd_len, ifmd_snd_maxlen, ifmd_snd_drops, ifmd_filler[4];
	struct nxnu_if_data64 ifmd_data;
};

#define	NXNU_IFMIB_SYSTEM	1
#define	NXNU_IFMIB_IFDATA	2
#define	NXNU_IFMIB_IFALLDATA	3
#define	NXNU_IFDATA_GENERAL	1
#define	NXNU_IFDATA_SUPPLEMENTAL 5
#define	NXNU_SUPP_SIZE		2048	/* more than sizeof(struct ifmibdata_supplemental) of XNU; the extended counters are not kept here: zero */

static int
nxnu_ifmib_one(struct thread *td, int idx, struct nxnu_ifmibdata *d)
{
	int mib[6] = { CTL_NET, PF_LINK, 0, IFMIB_IFDATA, idx, IFDATA_GENERAL };
	struct ifmibdata b;
	size_t len = sizeof(b), ret = 0;
	int error;

	CURVNET_SET(TD_TO_VNET(td));
	error = kernel_sysctl(td, mib, 6, &b, &len, NULL, 0, &ret, 0);
	CURVNET_RESTORE();
	if (error != 0)
		return (error);
	memset(d, 0, sizeof(*d));
	memcpy(d->ifmd_name, b.ifmd_name, IFNAMSIZ);
	d->ifmd_pcount = b.ifmd_pcount;
	d->ifmd_flags = b.ifmd_flags & 0xffff;
	d->ifmd_snd_len = b.ifmd_snd_len;
	d->ifmd_snd_maxlen = b.ifmd_snd_maxlen;
	d->ifmd_snd_drops = b.ifmd_snd_drops;
	nxnu_if_data64(&b.ifmd_data, &d->ifmd_data);
	return (0);
}

static int
nxnu_link_sysctl(struct thread *td, int *mib, u_int namelen, void *old, void *uoldlenp)
{
	struct nxnu_ifmibdata d;
	int error;

	if (namelen >= 5 && mib[3] == NXNU_IFMIB_SYSTEM)
		return (nxnu_bsd_sysctl(td, mib, namelen, NULL, old, uoldlenp, NULL, 0));
	if (namelen == 6 && mib[3] == NXNU_IFMIB_IFDATA && mib[5] == NXNU_IFDATA_GENERAL) {
		if ((error = nxnu_ifmib_one(td, mib[4], &d)) != 0)
			return (error);
		return (nxnu_copyout_sysctl_exact(old, uoldlenp, (const char *)&d, sizeof(d)));
	}
	if (namelen == 6 && mib[3] == NXNU_IFMIB_IFDATA && mib[5] == NXNU_IFDATA_SUPPLEMENTAL) {
		char *z;
		size_t have = 0;

		if (uoldlenp != NULL && (error = copyin(uoldlenp, &have, sizeof(have))) != 0)
			return (error);
		if (have > NXNU_SUPP_SIZE)
			have = NXNU_SUPP_SIZE;
		if ((error = nxnu_ifmib_one(td, mib[4], &d)) != 0)
			return (error);			/* ENOENT for an interface that is not there */
		z = malloc(NXNU_SUPP_SIZE, M_NXNU, M_WAITOK | M_ZERO);
		error = nxnu_copyout_sysctl_exact(old, uoldlenp, z, old == NULL ? NXNU_SUPP_SIZE : have);
		free(z, M_NXNU);
		return (error);
	}
	if (namelen == 6 && mib[3] == NXNU_IFMIB_IFALLDATA && mib[5] == NXNU_IFDATA_GENERAL) {
		struct nxnu_ifmibdata *all;
		int ifcount = 0, i, n = 0;
		size_t cl = sizeof(ifcount), ret = 0;
		int cm[5] = { CTL_NET, PF_LINK, 0, IFMIB_SYSTEM, IFMIB_IFCOUNT };

		CURVNET_SET(TD_TO_VNET(td));
		error = kernel_sysctl(td, cm, 5, &ifcount, &cl, NULL, 0, &ret, 0);
		CURVNET_RESTORE();
		if (error != 0)
			return (error);
		all = malloc((ifcount + 32) * sizeof(*all), M_NXNU, M_WAITOK | M_ZERO);
		for (i = 1; i <= ifcount + 31 && n < ifcount; i++)
			if (nxnu_ifmib_one(td, i, &all[n]) == 0)
				n++;
		error = nxnu_copyout_sysctl_exact(old, uoldlenp, (const char *)all, n * sizeof(*all));
		free(all, M_NXNU);
		return (error);
	}
	return (ENOENT);
}

/* names that were turned into numbers (sysctlnametomib): a number of ours is { NXNU_CTL_NET_NAMED, place }; the names are FreeBSD's, they never change */
#define	NXNU_NAMES_MAX	512
static char *nxnu_names[NXNU_NAMES_MAX];
static u_int nxnu_nnames;
static struct mtx nxnu_names_mtx;
MTX_SYSINIT(nxnu_names, &nxnu_names_mtx, "darwin net names", MTX_DEF);

void
nxnu_net_fini(void)
{
	u_int i;

	nxnu_kev_unregister();
	mtx_lock(&nxnu_names_mtx);
	for (i = 0; i < nxnu_nnames; i++)
		free(nxnu_names[i], M_NXNU);
	nxnu_nnames = 0;
	mtx_unlock(&nxnu_names_mtx);
}


static const struct { const char *name; int op; } nxnu_rt_ops[] = {
	{ "dump", NXNU_NET_RT_DUMP }, { "flags", NXNU_NET_RT_FLAGS }, { "iflist", NXNU_NET_RT_IFLIST }, { "stat", NXNU_NET_RT_STAT }, { "trash", NXNU_NET_RT_TRASH },
	{ "iflist2", NXNU_NET_RT_IFLIST2 }, { "dump2", NXNU_NET_RT_DUMP2 }, { "flags_priv", NXNU_NET_RT_FLAGS_PRIV },
};

/* "net.route.0.<family>.<op>": the family is a number or inet / inet6 / link */
static int
nxnu_route_name(const char *name, int *oid, u_int *oidlen)
{
	const char *p = name + strlen("net.route.0.");
	int fam, op = -1;
	u_int i;
	size_t fl;
	const char *dot = strchr(p, '.');

	if (dot == NULL)
		return (ENOENT);
	fl = dot - p;
	if (fl == 1 && p[0] == '0')
		fam = 0;
	else if (fl == 4 && strncmp(p, "inet", 4) == 0)
		fam = AF_INET;
	else if (fl == 5 && strncmp(p, "inet6", 5) == 0)
		fam = NXNU_AF_INET6;
	else if (fl == 4 && strncmp(p, "link", 4) == 0)
		fam = AF_LINK;
	else
		return (ENOENT);
	for (i = 0; i < nitems(nxnu_rt_ops); i++)
		if (strcmp(dot + 1, nxnu_rt_ops[i].name) == 0)
			op = nxnu_rt_ops[i].op;
	if (op < 0)
		return (ENOENT);
	oid[0] = CTL_NET;
	oid[1] = PF_ROUTE;
	oid[2] = 0;
	oid[3] = fam;
	oid[4] = op;
	*oidlen = 5;
	return (0);
}

int
nxnu_sysctl_name2oid(struct thread *td, const char *name, int *oid, u_int *oidlen)
{
	int boid[CTL_MAXNAME];
	size_t blen = sizeof(boid), ret = 0;
	u_int i;
	int error;
	char *copy;

	if (strncmp(name, "net.route.0.", 12) == 0)
		return (nxnu_route_name(name, oid, oidlen));
	/* does FreeBSD have it?  net.inet.udp.pcbcount is made below (netstat prints a count of its own when the name is missing) */
	CURVNET_SET(TD_TO_VNET(td));
	error = kernel_sysctl(td, (int[]){ 0, 3 }, 2, boid, &blen, __DECONST(char *, name), strlen(name), &ret, 0);
	CURVNET_RESTORE();
	if (error != 0 && strcmp(name, "net.inet.udp.pcbcount") != 0)
		return (ENOENT);
	mtx_lock(&nxnu_names_mtx);
	for (i = 0; i < nxnu_nnames; i++)
		if (strcmp(nxnu_names[i], name) == 0)
			break;
	if (i == nxnu_nnames) {
		if (nxnu_nnames == NXNU_NAMES_MAX) {
			mtx_unlock(&nxnu_names_mtx);
			return (ENOMEM);
		}
		mtx_unlock(&nxnu_names_mtx);
		copy = malloc(strlen(name) + 1, M_NXNU, M_WAITOK);
		strcpy(copy, name);
		mtx_lock(&nxnu_names_mtx);
		for (i = 0; i < nxnu_nnames; i++)
			if (strcmp(nxnu_names[i], name) == 0)
				break;
		if (i == nxnu_nnames) {
			nxnu_names[nxnu_nnames++] = copy;
		} else
			free(copy, M_NXNU);
	}
	mtx_unlock(&nxnu_names_mtx);
	oid[0] = NXNU_CTL_NET_NAMED;
	oid[1] = i;
	*oidlen = 2;
	return (0);
}

/*
 * net.inet.udp.stats (netstat -s -p udp): XNU's struct udpstat (bsd/netinet/udp_var.h) has 32-bit counters and more of them than FreeBSD's.  The counters of
 * the software checksums and of the suppressed port-unreachable messages are not kept here: zero.
 */
struct nxnu_udpstat {
	uint32_t	ipackets, hdrops, badsum, badlen, noport, noportbcast, fullsock, pcbcachemiss, pcbhashmiss;
	uint32_t	opackets, fastout, nosum, noportmcast, filtermcast;
	uint32_t	swcsum[8];
	uint64_t	unreach_dup_suppressed, unreach_not_suppressed;
};

static int
nxnu_udpstats(struct thread *td, void *old, void *uoldlenp)
{
	struct udpstat b;
	struct nxnu_udpstat d;
	size_t len = sizeof(b), ret = 0;
	int error;

	CURVNET_SET(TD_TO_VNET(td));
	error = kernel_sysctlbyname(td, __DECONST(char *, "net.inet.udp.stats"), &b, &len, NULL, 0, &ret, 0);
	CURVNET_RESTORE();
	if (error != 0)
		return (error);
	bzero(&d, sizeof(d));
#define	C(n)	d.n = (uint32_t)b.udps_##n
	C(ipackets); C(hdrops); C(badsum); C(badlen); C(noport); C(noportbcast); C(fullsock);
	C(opackets); C(fastout); C(nosum); C(noportmcast); C(filtermcast);
#undef C
	d.pcbcachemiss = (uint32_t)b.udpps_pcbcachemiss;
	d.pcbhashmiss = (uint32_t)b.udpps_pcbhashmiss;
	return (nxnu_copyout_sysctl(old, uoldlenp, (const char *)&d, sizeof(d)));
}

/* net.inet.udp.pcbcount: the count in the header of FreeBSD's list of UDP sockets (struct xinpgen: length, count) */
static int
nxnu_udp_pcbcount(struct thread *td, void *old, void *uoldlenp)
{
	uint32_t head[8] = { 0 };
	size_t len = sizeof(head), ret = 0;

	CURVNET_SET(TD_TO_VNET(td));
	(void)kernel_sysctlbyname(td, __DECONST(char *, "net.inet.udp.pcblist"), head, &len, NULL, 0, &ret, 0);	/* ENOMEM: only the header is wanted */
	CURVNET_RESTORE();
	return (nxnu_copyout_sysctl(old, uoldlenp, (const char *)&head[1], sizeof(head[1])));
}

/* sysctlbyname("net.*"): *handled says whether the name was ours */
int
nxnu_sysctlbyname(struct thread *td, const char *name, void *old, void *uoldlenp, void *new, size_t newlen, bool *handled)
{
	int oid[CTL_MAXNAME];
	u_int oidlen;

	*handled = false;
	if (strncmp(name, "net.", 4) != 0)
		return (ENOENT);
	*handled = true;
	if (strcmp(name, "net.inet.udp.stats") == 0 && new == NULL)
		return (nxnu_udpstats(td, old, uoldlenp));
	if (strncmp(name, "net.route.0.", 12) == 0) {
		int mib[6];

		if (nxnu_route_name(name, oid, &oidlen) != 0)
			return (ENOENT);
		memcpy(mib, oid, 5 * sizeof(int));
		mib[5] = 0;
		return (nxnu_route_sysctl(td, mib, old, uoldlenp));
	}
	return (nxnu_bsd_sysctl(td, NULL, 0, name, old, uoldlenp, new, newlen));
}

/*
 * CTL_NET of a program of macOS.  PF_ROUTE is converted (above); the rest of net.* goes to FreeBSD's tree with the numbers it shares (PF_INET 2 ...), and
 * with AF_INET6 turned into FreeBSD's.  Returns ENOENT for what has no counterpart.
 */
int
nxnu_net_sysctl(struct thread *td, int *mib, u_int namelen, void *old, void *uoldlenp, void *new, size_t newlen)
{
	int bmib[CTL_MAXNAME];
	u_int i;
	char *name = NULL;
	int error;

	if (mib[0] == NXNU_CTL_NET_NAMED) {
		if (namelen != 2 || mib[1] < 0 || (u_int)mib[1] >= nxnu_nnames)
			return (ENOENT);
		mtx_lock(&nxnu_names_mtx);
		name = malloc(strlen(nxnu_names[mib[1]]) + 1, M_NXNU, M_NOWAIT);
		if (name != NULL)
			strcpy(name, nxnu_names[mib[1]]);
		mtx_unlock(&nxnu_names_mtx);
		if (name == NULL)
			return (ENOMEM);
		/* the sysctlbyname of libc asks for the number of the name first: the converted names arrive here too */
		if (strcmp(name, "net.inet.udp.stats") == 0 && new == NULL)
			error = nxnu_udpstats(td, old, uoldlenp);
		else if (strcmp(name, "net.inet.udp.pcbcount") == 0 && new == NULL)
			error = nxnu_udp_pcbcount(td, old, uoldlenp);
		else
			error = nxnu_bsd_sysctl(td, NULL, 0, name, old, uoldlenp, new, newlen);
		free(name, M_NXNU);
		return (error);
	}
	if (namelen >= 2 && mib[1] == PF_ROUTE) {
		if (new != NULL && newlen != 0)
			return (EPERM);
		if (namelen == 5) {		/* what sysctlnametomib made: the argument is 0 */
			mib[5] = 0;
			namelen = 6;
		}
		if (namelen != 6)
			return (ENOENT);
		return (nxnu_route_sysctl(td, mib, old, uoldlenp));
	}
	if (namelen >= 4 && mib[1] == PF_LINK && mib[2] == 0)
		return (nxnu_link_sysctl(td, mib, namelen, old, uoldlenp));
	for (i = 0; i < namelen; i++)
		bmib[i] = mib[i];
	if (namelen >= 2 && bmib[1] == NXNU_AF_INET6)		/* PF_INET6 */
		bmib[1] = PF_INET6;
	return (nxnu_bsd_sysctl(td, bmib, namelen, NULL, old, uoldlenp, new, newlen));
}
