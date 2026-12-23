/*
 * net_xnu_names.c: the names of the network interfaces as on a Mac.  The first wired interface is en0, then the next, Wi-Fi after the wired ones that were there at
 * boot, and an interface that appears later (USB Ethernet) takes the lowest free number.  macOS does it in IONetworkStack (the BSD prefix "en" and the lowest free unit,
 * asked for by configd's InterfaceNamer from NetworkInterfaces.plist); here the interface is renamed in the kernel when it arrives (ifnet_arrival_event) and, when the
 * module is loaded after the interfaces exist, once for each at load.  A renamed interface is en0 from then on for FreeBSD's tools as well: rc.conf says ifconfig_en0.
 * Virtual interfaces keep their kind of name (lo, bridge, vlan, lagg, tap, epair, gif, stf).  BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/jail.h>
#include <sys/epoch.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_types.h>
#include <net/vnet.h>

#include "darwinator.h"
#include "net_xnu.h"

SYSCTL_DECL(_kern_darwinator);
static int nxnu_names_enable = 1;
SYSCTL_INT(_kern_darwinator, OID_AUTO, if_names, CTLFLAG_RWTUN, &nxnu_names_enable, 0, "1: Ethernet and Wi-Fi interfaces are named en0, en1 ... when they arrive");

static eventhandler_tag nxnu_names_tag;

static bool
nxnu_wants_en(struct ifnet *ifp)
{
	static const char *const keep[] = { "lo", "bridge", "vlan", "lagg", "tap", "tun", "epair", "gif", "stf", "ipsec", "pflog", "pfsync", "disc", "vxlan", "wg", "enc", "en" };
	size_t i, n;
	const char *x = ifp->if_xname;

	if (ifp->if_type != IFT_ETHER || (ifp->if_flags & IFF_LOOPBACK) != 0)
		return (false);
	for (n = 0; x[n] != '\0' && (x[n] < '0' || x[n] > '9'); n++)
		;
	for (i = 0; i < nitems(keep); i++)
		if (strlen(keep[i]) == n && strncmp(x, keep[i], n) == 0)
			return (false);
	return (true);
}

static bool
nxnu_is_wlan(struct ifnet *ifp)
{
	return (strncmp(ifp->if_xname, "wlan", 4) == 0);
}

static void
nxnu_name_one(struct ifnet *ifp)
{
	char name[IFNAMSIZ];
	int u;

	for (u = 0; u < 64; u++) {
		snprintf(name, sizeof(name), "en%d", u);
		if (ifunit(name) == NULL)
			break;
	}
	if (u == 64)
		return;
	(void)if_rename(ifp, name);
}

static void
nxnu_arrival(void *arg, if_t ifp)
{
	if (nxnu_names_enable && nxnu_wants_en(ifp))
		nxnu_name_one(ifp);
}

/* the interfaces that exist when the module loads: the wired ones first, then Wi-Fi, each in the order FreeBSD attached them */
static void
nxnu_name_existing(void)
{
	struct ifnet *ifp, *list[32];
	int n = 0, i, pass;

	CURVNET_SET(vnet0);
	IFNET_RLOCK();
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link)
		if (n < 32 && nxnu_wants_en(ifp))
			list[n++] = ifp;
	IFNET_RUNLOCK();
	for (pass = 0; pass < 2; pass++)
		for (i = 0; i < n; i++)
			if (nxnu_is_wlan(list[i]) == (pass == 1))
				nxnu_name_one(list[i]);
	CURVNET_RESTORE();
}

void
nxnu_names_init(void)
{
	if (!nxnu_names_enable)
		return;
	nxnu_name_existing();
	nxnu_names_tag = EVENTHANDLER_REGISTER(ifnet_arrival_event, nxnu_arrival, NULL, EVENTHANDLER_PRI_FIRST);
}

void
nxnu_names_fini(void)
{
	if (nxnu_names_tag != NULL)
		EVENTHANDLER_DEREGISTER(ifnet_arrival_event, nxnu_names_tag);
	nxnu_names_tag = NULL;
}
