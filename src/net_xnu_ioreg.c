/*
 * net_xnu_ioreg.c: the network interfaces for the IOKit registry (mach_ipc.c): one IOEthernetInterface per Ethernet interface of FreeBSD, with the properties that
 * IONetworkInterface has on the Mac and that configd's InterfaceNamer and SystemConfiguration read (BSD Name, IOInterfaceType, IOInterfaceUnit, IOMACAddress ...).
 * Names: the interface is listed under the name it has now ("en0" once it was renamed).  BSD-2-Clause, pearOS.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/jail.h>
#include <sys/epoch.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/vnet.h>

#include "net_xnu.h"

int
nxnu_io_ifaces(struct nxnu_ioif *out, int max)
{
	struct epoch_tracker et;
	struct ifnet *ifp;
	int n = 0;

	CURVNET_SET(vnet0);
	NET_EPOCH_ENTER(et);
	CK_STAILQ_FOREACH(ifp, &V_ifnet, if_link) {
		struct sockaddr_dl *sdl;
		size_t l;

		if (ifp->if_type != IFT_ETHER || n >= max || (ifp->if_flags & IFF_LOOPBACK) != 0)
			continue;
		memset(&out[n], 0, sizeof(out[n]));
		strlcpy(out[n].name, ifp->if_xname, sizeof(out[n].name));
		l = strlen(out[n].name);
		while (l > 0 && out[n].name[l - 1] >= '0' && out[n].name[l - 1] <= '9')
			l--;
		memcpy(out[n].prefix, out[n].name, MIN(l, sizeof(out[n].prefix) - 1));
		out[n].unit = (unsigned)strtoul(out[n].name + l, NULL, 10);
		out[n].mtu = ifp->if_mtu;
		out[n].baud = ifp->if_baudrate;
		sdl = (struct sockaddr_dl *)ifp->if_addr->ifa_addr;
		if (sdl->sdl_alen == 6)
			memcpy(out[n].mac, LLADDR(sdl), 6);
		out[n].index = ifp->if_index;
		out[n].flags = ((ifp->if_flags | ifp->if_drv_flags) & 0xffff) | 0x20;
		n++;
	}
	NET_EPOCH_EXIT(et);
	CURVNET_RESTORE();
	if (n > 0)
		out[0].primary = true;
	return (n);
}
