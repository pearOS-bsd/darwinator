#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <sys/kern_event.h>
#include <sys/sys_domain.h>
#include <sys/kern_control.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <netinet/ip_var.h>
#include <stddef.h>
#include <stdio.h>
#define S(t) printf("sizeof(%s)=%zu\n", #t, sizeof(t))
#define O(t,f) printf("  %s.%s=%zu\n", #t, #f, offsetof(t,f))
int main(void){
 S(struct if_data); S(struct if_data64); S(struct if_msghdr); S(struct if_msghdr2); S(struct ifa_msghdr); S(struct ifma_msghdr); S(struct ifma_msghdr2); S(struct rt_msghdr); S(struct rt_msghdr2); S(struct rt_metrics);
 S(struct ifreq); S(struct ifaliasreq); S(struct in6_aliasreq); S(struct in6_ifreq); S(struct ifconf); S(struct ifmediareq); S(struct ifdevmtu); S(struct sockaddr_dl); S(struct sockaddr_in6); S(struct sockaddr_in); S(struct kev_request); S(struct kern_event_msg); S(struct sockaddr_sys); S(struct sockaddr_ctl); S(struct ctl_info); S(struct in6_addrlifetime); S(struct in6_ndireq); S(struct in_aliasreq); S(struct ifkpi); S(struct net_event_data); S(struct kev_in_data); S(struct kev_in6_data);
 O(struct if_data,ifi_mtu); O(struct if_data,ifi_ipackets); O(struct if_data,ifi_lastchange); O(struct if_data,ifi_recvtiming); O(struct if_data,ifi_hwassist);O(struct if_data,ifi_reserved1);
 O(struct if_msghdr,ifm_data); O(struct if_msghdr2,ifm_data); O(struct rt_msghdr,rtm_flags);O(struct rt_msghdr,rtm_rmx); O(struct rt_msghdr2,rtm_rmx); O(struct rt_msghdr2,rtm_parentflags);O(struct rt_msghdr2,rtm_refcnt);
 O(struct if_data64,ifi_ipackets);O(struct if_data64,ifi_lastchange); O(struct ifreq,ifr_ifru); O(struct in6_ifreq, ifr_ifru); O(struct ifmediareq,ifm_ulist);O(struct ifmediareq,ifm_count);
 printf("RTM_VERSION=%d RTM_IFINFO=%d NEWADDR=%d IFINFO2=%d NEWMADDR2=%d GET2=%d RTM_GET=%d RTM_ADD=%d RTM_CHANGE=%d RTM_DELETE=%d RTM_LOSING=%d RTM_NEWADDR=%d RTM_DELADDR=%d\n", RTM_VERSION,RTM_IFINFO,RTM_NEWADDR,RTM_IFINFO2,RTM_NEWMADDR2,RTM_GET2,RTM_GET,RTM_ADD,RTM_CHANGE,RTM_DELETE,RTM_LOSING,RTM_NEWADDR,RTM_DELADDR);
 printf("NET_RT: DUMP=%d FLAGS=%d IFLIST=%d STAT=%d TRASH=%d IFLIST2=%d DUMP2=%d \n", NET_RT_DUMP,NET_RT_FLAGS,NET_RT_IFLIST,NET_RT_STAT,NET_RT_TRASH,NET_RT_IFLIST2,NET_RT_DUMP2);
 printf("RTAX_MAX=%d RTF_UP=%x GATEWAY=%x HOST=%x DYNAMIC=%x STATIC=%x CLONING=%x XRESOLVE=%x LLINFO=%x REJECT=%x BLACKHOLE=%x PROTO1=%x PRCLONING=%x WASCLONED=%x GLOBAL=%x IFSCOPE=%x PROXY=%x ROUTER=%x\n",RTAX_MAX,RTF_UP,RTF_GATEWAY,RTF_HOST,RTF_DYNAMIC,RTF_STATIC,RTF_CLONING,RTF_XRESOLVE,RTF_LLINFO,RTF_REJECT,RTF_BLACKHOLE,RTF_PROTO1,RTF_PRCLONING,RTF_WASCLONED,RTF_GLOBAL,RTF_IFSCOPE,RTF_PROXY,RTF_ROUTER);
 printf("IFF: UP=%x BC=%x LOOP=%x P2P=%x RUN=%x NOARP=%x PROMISC=%x ALLMULTI=%x OACTIVE=%x SIMPLEX=%x LINK0=%x LINK1=%x LINK2=%x MCAST=%x ALTPHYS=%x\n",IFF_UP,IFF_BROADCAST,IFF_LOOPBACK,IFF_POINTOPOINT,IFF_RUNNING,IFF_NOARP,IFF_PROMISC,IFF_ALLMULTI,IFF_OACTIVE,IFF_SIMPLEX,IFF_LINK0,IFF_LINK1,IFF_LINK2,IFF_MULTICAST,IFF_ALTPHYS);
 printf("AF_INET6=%d AF_SYSTEM=%d AF_LINK=%d AF_ROUTE=%d PF_SYSTEM=%d SYSPROTO_EVENT=%d SYSPROTO_CONTROL=%d AF_SYS_CONTROL=%d IFT_ETHER=%d IFT_LOOP=%d IFT_GIF=%d IFT_STF=%d IFT_OTHER=%d\n",AF_INET6,AF_SYSTEM,AF_LINK,AF_ROUTE,PF_SYSTEM,SYSPROTO_EVENT,SYSPROTO_CONTROL,AF_SYS_CONTROL,IFT_ETHER,IFT_LOOP,IFT_GIF,IFT_STF,IFT_OTHER);
 return 0;}
