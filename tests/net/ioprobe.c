/*
 * ioprobe IFNAME: call every interface ioctl that takes a `struct ifreq` (32 bytes) or a `struct in6_ifreq` (288 bytes) of XNU on the interface and print the result code
 * and errno, so that macOS and pearOS can be compared line by line.  The list comes from xnu bsd/sys/sockio.h, netinet6/in6_var.h (numbers) and the sizes measured on macOS
 * (tests/net/layout.mac.txt).  Only the commands that read are called (a write could change the interface).  BSD-2-Clause, pearOS.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IN 0x80000000u
#define OUT 0x40000000u
static const struct { const char *name; int num; int size; } cmds[] = {
#include "ioprobe.list"
};

int
main(int argc, char **argv)
{
	const char *ifn = argc > 1 ? argv[1] : "lo0";
	int s4 = socket(AF_INET, SOCK_DGRAM, 0), s6 = socket(AF_INET6, SOCK_DGRAM, 0);

	for (unsigned i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
		unsigned long cmd = (IN | OUT) | ((unsigned long)cmds[i].size << 16) | ('i' << 8) | cmds[i].num;
		char buf[512];
		int rc;

		memset(buf, 0, sizeof(buf));
		strlcpy(buf, ifn, 16);
		rc = ioctl(cmds[i].size == 288 ? s6 : s4, cmd, buf);
		printf("%-28s cmd=0x%08lx rc=%d errno=%d", cmds[i].name, cmd, rc, rc < 0 ? errno : 0);
		if (rc == 0) {
			printf(" data=");
			for (int k = 16; k < 16 + 16; k++)
				printf("%02x", (unsigned char)buf[k]);
		}
		printf("\n");
	}
	return 0;
}
