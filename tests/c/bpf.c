/*
 * bpf: what configd and its IPConfiguration need beside the interface ioctls (src/net_xnu_bpf.c, net_xnu_ioctl.c, syscalls_compat.c), with raw Darwin system calls:
 *   - /dev/bpf: BIOCSETIF with XNU's struct ifreq, BIOCSETTC accepted, the records read have XNU's struct bpf_hdr (32 bit timeval, 4 byte alignment);
 *   - SIOCPROTOATTACH succeeds on an interface and answers ENXIO for one that does not exist;
 *   - sendmsg to an AF_INET6 address of Darwin (family 30) without control data;
 *   - sysctl kern.hostname is writable (sethostname).
 * The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_open	5
#define	SYS_sendmsg	28
#define	SYS_ioctl	54
#define	SYS_socket	97
#define	SYS_sendto	133
#define	SYS_sysctl	202

#define	BIOCGBLEN	0x40044266u
#define	BIOCSETIF	0x8020426cu
#define	BIOCIMMEDIATE	0x80044270u
#define	BIOCSETTC	0x8004427bu
#define	SIOCPROTOATTACH	0xc0206950u

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }

static int bad;
static void check(const char *what, int ok)
{
	if (ok) { out("ok   "); out(what); out("\n"); }
	else { bad++; out("FAIL "); out(what); out("\n"); }
}

struct ifreq32 { char name[16]; unsigned char u[16]; };
struct bpfhdr { int sec, usec; unsigned caplen, datalen; unsigned short hdrlen; } __attribute__((packed));
struct sin_ { unsigned char len, family; unsigned short port; unsigned char addr[4]; char zero[8]; };
struct sin6_ { unsigned char len, family; unsigned short port; unsigned flow; unsigned char addr[16]; unsigned scope; };
struct iov_ { const void *base; u64 len; };
struct msg_ { const void *name; unsigned namelen; struct iov_ *iov; int iovlen; void *control; unsigned controllen; int flags; };

static char buf[1 << 16];

void cmain(void)
{
	static struct ifreq32 r = { "lo0", { 0 } }, none = { "nosuch9", { 0 } };
	static struct sin_ to = { 16, 2, 0x0900, { 127, 0, 0, 1 }, { 0 } };
	static struct sin6_ to6 = { 28, 30, 0x0900, 0, { [15] = 1 }, 0 };
	static unsigned blen, one = 1, tc = 0;
	i64 fd = dsys(SYS_open, (i64)"/dev/bpf", 2, 0, 0, 0, 0), s, n;

	check("open /dev/bpf", fd >= 0);
	check("BIOCGBLEN", dsys(SYS_ioctl, fd, BIOCGBLEN, (i64)&blen, 0, 0, 0) == 0 && blen > 0 && blen <= sizeof(buf));
	check("BIOCSETTC", dsys(SYS_ioctl, fd, BIOCSETTC, (i64)&tc, 0, 0, 0) == 0);
	check("BIOCIMMEDIATE", dsys(SYS_ioctl, fd, BIOCIMMEDIATE, (i64)&one, 0, 0, 0) == 0);
	check("BIOCSETIF lo0 (32 byte ifreq)", dsys(SYS_ioctl, fd, BIOCSETIF, (i64)&r, 0, 0, 0) == 0);
	s = dsys(SYS_socket, 2, 2, 0, 0, 0, 0);
	check("UDP datagram sent", dsys(SYS_sendto, s, (i64)"pear", 4, 0, (i64)&to, 16) == 4);
	n = dsys(SYS_read, fd, (i64)buf, blen, 0, 0, 0);
	{
		const struct bpfhdr *h = (const struct bpfhdr *)buf;

		check("record: XNU bpf_hdr of DLT_NULL (hdrlen 20)", n >= 20 && h->hdrlen == 20 && h->caplen == h->datalen && h->sec > 1000000000 && h->usec >= 0 && h->usec < 1000000);
		check("record: the IP packet follows", n >= (i64)(h->hdrlen + h->caplen) && h->caplen == 4 + 20 + 8 + 4 && buf[h->hdrlen] == 2 && (unsigned char)buf[h->hdrlen + 4] == 0x45);
	}
	check("SIOCPROTOATTACH lo0", dsys(SYS_ioctl, s, SIOCPROTOATTACH, (i64)&r, 0, 0, 0) == 0);
	check("SIOCPROTOATTACH of no interface is ENXIO", dsys(SYS_ioctl, s, SIOCPROTOATTACH, (i64)&none, 0, 0, 0) == -6);
	{
		static struct iov_ iov = { "pear", 4 };
		static struct msg_ m;
		i64 s6 = dsys(SYS_socket, 30, 2, 0, 0, 0, 0);

		m.name = &to6; m.namelen = 28; m.iov = &iov; m.iovlen = 1;
		check("sendmsg to an AF_INET6 address (30), no control data", dsys(SYS_sendmsg, s6, (i64)&m, 0, 0, 0, 0) == 4);
	}
	{
		static int mib[2] = { 1, 10 };	/* kern.hostname */
		static char old[256];
		u64 len = sizeof(old);

		check("sysctl kern.hostname read", dsys(SYS_sysctl, (i64)mib, 2, (i64)old, (i64)&len, 0, 0) == 0);
		check("sysctl kern.hostname write", dsys(SYS_sysctl, (i64)mib, 2, 0, 0, (i64)"bpftest", 7) == 0);
		(void)dsys(SYS_sysctl, (i64)mib, 2, 0, 0, (i64)old, (i64)slen(old));
	}
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
