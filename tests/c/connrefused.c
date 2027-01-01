/*
 * connrefused: a non-blocking connect to a port nobody listens on says EINPROGRESS, never ECONNREFUSED at once; the socket becomes writable and SO_ERROR
 * has the refusal.  macOS 26.7.2 does this every time; FreeBSD refuses some of the loopback connects inside connect().  Raw system calls, no libSystem.
 */
#include "dsys.h"

#define	SYS_select	93
#define	SYS_fcntl	92
#define	SYS_socket	97
#define	SYS_connect	98
#define	SYS_getsockopt	118

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }

void cmain(void)
{
	/* sockaddr_in of Darwin: length, family, port 1 (network order), 127.0.0.1 */
	unsigned char a[16] = { 16, 2, 0, 1, 127, 0, 0, 1 };
	int bad = 0, i;

	for (i = 0; i < 2000 && bad < 5; i++) {
		i64 s = dsys(SYS_socket, 2, 1, 0, 0, 0, 0);
		int e = 0;
		unsigned n = sizeof(e);
		u64 w[16];
		struct dtimeval t = { 2, 0, 0 };
		int k;

		dsys(SYS_fcntl, s, 4 /* F_SETFL */, 4 /* O_NONBLOCK */, 0, 0, 0);
		if (dsys(SYS_connect, s, (i64)a, 16, 0, 0, 0) != -36 /* EINPROGRESS */)
			bad++;
		else {
			for (k = 0; k < 16; k++)
				((volatile u64 *)w)[k] = 0;
			w[s / 64] = 1UL << (s % 64);
			if (dsys(SYS_select, s + 1, 0, (i64)w, 0, (i64)&t, 0) != 1 ||
			    dsys(SYS_getsockopt, s, 0xffff /* SOL_SOCKET */, 0x1007 /* SO_ERROR */, (i64)&e, (i64)&n, 0) != 0 || e != 61 /* ECONNREFUSED */)
				bad++;
		}
		dsys(SYS_close, s, 0, 0, 0, 0, 0);
	}
	out(bad ? "FAIL " : "ok   ");
	out("connrefused (a refused non-blocking connect is reported later)\n");
	dsys(SYS_exit, bad != 0, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
