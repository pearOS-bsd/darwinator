/*
 * scmrights: descriptors passed over a Unix socket with sendmsg and recvmsg, with the control message laid out as Darwin does (the data at 12, aligned to 4).
 * darwinator once handed the buffers to FreeBSD as they were, which expects the data at 16: no Mac program could pass a descriptor, among them the dns_sd client
 * that getaddrinfo uses.  Raw system calls, no libSystem: it runs in CI.  The exit status is the number of failures.
 */
#include "dsys.h"

#define	SYS_recvmsg	27
#define	SYS_sendmsg	28
#define	SYS_socketpair	135

struct iov { void *base; u64 len; };
struct msg { void *name; unsigned namelen; struct iov *iov; int iovlen; void *control; unsigned controllen; int flags; };
struct cm { unsigned len; int level, type; int fd[3]; };

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { dsys(SYS_write, 1, (i64)s, (i64)slen(s), 0, 0, 0); }

/* n descriptors, the receiver has room bytes for the control data: 0 when what arrives is right */
static int pass(int n, unsigned room)
{
	int sv[2], p[3][2], i;
	char c = 'x', d = 0, got;
	struct iov io = { &c, 1 }, ri = { &d, 1 };
	struct cm snd = { 0 }, rcv = { 0 };
	struct msg m = { 0, 0, &io, 1, &snd, 12 + 4 * (unsigned)n, 0 }, r = { 0, 0, &ri, 1, &rcv, room, 0 };

	if (dsys(SYS_socketpair, 1, 1, 0, (i64)sv, 0, 0) != 0)
		return 1;
	snd.len = 12 + 4 * (unsigned)n;
	snd.level = 0xffff;		/* SOL_SOCKET */
	snd.type = 1;			/* SCM_RIGHTS */
	for (i = 0; i < n; i++) {
		if (dsys(SYS_socketpair, 1, 1, 0, (i64)p[i], 0, 0) != 0)
			return 1;
		snd.fd[i] = p[i][1];
	}
	if (dsys(SYS_sendmsg, sv[0], (i64)&m, 0, 0, 0, 0) != 1)
		return 1;
	for (i = 0; i < n; i++)
		dsys(SYS_close, p[i][1], 0, 0, 0, 0, 0);
	if (dsys(SYS_recvmsg, sv[1], (i64)&r, 0, 0, 0, 0) != 1 || d != 'x')
		return 1;
	if (room >= 12 + 4 * (unsigned)n) {
		if (r.controllen != 12 + 4 * (unsigned)n || rcv.len != r.controllen || rcv.level != 0xffff || rcv.type != 1 || (r.flags & 0x20 /* MSG_CTRUNC */))
			return 1;
		for (i = 0; i < n; i++) {	/* the descriptor that arrived writes to the other end */
			got = 0;
			if (dsys(SYS_write, rcv.fd[i], (i64)"y", 1, 0, 0, 0) != 1 || dsys(SYS_read, p[i][0], (i64)&got, 1, 0, 0, 0) != 1 || got != 'y')
				return 1;
			dsys(SYS_close, rcv.fd[i], 0, 0, 0, 0, 0);
		}
	} else {
		if (!(r.flags & 0x20) || r.controllen != 0)
			return 1;
		got = 0;			/* and the descriptors that did not fit are closed: the other end sees the end of the file */
		for (i = 0; i < n; i++)
			if (dsys(SYS_read, p[i][0], (i64)&got, 1, 0, 0, 0) != 0)
				return 1;
	}
	for (i = 0; i < n; i++)
		dsys(SYS_close, p[i][0], 0, 0, 0, 0, 0);
	dsys(SYS_close, sv[0], 0, 0, 0, 0, 0);
	dsys(SYS_close, sv[1], 0, 0, 0, 0, 0);
	return 0;
}

static int check(const char *what, int bad) { out(bad ? "FAIL " : "ok "); out(what); out("\n"); return bad; }

void cmain(void)
{
	int bad = 0;

	bad += check("one descriptor, room of CMSG_SPACE(int) of Darwin", pass(1, 16));
	bad += check("three descriptors", pass(3, 24));
	bad += check("two descriptors, more room", pass(2, 24));
	bad += check("no room: MSG_CTRUNC, the descriptors are closed", pass(3, 16));
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall cmain\n\tud2\n");
#else
__asm__(".globl _start\n_start:\n\tbl cmain\n\tbrk #0\n");
#endif
