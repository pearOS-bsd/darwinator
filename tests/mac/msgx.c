/*
 * recvmsg_x / sendmsg_x (the batched datagram calls of Network.framework and of QUIC stacks): what macOS 26.7.2 does.  The same binary runs on a Mac and on darwinator.
 *   cc -O1 -o msgx tests/mac/msgx.c && ./msgx
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct msghdr_x {			/* xnu bsd/sys/socket_private.h */
	void		*msg_name;
	socklen_t	msg_namelen;
	struct iovec	*msg_iov;
	int		msg_iovlen;
	void		*msg_control;
	socklen_t	msg_controllen;
	int		msg_flags;
	size_t		msg_datalen;
};
extern ssize_t recvmsg_x(int, const struct msghdr_x *, unsigned, int);
extern ssize_t sendmsg_x(int, const struct msghdr_x *, unsigned, int);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)

#define N 4
static void
setup(struct msghdr_x *m, struct iovec *v, char buf[N][64], struct sockaddr_in *from, int names)
{
	memset(m, 0, N * sizeof(*m));
	for (int i = 0; i < N; i++) {
		v[i].iov_base = buf[i]; v[i].iov_len = 64;
		m[i].msg_iov = &v[i]; m[i].msg_iovlen = 1;
		if (names) { m[i].msg_name = &from[i]; m[i].msg_namelen = sizeof(from[i]); }
	}
}

static void *late(void *a) { usleep(200000); send((int)(intptr_t)a, "late", 4, 0); return 0; }

int
main(void)
{
	struct msghdr_x m[N];
	struct iovec v[N];
	char buf[N][64], out[N][64];
	struct sockaddr_in a, from[N];
	socklen_t len = sizeof(a);
	int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0), on = 1;
	ssize_t n;

	memset(&a, 0, sizeof(a)); a.sin_len = sizeof(a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(bind(r, (void *)&a, sizeof(a)) == 0, "bind");
	getsockname(r, (void *)&a, &len);

	/* not connected: every message has its address */
	setup(m, v, out, &a, 0);
	for (int i = 0; i < N; i++) {
		snprintf(out[i], 64, "message %d", i); v[i].iov_len = strlen(out[i]) + i;
		m[i].msg_name = &a; m[i].msg_namelen = sizeof(a);
	}
	setsockopt(r, IPPROTO_IP, IP_RECVDSTADDR, &on, sizeof(on));
	n = sendmsg_x(s, m, 3, 0);
	CHECK(n == 3, "sendmsg_x unconnected: %zd", n);
	usleep(100000);

	setup(m, v, buf, from, 1);
	char ctl[N][64];
	for (int i = 0; i < N; i++) { m[i].msg_control = ctl[i]; m[i].msg_controllen = 64; }
	n = recvmsg_x(r, m, N, 0);			/* blocking socket: what is there, no wait for the fourth */
	CHECK(n == 3, "recvmsg_x: %zd", n);
	for (int i = 0; i < n && i < N; i++) {
		CHECK(m[i].msg_datalen == strlen("message 0") + i && memcmp(buf[i], "message ", 8) == 0 && buf[i][8] == '0' + i, "message %d: len %zu", i, m[i].msg_datalen);
		CHECK(m[i].msg_namelen == sizeof(struct sockaddr_in) && from[i].sin_family == AF_INET && from[i].sin_addr.s_addr == htonl(INADDR_LOOPBACK), "from %d: %u", i, m[i].msg_namelen);
		printf("info control %d: %u\n", i, m[i].msg_controllen);
		CHECK(m[i].msg_controllen == 16 && ((struct cmsghdr *)ctl[i])->cmsg_type == IP_RECVDSTADDR, "control: %u", m[i].msg_controllen);
		CHECK(m[i].msg_flags == 0, "flags %d: %#x", i, m[i].msg_flags);
	}

	/* truncation */
	sendto(s, "0123456789", 10, 0, (void *)&a, sizeof(a));
	usleep(50000);
	setup(m, v, buf, from, 0); v[0].iov_len = 4;
	n = recvmsg_x(r, m, N, MSG_DONTWAIT);
	CHECK(n == 1 && m[0].msg_datalen == 4, "truncated: %zd %zu", n, m[0].msg_datalen);
	printf("info truncated msg_flags %#x\n", m[0].msg_flags);

	/* nothing there */
	setup(m, v, buf, from, 0);
	errno = 0; n = recvmsg_x(r, m, N, MSG_DONTWAIT);
	CHECK(n == -1 && errno == EWOULDBLOCK, "empty, MSG_DONTWAIT: %zd", n);
	fcntl(r, F_SETFL, O_NONBLOCK);
	errno = 0; n = recvmsg_x(r, m, N, 0);
	CHECK(n == -1 && errno == EWOULDBLOCK, "empty, non-blocking: %zd", n);
	fcntl(r, F_SETFL, 0);

	/* arguments */
	errno = 0; n = recvmsg_x(r, m, N, MSG_PEEK);
	CHECK(n == -1 && errno == EINVAL, "MSG_PEEK: %zd", n);
	errno = 0; n = recvmsg_x(r, m, 0, MSG_DONTWAIT);
	CHECK(n == -1 && errno == EINVAL, "count 0: %zd", n);
	errno = 0; n = recvmsg_x(-1, m, 1, MSG_DONTWAIT);
	CHECK(n == -1 && errno == EBADF, "bad descriptor: %zd", n);
	int pfd[2]; pipe(pfd);
	errno = 0; n = recvmsg_x(pfd[0], m, 1, MSG_DONTWAIT);
	CHECK(n == -1 && errno == ENOTSOCK, "pipe: %zd", n);
	errno = 0; n = sendmsg_x(s, m, 0, 0);
	printf("info sendmsg_x count 0 = %zd errno %d\n", n, n < 0 ? errno : 0);

	/* connected: blocking receive waits for the first */
	int u[2];
	CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, u) == 0, "socketpair");
	pthread_t t; pthread_create(&t, 0, late, (void *)(intptr_t)u[0]);
	setup(m, v, buf, from, 0);
	n = recvmsg_x(u[1], m, N, 0);
	CHECK(n == 1 && m[0].msg_datalen == 4 && memcmp(buf[0], "late", 4) == 0, "blocking: %zd", n);
	pthread_join(t, 0);

	CHECK(connect(s, (void *)&a, sizeof(a)) == 0, "connect");
	setup(m, v, out, from, 0);
	for (int i = 0; i < N; i++) { out[i][0] = 'a' + i; v[i].iov_len = 1; }
	n = sendmsg_x(s, m, N, 0);
	CHECK(n == N, "sendmsg_x connected: %zd", n);
	usleep(100000);
	setup(m, v, buf, from, 0);
	n = recvmsg_x(r, m, 2, 0);
	CHECK(n == 2 && buf[0][0] == 'a' && buf[1][0] == 'b', "first two: %zd", n);
	n = recvmsg_x(r, m, N, 0);
	CHECK(n == 2 && buf[0][0] == 'c' && buf[1][0] == 'd', "the rest: %zd", n);

	/* a message that cannot be sent ends the batch: the count of those sent */
	setup(m, v, out, from, 0);
	static char big[100000];
	for (int i = 0; i < 3; i++) v[i].iov_len = 1;
	v[2].iov_base = big; v[2].iov_len = sizeof(big);
	n = sendmsg_x(s, m, 3, 0);
	CHECK(n == 2, "partial batch: %zd", n);
	setup(m, v, out, from, 0); v[0].iov_base = big; v[0].iov_len = sizeof(big);
	errno = 0; n = sendmsg_x(s, m, 1, 0);
	CHECK(n == -1 && errno == EMSGSIZE, "too big alone: %zd", n);

	printf("msgx: %d failure(s)\n", fails);
	return (fails != 0);
}
