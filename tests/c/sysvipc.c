/* sysvipc: the sysctls of ipcs(1), kern.sysv.ipcs.{shm,sem,msg}: CONF answers in ipcs_data, ITER lists a segment, a semaphore set and a queue made
 * here and ends with ENOENT, a wrong ipcs_datalen is EINVAL.  Freestanding (dsys.h).  The same lines on a Mac:
 *   clang -ffreestanding -e __start -nostdlib sysvipc.c -lSystem -o sysvipc && ./sysvipc */
#include "dsys.h"

#define SYS_write	4
#define SYS_getpid	20
#define SYS_getuid	24
#define SYS_semctl	254
#define SYS_semget	255
#define SYS_msgctl	258
#define SYS_msgget	259
#define SYS_shmctl	263
#define SYS_shmget	265
#define SYS_sysctlbyname 274

#define IPC_CREAT	01000
#define IPC_EXCL	02000
struct cmd { int magic, op, cursor, datalen; void *data; };

#define SC(n, a, b, c, d, e, f) dsys(n, (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))

static void say(const char *s)
{
	int n = 0;

	while (s[n]) n++;
	SC(SYS_write, 1, s, n, 0, 0, 0);
}

static void line(const char *name, const char *what, int ok, int *bad)
{
	say(name); say(what); say(ok ? " ok\n" : " WRONG\n");
	if (!ok) (*bad)++;
}

static i64 ipc(const char *name, struct cmd *c, unsigned long *n)
{
	int len = 0;

	while (name[len]) len++;
	return SC(SYS_sysctlbyname, name, len, c, n, c, sizeof(*c));
}

static int run(void)
{
	static const char *names[3] = { "kern.sysv.ipcs.shm", "kern.sysv.ipcs.sem", "kern.sysv.ipcs.msg" };
	static const int conf_len[3] = { 40, 40, 24 }, iter_len[3] = { 76, 72, 116 };
	static long buf[16];
	int key = 0x70690000 | ((int)SC(SYS_getpid, 0, 0, 0, 0, 0, 0) & 0xfff0), id[3], bad = 0;
	unsigned uid = (unsigned)SC(SYS_getuid, 0, 0, 0, 0, 0, 0);

	id[0] = SC(SYS_shmget, key, 8192, IPC_CREAT | IPC_EXCL | 0600, 0, 0, 0);
	id[1] = SC(SYS_semget, key + 1, 3, IPC_CREAT | IPC_EXCL | 0600, 0, 0, 0);
	id[2] = SC(SYS_msgget, key + 2, IPC_CREAT | IPC_EXCL | 0600, 0, 0, 0, 0);
	for (int w = 0; w < 3; w++) {
		struct cmd c = { 1, 1 << (4 * w), 0, conf_len[w], buf };
		unsigned long n = sizeof(c);
		i64 r = ipc(names[w], &c, &n);
		int found = 0, count = 0;

		line(names[w], " conf", r == 0 && n == 0, &bad);
		c.op = 2 << (4 * w);
		c.cursor = 0;
		c.data = buf;
		c.datalen = iter_len[w] + 4;
		n = sizeof(c);
		line(names[w], " wrong length is EINVAL", ipc(names[w], &c, &n) == -22, &bad);
		c.datalen = iter_len[w];
		for (;;) {
			c.data = buf;		/* XNU hands back another pointer */
			n = sizeof(c);
			r = ipc(names[w], &c, &n);
			if (r != 0 || count++ > 100000)
				break;
			if ((unsigned)buf[0] == uid && ((int *)buf)[5] == key + w)
				found = 1;
		}
		line(names[w], " lists ours", found, &bad);
		line(names[w], " ends with ENOENT", r == -2, &bad);
	}
	SC(SYS_shmctl, id[0], 0, 0, 0, 0, 0);
	SC(SYS_semctl, id[1], 0, 0, 0, 0, 0);
	SC(SYS_msgctl, id[2], 0, 0, 0, 0, 0);
	say(bad ? "sysvipc: FAILED\n" : "sysvipc: 0 wrong\n");
	return bad != 0;
}

void _start(void)
{
	SC(SYS_exit, run(), 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
