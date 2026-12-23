/* csopsprobe: what csops tells about this process (the same output on a Mac and on darwinator) */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
static void hexd(const unsigned char *b, size_t n) { for (size_t i = 0; i < n && i < 16; i++) printf("%02x", b[i]); }
int main(int argc, char **argv) {
	pid_t pid = getpid();
	static unsigned char buf[65536];
	uint32_t st = 0xdeadbeef;
	int rc;
	int ops[] = { 0, 4, 5, 6, 7, 8, 10, 11, 14, 16, 17 };
	for (unsigned k = 0; k < sizeof(ops) / sizeof(ops[0]); k++) {
		int op = ops[k];
		memset(buf, 0, 64);
		errno = 0;
		if (op == 0) { st = 0xdeadbeef; rc = csops(pid, 0, &st, 4); printf("op 0 STATUS rc=%d errno=%d flags=%#x\n", rc, errno, st); continue; }
		rc = csops(pid, op, buf, sizeof(buf));
		int e = errno;
		printf("op %d rc=%d errno=%d", op, rc, rc ? e : 0);
		if (rc == 0 || e == ERANGE) { printf(" head="); hexd(buf, 16); }
		if (rc == 0 && (op == 7 || op == 11 || op == 16)) {
			unsigned len = (buf[4] << 24) | (buf[5] << 16) | (buf[6] << 8) | buf[7];
			printf(" blen=%u", len);
			if (len > 12 && len < sizeof(buf)) printf(" tail=%02x%02x%02x%02x", buf[len-4], buf[len-3], buf[len-2], buf[len-1]);
			if (op == 7 && len > 8 && len < sizeof(buf)) printf("\n%.*s", (int)(len - 8), buf + 8);
			if (op == 11) printf(" id=%s", buf + 8);
		}
		if (rc == 0 && op == 4) printf(" path=%s", buf);
		printf("\n");
	}
	return 0;
}
