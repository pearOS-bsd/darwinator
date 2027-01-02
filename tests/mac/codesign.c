/*
 * codesign: what the kernel says of the calling program's code signature.  The same binaries run on a Mac and on darwinator (codesign.sh signs and runs them).
 * "codesign" prints csops answers; "codesign child" also checks a forked child.
 */
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int csops(pid_t, unsigned int, void *, size_t);
int csops_audittoken(pid_t, unsigned int, void *, size_t, audit_token_t *);

static void
show(pid_t pid, const char *who)
{
	unsigned char b[65536], h[20];
	uint32_t fl = 0, len, i;
	int r;

	r = csops(pid, 0, &fl, sizeof(fl));
	printf("%s status r=%d flags=%#x\n", who, r, fl);
	memset(h, 0, sizeof(h));
	errno = 0;
	r = csops(pid, 5, h, sizeof(h));
	printf("%s cdhash r=%d errno=%d ", who, r, r ? errno : 0);
	for (i = 0; i < 20; i++)
		printf("%02x", h[i]);
	printf("\n");
	memset(b, 0, sizeof(b));
	errno = 0;
	r = csops(pid, 7, b, sizeof(b));
	len = (uint32_t)b[4] << 24 | b[5] << 16 | b[6] << 8 | b[7];
	printf("%s entitlements r=%d errno=%d len=%u\n", who, r, r ? errno : 0, r ? 0 : len);
	if (r == 0 && len > 8)
		printf("[%.*s]\n", (int)(len - 8), (char *)b + 8);
	memset(b, 0, sizeof(b));
	errno = 0;
	r = csops(pid, 11, b, sizeof(b));
	printf("%s identity r=%d errno=%d %s\n", who, r, r ? errno : 0, r ? "" : (char *)b + 8);
	memset(b, 0, sizeof(b));
	errno = 0;
	r = csops(pid, 14, b, sizeof(b));
	printf("%s team r=%d errno=%d\n", who, r, r ? errno : 0);
}

int
main(int argc, char **argv)
{
	audit_token_t tok;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	uint32_t fl;
	int r;

	setvbuf(stdout, NULL, _IONBF, 0);
	show(getpid(), "self");
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&tok, &n) == KERN_SUCCESS) {
		errno = 0;
		r = csops_audittoken(getpid(), 0, &fl, sizeof(fl), &tok);
		printf("token r=%d errno=%d\n", r, r ? errno : 0);
		tok.val[7]++;
		errno = 0;
		r = csops_audittoken(getpid(), 0, &fl, sizeof(fl), &tok);
		printf("token with another pidversion r=%d errno=%d\n", r, r ? errno : 0);
	}
	if (argc > 1 && strcmp(argv[1], "child") == 0) {
		pid_t pid = fork();
		int st;

		if (pid == 0) {
			show(getpid(), "child");
			_exit(0);
		}
		waitpid(pid, &st, 0);
		errno = 0;
		r = csops(pid, 0, &fl, sizeof(fl));
		printf("dead child r=%d errno=%d\n", r, r ? errno : 0);
	}
	return (0);
}
