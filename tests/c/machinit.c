/*
 * A Mach-O file as process 1: the kernel starts it from init_path before any other program, so darwinator has no vector of init to copy.  It writes a line
 * on the console and becomes the FreeBSD init, so the machine boots as usual.  No dyld.  Test by hand in a VM (loader: darwinator_load="YES",
 * init_path="/root/machinit:/sbin/init"); the line is in the console log.
 */
#include "dsys.h"

#define	SYS_execve	59

static void
say(int fd, const char *s)
{
	long n = 0;

	while (s[n] != 0)
		n++;
	dsys(SYS_write, fd, (i64)s, n, 0, 0, 0);
}

void
start(void)
{
	static const char *av[] = { "/sbin/init", 0 }, *ev[] = { 0 };
	long fd = dsys(SYS_open, (i64)"/dev/console", 1 /* O_WRONLY */, 0, 0, 0, 0);

	say((int)fd, dsys(SYS_getpid, 0, 0, 0, 0, 0, 0) == 1 ? "machinit: a Mach-O file is process 1\r\n" : "machinit: not process 1\r\n");
	dsys(SYS_close, fd, 0, 0, 0, 0, 0);
	dsys(SYS_execve, (i64)av[0], (i64)av, (i64)ev, 0, 0, 0);
	dsys(SYS_exit, 1, 0, 0, 0, 0, 0);
}

void __attribute__((force_align_arg_pointer))
_start(void)
{
	start();
}
