/*
 * A dynamic Mach-O program as process 1: pearOS' dyld and libSystem from the root disk.  It reports what a launchd needs from them and
 * becomes the FreeBSD init.  No header of Apple's.  Build on FreeBSD with the root of libsystem tools/full.sh (ROOT), copy ROOT/usr/lib to /usr/lib of a
 * test VM and set init_path="/root/pid1probe:/sbin/init" in loader.conf with darwinator_load="YES":
 *   clang --target=x86_64-apple-macosx14.0 -ffreestanding -fno-builtin -fno-stack-protector -c pid1probe.c
 *   ld64.lld -arch x86_64 -platform_version macos 14.0 14.0 -syslibroot ROOT -e _main -o pid1probe pid1probe.o ROOT/usr/lib/libSystem.B.dylib
 */
typedef unsigned int u32;
struct passwd { char *pw_name, *pw_passwd; u32 pw_uid, pw_gid; };
extern int printf(const char *, ...);
extern int open(const char *, int, ...);
extern int dup2(int, int);
extern int getpid(void);
extern struct passwd *getpwnam(const char *);
extern u32 mach_task_self_;
extern int mach_port_allocate(u32, int, u32 *);
extern int mach_port_insert_right(u32, u32, u32, int);
extern int task_set_special_port(u32, int, u32);
extern int posix_spawn(int *, const char *, const void *, const void *, char *const *, char *const *);
extern int waitpid(int, int *, int);
extern int fflush(void *);
extern void *__stdoutp;
extern int execv(const char *, char *const *);
extern int *__error(void);

int
main(int argc, char **argv)
{
	int fd = open("/dev/console", 1), pid = 0, st = -1, r, k;
	u32 port = 0;
	struct passwd *pw;
	char *sh[] = { "/bin/sh", "-c", "echo pid1probe: a child of process 1 runs > /dev/console", 0 }, *in[] = { "/sbin/init", 0 }, *ev[] = { 0 };

	dup2(fd, 1);
	dup2(fd, 2);
	printf("pid1probe: pid %d argc %d\r\n", getpid(), argc);
	pw = getpwnam("root");
	printf("pid1probe: getpwnam root %s uid %u\r\n", pw ? "ok" : "FAILED", pw ? pw->pw_uid : 0);
	k = mach_port_allocate(mach_task_self_, 1, &port);
	k |= mach_port_insert_right(mach_task_self_, port, port, 20);
	k |= task_set_special_port(mach_task_self_, 4, port);
	printf("pid1probe: bootstrap port %s (kr %x)\r\n", k ? "FAILED" : "set", k);
	r = posix_spawn(&pid, sh[0], 0, 0, sh, ev);
	if (r == 0)
		waitpid(pid, &st, 0);
	printf("pid1probe: posix_spawn %d status %d\r\n", r, st);
	fflush(__stdoutp);
	execv(in[0], in);
	printf("pid1probe: execv failed %d\r\n", *__error());
	return (1);
}
