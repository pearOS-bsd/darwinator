/*
 * A general protection fault (a load from an address that is not canonical, a privileged instruction) of a Darwin program is SIGSEGV with
 * si_code 0, as on macOS 26.7.2, whichever of SIGSEGV and SIGBUS the program handles, and not SIGBUS as FreeBSD raises it.  x86-64 only.
 * Exit status: the number of cases that were wrong.
 */
#include "dsys.h"

#define	SYS_fork	2
#define	SYS_wait4	7
#define	SYS_kill	37
#define	SYS_sigaction	46
#define	SIGBUS_D	10
#define	SIGSEGV_D	11
#define	SA_SIGINFO_D	0x40

struct dsigaction { void *handler, *tramp; unsigned mask; int flags; };

static void
out(const char *s)
{
	long n = 0;

	while (s[n] != 0)
		n++;
	dsys(SYS_write, 1, (i64)s, n, 0, 0, 0);
}

/* exits with the signal that arrived; 100 + signal if si_code is not 0 */
static void
handler(int sig, int *si, void *uc)		/* siginfo_t: si_signo, si_errno, si_code */
{
	(void)uc;
	dsys(SYS_exit, si[2] == 0 ? sig : 100 + sig, 0, 0, 0, 0, 0);
}

static void
catch(int sig, void (*h)(int, int *, void *))
{
	struct dsigaction sa = { (void *)h, 0, 0, h != 0 ? SA_SIGINFO_D : 0 };

	dsys(SYS_sigaction, sig, (i64)&sa, 0, 0, 0, 0);
}

static int
forkit(void)
{
	long ret = 0x2000000 | SYS_fork, child = 0;

	__asm__ volatile("syscall" : "+a"(ret), "+d"(child) : : "rcx", "r11", "memory", "cc");
	return (child != 0 ? 0 : (int)ret);
}

/* fault: 0 a load from a non-canonical address, 1 hlt; who: the handlers (1 SIGSEGV, 2 SIGBUS, 4 set SIGBUS and back to the default first); 8 as fault: kill(self, SIGBUS) */
static int
run(int fault, int who)
{
	int pid, status = 0;

	if ((pid = forkit()) == 0) {
		if (who & 4) {
			catch(SIGBUS_D, handler);
			catch(SIGBUS_D, 0);
		}
		if (who & 1)
			catch(SIGSEGV_D, handler);
		if (who & 2)
			catch(SIGBUS_D, handler);
		if (fault == 0)
			(void)*(volatile long *)0x8000000000000000UL;
		else if (fault == 1)
			__asm__ volatile("hlt");
		else
			dsys(SYS_kill, dsys(SYS_getpid, 0, 0, 0, 0, 0, 0), SIGBUS_D, 1, 0, 0, 0);
		dsys(SYS_exit, 99, 0, 0, 0, 0, 0);
	}
	dsys(SYS_wait4, pid, (i64)&status, 0, 0, 0, 0);
	return (status);
}

static int
check(const char *what, int status, int want)
{
	if (want < 0x100)
		status &= ~0x80;		/* the core flag */
	if (status == want)
		return (0);
	char n[] = "  status 0x0000\n";
	for (int i = 0; i < 4; i++)
		n[13 - i] = "0123456789abcdef"[(status >> (4 * i)) & 15];
	out("wrong: ");
	out(what);
	out(n);
	return (1);
}

void
start_c(void)
{
	int bad = 0;

	for (int f = 0; f < 2; f++) {
		bad += check("no handler", run(f, 0), SIGSEGV_D);
		bad += check("no handler, SIGBUS reset", run(f, 4), SIGSEGV_D);
		bad += check("SIGSEGV handler", run(f, 1), SIGSEGV_D << 8);
		bad += check("both handlers", run(f, 3), SIGSEGV_D << 8);
		bad += check("SIGBUS handler only", run(f, 2), SIGSEGV_D);
	}
	bad += check("kill SIGBUS, default", run(2, 0), SIGBUS_D);
	dsys(SYS_exit, bad, 0, 0, 0, 0, 0);
}

__asm__(".globl _start\n_start:\n\tandq $-16, %rsp\n\tcall start_c\n");
