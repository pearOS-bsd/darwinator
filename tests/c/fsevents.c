/*
 * fsevents: the freestanding Mach-O build of tests/mac/fsevents-dump.c (no libSystem).  tests/run.sh runs it as root and compares its
 * output with tests/data/fsevents-mac.txt, which is what the real xnu of a Mac (macOS 26.7.2, x86-64) sends for the same calls.
 */
#define FSE_FREESTANDING 1
#include "../mac/fsevents-dump.c"

#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\tmov %rsp, %rdi\n\tandq $-16, %rsp\n\tcall cstart\n");
#else
__asm__(".globl _start\n_start:\n\tmov x0, sp\n\tand sp, x0, #-16\n\tbl cstart\n");
#endif
/* The flags are compiled in (fsevents-x.c, fsevents-c.c define FSE_FLAG): the arguments of the process are not looked at, a CI machine and the lab VM did not agree on them. */
#ifndef FSE_FLAG
#define FSE_FLAG 0
#endif
void cstart(long *sp)
{
	static char *args[] = { "fsevents", "/private/tmp/fskd", FSE_FLAG, 0 };

	(void)sp;
	dsys(SYS_exit, main(FSE_FLAG ? 3 : 2, args), 0, 0, 0, 0, 0);
	for (;;) ;
}
