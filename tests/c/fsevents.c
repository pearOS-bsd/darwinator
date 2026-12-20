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
/* the kernel starts the program with argc, argv on the stack */
void cstart(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	static char *dflt[] = { "fsevents", "/private/tmp/fskd", 0 };

	if (argc < 2 || argc > 16) { argc = 2; argv = dflt; }
	dsys(SYS_exit, main(argc, argv), 0, 0, 0, 0, 0);
	for (;;) ;
}
