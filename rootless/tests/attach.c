/* attach PID: 0 when a debugger can attach, 1 with the error when not */
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <err.h>
#include <stdlib.h>

int
main(int argc, char **argv)
{
	pid_t pid = argc > 1 ? atoi(argv[1]) : 0;

	if (ptrace(PT_ATTACH, pid, 0, 0) != 0)
		err(1, "PT_ATTACH");
	waitpid(pid, NULL, 0);
	ptrace(PT_DETACH, pid, (caddr_t)1, 0);
	return (0);
}
