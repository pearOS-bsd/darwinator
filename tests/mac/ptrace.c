/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * ptrace: trace-me, attach, continue, step, detach, kill, deny-attach and their errors.  The same source runs on a Mac (as root
 * or not: only processes of its own are traced) and on pearOS:  cc -O1 -o ptrace ptrace.c
 */
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int fails;
static volatile sig_atomic_t segv;
#define	CHECK(c, ...)	do { int c_ = (c), e_ = errno; if (!c_) { fails++; printf("FAIL "); } else printf("ok   "); printf(__VA_ARGS__); printf(" (errno %d)\n", e_); } while (0)

static void
on_segv(int s)
{
	(void)s;
	segv++;
}

static pid_t
sleeper(int deny)
{
	int fd[2];
	pid_t pid;
	char c = 0;

	pipe(fd);
	fflush(stdout);
	if ((pid = fork()) == 0) {
		if (deny)
			ptrace(PT_DENY_ATTACH, 0, 0, 0);
		write(fd[1], &c, 1);
		for (;;)
			usleep(1000);	/* not pause(): FreeBSD completes a step only when a blocked call returns */
	}
	read(fd[0], &c, 1);
	close(fd[0]);
	close(fd[1]);
	return (pid);
}

static int
waitst(pid_t pid)
{
	int st = -1;

	if (waitpid(pid, &st, 0) != pid)
		return (-1);
	return (st);
}

int
main(void)
{
	pid_t pid;
	int st, r;

	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGSEGV, on_segv);
	alarm(20);

	/* trace me: every signal stops the child for its parent */
	fflush(stdout);
	if ((pid = fork()) == 0) {
		if (ptrace(PT_TRACE_ME, 0, 0, 0) != 0)
			_exit(1);
		raise(SIGSTOP);
		raise(SIGUSR1);
		_exit(7);
	}
	st = waitst(pid);
	CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "trace me: stopped by SIGSTOP (status %#x)", st);
	errno = 0;
	CHECK(ptrace(PT_CONTINUE, pid, (caddr_t)1, 0) == 0, "continue");
	st = waitst(pid);
	CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGUSR1, "SIGUSR1 stops the traced child (status %#x)", st);
	errno = 0;
	r = ptrace(PT_CONTINUE, pid, (caddr_t)2, 0);
	CHECK(r == -1 && errno == ENOTSUP, "continue at an address is ENOTSUP");
	errno = 0;
	r = ptrace(PT_CONTINUE, pid, (caddr_t)1, 200);
	CHECK(r == -1 && errno == EINVAL, "signal 200 is EINVAL");
	CHECK(ptrace(PT_CONTINUE, pid, (caddr_t)1, 0) == 0, "continue without the signal");
	st = waitst(pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 7, "exit status 7 (status %#x)", st);

	/* attach, step, detach, kill */
	pid = sleeper(0);
	errno = 0;
	r = ptrace(PT_CONTINUE, pid, (caddr_t)1, 0);
	CHECK(r == -1 && errno == EPERM, "continue of a process that is not traced is EPERM");
	errno = 0;
	CHECK(ptrace(PT_ATTACH, pid, 0, 0) == 0, "attach");
	st = waitst(pid);
	CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "attach: stopped by SIGSTOP (status %#x)", st);
	errno = 0;
	r = ptrace(PT_ATTACH, pid, 0, 0);
	CHECK(r == -1 && errno == EBUSY, "attach twice is EBUSY");
	CHECK(ptrace(PT_DETACH, pid, (caddr_t)1, 0) == 0, "detach");
	usleep(100000);
	st = 0;
	r = waitpid(pid, &st, WNOHANG);
	CHECK(r == 0, "it runs on (waitpid %d, status %#x)", r, st);
	errno = 0;
	CHECK(ptrace(PT_ATTACH, pid, 0, 0) == 0, "attach again");
	st = waitst(pid);
	/* the step comes after the detach: XNU leaves the trace bit over PT_DETACH (the process then dies of SIGTRAP, macOS 26.7.2) */
	errno = 0;
	CHECK(ptrace(PT_STEP, pid, (caddr_t)1, 0) == 0, "step");
	st = waitst(pid);
	/* a Mac may report the attach's stop again, or a stop with no signal (GitHub's macOS runners), before the step's */
	for (r = 0; r < 3 && WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP; r++) {
		ptrace(PT_STEP, pid, (caddr_t)1, 0);
		st = waitst(pid);
	}
	CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP, "step: stopped by SIGTRAP (status %#x)", st);
	errno = 0;
	errno = 0;
	CHECK(ptrace(PT_KILL, pid, 0, 0) == 0, "kill");
	st = waitst(pid);
	CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "killed (status %#x)", st);

	errno = 0;
	r = ptrace(PT_ATTACH, getpid(), 0, 0);
	CHECK(r == -1 && errno == EINVAL, "attach to itself is EINVAL");
	errno = 0;
	r = ptrace(PT_ATTACH, 99999, 0, 0);
	CHECK(r == -1 && errno == ESRCH, "attach to no process is ESRCH");

	/* deny attach */
	pid = sleeper(1);
	errno = 0;
	segv = 0;
	r = ptrace(PT_ATTACH, pid, 0, 0);
	st = errno;
	usleep(100000);
	CHECK(r == -1 && st == EBUSY && segv == 1, "attach to a process that denies it: EBUSY (result %d, errno %d) and SIGSEGV to the caller (%d)", r, st, (int)segv);
	kill(pid, SIGKILL);
	waitst(pid);

	fflush(stdout);
	if ((pid = fork()) == 0) {
		ptrace(PT_TRACE_ME, 0, 0, 0);
		ptrace(PT_DENY_ATTACH, 0, 0, 0);
		_exit(0);
	}
	st = waitst(pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == ENOTSUP, "deny attach of a traced process ends it with ENOTSUP (status %#x)", st);

	printf("%s: %d failure(s)\n", fails ? "FAILED" : "all passed", fails);
	return (fails != 0);
}
