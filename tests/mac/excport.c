/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Mach exception ports: the messages of the behaviors DEFAULT, STATE and STATE_IDENTITY, thread before task handler, the handler before the
 * signal handler, EXC_CRASH of a child.  Build on a Mac and run the same binary on a Mac and on pearOS:  cc -O1 -o excport excport.c
 * "info" lines are to be compared, "FAIL" lines are errors.
 */
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define	CHECK(c, ...)	do { if (!(c)) { fails++; printf("FAIL "); printf(__VA_ARGS__); printf("\n"); } else { printf("ok   "); printf(__VA_ARGS__); printf("\n"); } } while (0)

static volatile char *page;
static volatile sig_atomic_t in_sighandler;

/* what the server thread saw */
static struct {
	int id, size, complex, ndesc, exception, ncode, flavor, nstate, reply_kr, answer;
	long long code[2];
	int thread_ok, task_pid, n;
	pthread_t self;
	mach_port_t want_thread;
} seen;

static void
serve_one(mach_port_t port)
{
	union { mach_msg_header_t h; uint8_t b[4096]; } msg, rep;
	uint8_t *p;
	int id, codes64, off, i;

	memset(&msg, 0, sizeof(msg));
	if (mach_msg(&msg.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(msg), port, 5000, MACH_PORT_NULL) != MACH_MSG_SUCCESS) {
		seen.id = -1;
		return;
	}
	id = msg.h.msgh_id;
	seen.n++;
	seen.id = id; seen.size = msg.h.msgh_size; seen.complex = (msg.h.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0;
	codes64 = id >= 2405;
	off = 24;
	seen.ndesc = 0; seen.thread_ok = -1; seen.task_pid = -1; seen.flavor = 0; seen.nstate = 0;
	if (seen.complex) {
		mach_port_t th, tk;
		int pid = -1;

		memcpy(&seen.ndesc, msg.b + 24, 4);
		memcpy(&th, msg.b + 28, 4);
		memcpy(&tk, msg.b + 40, 4);
		off = 28 + seen.ndesc * 12;
		seen.thread_ok = th == seen.want_thread;
		if (pid_for_task(tk, &pid) == KERN_SUCCESS)
			seen.task_pid = pid;
	}
	off += 8;	/* NDR */
	p = msg.b + off;
	memcpy(&seen.exception, p, 4); memcpy(&seen.ncode, p + 4, 4); p += 8;
	seen.code[0] = seen.code[1] = 0;
	for (i = 0; i < seen.ncode && i < 2; i++) {
		if (codes64) { memcpy(&seen.code[i], p, 8); p += 8; }
		else { int32_t c; memcpy(&c, p, 4); seen.code[i] = c; p += 4; }
	}
	if (id == 2402 || id == 2403 || id == 2406 || id == 2407) {
		memcpy(&seen.flavor, p, 4); memcpy(&seen.nstate, p + 4, 4);
		p += 8;
	}
	/* make the access succeed */
	if (seen.exception == EXC_BAD_ACCESS && seen.answer == KERN_SUCCESS)
		mprotect((void *)page, getpagesize(), PROT_READ | PROT_WRITE);
	memset(&rep, 0, sizeof(rep));
	rep.h.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(msg.h.msgh_bits), 0);
	rep.h.msgh_remote_port = msg.h.msgh_remote_port;
	rep.h.msgh_id = id + 100;
	memcpy(rep.b + 24, msg.b + off - 8, 8);		/* NDR */
	memcpy(rep.b + 32, &seen.answer, 4);
	off = 36;
	if (seen.flavor != 0) {
		int nf = seen.flavor, nc = seen.nstate;

		memcpy(rep.b + 36, &nf, 4); memcpy(rep.b + 40, &nc, 4);
		memcpy(rep.b + 44, p, nc * 4);
		off = 44 + nc * 4;
	}
	rep.h.msgh_size = off;
	mach_msg(&rep.h, MACH_SEND_MSG, off, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
}

static mach_port_t server_ports[2];
static int server_answers[2], server_count;

static void *
server(void *arg)
{
	int i;

	for (i = 0; i < server_count; i++) {
		seen.answer = server_answers[i];
		serve_one(server_ports[i]);
		printf("info   message %d: id %d size %d complex %d desc %d exception %d codes %d %#llx %#llx flavor %d count %d thread %d task-is-us %d\n", i, seen.id, seen.size,
		    seen.complex, seen.ndesc, seen.exception, seen.ncode, seen.code[0], seen.exception == EXC_CRASH ? seen.code[1] : (seen.exception == EXC_BAD_ACCESS ? seen.code[1] - (long long)(uintptr_t)page : seen.code[1]),
		    seen.flavor, seen.nstate, seen.thread_ok, seen.task_pid < 0 ? -1 : seen.task_pid == getpid());
	}
	return (NULL);
}

static mach_port_t
new_port(void)
{
	mach_port_t p = MACH_PORT_NULL;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
	mach_port_insert_right(mach_task_self(), p, p, MACH_MSG_TYPE_MAKE_SEND);
	return (p);
}

static void
fault(const char *what, int nmsg)
{
	pthread_t s;

	printf("info   case %s\n", what);
	mprotect((void *)page, getpagesize(), PROT_NONE);
	server_count = nmsg;
	seen.n = 0; seen.id = 0;
	seen.want_thread = mach_thread_self();
	pthread_create(&s, NULL, server, NULL);
	page[16] = 'x';
	pthread_join(s, NULL);
	CHECK(page[16] == 'x' && seen.n == nmsg, "%s: the access finished after %d message(s)", what, seen.n);
}

static void
sig_segv(int sig, siginfo_t *si, void *uc)
{
	in_sighandler++;
	mprotect((void *)page, getpagesize(), PROT_READ | PROT_WRITE);
}

static void
crash(const char *what, mach_port_t port, int kind)
{
	pid_t pid;
	int st = 0;
	pthread_t s;

	printf("info   case crash %s\n", what);
	fflush(stdout);
	if ((pid = fork()) == 0) {
		if (kind == 0)
			abort();
		if (kind == 1)
			*(volatile int *)16 = 1;
		raise(SIGTERM);
		_exit(0);
	}
	server_ports[0] = port; server_answers[0] = KERN_SUCCESS; server_count = 1;
	seen.n = 0; seen.want_thread = MACH_PORT_NULL;
	if (kind != 2) {
		pthread_create(&s, NULL, server, NULL);
		pthread_join(s, NULL);
	}
	waitpid(pid, &st, 0);
	printf("info   %s: signal %d core %d\n", what, WIFSIGNALED(st) ? WTERMSIG(st) : 0, WIFSIGNALED(st) ? WCOREDUMP(st) != 0 : 0);
	CHECK(WIFSIGNALED(st), "%s: the child died of its signal", what);
}

int
main(void)
{
	mach_port_t task_port = new_port(), thread_port = new_port(), crash_port = new_port();
	struct sigaction sa;

	setvbuf(stdout, NULL, _IOLBF, 0);
	page = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);

	CHECK(task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, task_port, EXCEPTION_DEFAULT, THREAD_STATE_NONE) == 0, "set default");
	server_ports[0] = task_port; server_answers[0] = KERN_SUCCESS;
	fault("default", 1);

	task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, task_port, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
	fault("default 64 bit codes", 1);

	task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, task_port, EXCEPTION_STATE | MACH_EXCEPTION_CODES, x86_THREAD_STATE64);
	fault("state", 1);

	task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, task_port, EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES, x86_THREAD_STATE);
	fault("state identity", 1);

	task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, task_port, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
	thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, thread_port, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
	server_ports[0] = thread_port; server_answers[0] = KERN_FAILURE;
	server_ports[1] = task_port; server_answers[1] = KERN_SUCCESS;
	fault("thread refuses, task takes it", 2);
	thread_set_exception_ports(mach_thread_self(), EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sig_segv; sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	server_ports[0] = task_port; server_answers[0] = KERN_SUCCESS;
	in_sighandler = 0;
	fault("handler port before the signal handler", 1);
	CHECK(in_sighandler == 0, "the signal handler did not run");

	server_answers[0] = KERN_FAILURE;
	fault("refused: the signal handler runs", 1);
	CHECK(in_sighandler == 1, "the signal handler ran once (%d)", (int)in_sighandler);
	signal(SIGSEGV, SIG_DFL);
	signal(SIGBUS, SIG_DFL);
	task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);

	/* EXC_CRASH: inherited by the child; the handler is here */
	CHECK(task_set_exception_ports(mach_task_self(), EXC_MASK_CRASH, crash_port, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE) == 0, "set EXC_CRASH");
	crash("abort", crash_port, 0);
	crash("bad access", crash_port, 1);
	crash("SIGTERM (no EXC_CRASH)", crash_port, 2);

	printf("%s: %d failure(s)\n", fails ? "FAILED" : "all passed", fails);
	return (fails != 0);
}
