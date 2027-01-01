/* Suspension of threads and tasks, registers of other threads.  The same program runs on macOS and on darwinator:
 *   cc -O1 -o thrsusp thrsusp.c && sudo ./thrsusp        (task_for_pid needs root)
 * "ok"/"FAIL" lines are the checks; "info" lines print what the system answers (compared by eye with macOS). */
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define	CHECK(c, what) do { if (c) printf("ok   %s\n", what); else { printf("FAIL %s (line %d)\n", what, __LINE__); fails++; } } while (0)

static volatile uint64_t count[8];
static volatile int stop;

static void *
spin(void *a)
{
	long i = (long)a;

	while (!stop)
		count[i]++;
	return NULL;
}

static void *
syscalls(void *a)
{
	long i = (long)a;

	while (!stop) {
		getppid();
		usleep(50);
		count[i]++;
	}
	return NULL;
}

static int
moves(volatile uint64_t *c)
{
	uint64_t v = *c;
	int i;

	for (i = 0; i < 100; i++) {
		usleep(2000);
		if (*c != v)
			return 1;
	}
	return 0;
}

static int
still(volatile uint64_t *c)
{
	uint64_t v = *c;

	usleep(50000);
	return *c == v;
}

static struct thread_basic_info
basic(thread_t t)
{
	struct thread_basic_info bi;
	mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;

	memset(&bi, 0xff, sizeof(bi));
	thread_info(t, THREAD_BASIC_INFO, (thread_info_t)&bi, &n);
	return bi;
}

/* a loop that holds its state in registers: it ends when r13 changes, and stores r12 */
static volatile uint64_t asm_seen, asm_rounds;
static void *
asmloop(void *a)
{
	uint64_t out;

	__asm__ volatile(
	    "movq $0x1111, %%r12\n\t"
	    "movq $0x2222, %%r13\n\t"
	    "1: incq (%1)\n\t"
	    "cmpq $0x2222, %%r13\n\t"
	    "je 1b\n\t"
	    "movq %%r12, %0\n\t"
	    : "=r"(out) : "r"(&asm_rounds) : "r12", "r13", "memory", "cc");
	asm_seen = out;
	return a;
}

static int rfd[2];
static volatile int got;
static void *
reader(void *a)
{
	char c;

	if (read(rfd[0], &c, 1) == 1)
		got = 1;
	return a;
}

static volatile int selfphase;
static void *
selfsusp(void *a)
{
	selfphase = 1;
	kern_return_t kr = thread_suspend(mach_thread_self());
	selfphase = kr == KERN_SUCCESS ? 2 : 3;
	return a;
}

static void
threads(void)
{
	pthread_t th[8];
	thread_t t;
	x86_thread_state64_t st;
	x86_float_state64_t fs;
	mach_msg_type_number_t n;
	kern_return_t kr;
	int i, bad;

	pthread_create(&th[0], NULL, spin, (void *)0);
	t = pthread_mach_thread_np(th[0]);
	CHECK(moves(&count[0]), "the worker runs");
	CHECK(thread_resume(t) == KERN_FAILURE, "thread_resume of a thread that is not suspended fails");
	CHECK(thread_suspend(t) == KERN_SUCCESS, "thread_suspend");
	CHECK(still(&count[0]), "a suspended thread does not run");
	CHECK(basic(t).suspend_count == 1, "suspend_count 1");
	printf("info run_state of a suspended thread %d\n", basic(t).run_state);
	CHECK(thread_suspend(t) == KERN_SUCCESS && basic(t).suspend_count == 2, "suspensions are counted");
	n = x86_THREAD_STATE64_COUNT;
	kr = thread_get_state(t, x86_THREAD_STATE64, (thread_state_t)&st, &n);
	CHECK(kr == KERN_SUCCESS && n == x86_THREAD_STATE64_COUNT, "thread_get_state of a suspended thread");
	CHECK(st.__rip >= (uint64_t)spin && st.__rip < (uint64_t)spin + 256, "its rip is in the loop");
	n = x86_FLOAT_STATE64_COUNT;
	kr = thread_get_state(t, x86_FLOAT_STATE64, (thread_state_t)&fs, &n);
	CHECK(kr == KERN_SUCCESS && fs.__fpu_mxcsr == 0x1f80, "float state");
	CHECK(thread_resume(t) == KERN_SUCCESS && still(&count[0]), "one resume of two: still suspended");
	CHECK(thread_resume(t) == KERN_SUCCESS && moves(&count[0]), "resumed: runs");
	n = x86_THREAD_STATE64_COUNT;
	kr = thread_get_state(t, x86_THREAD_STATE64, (thread_state_t)&st, &n);
	CHECK(kr == KERN_SUCCESS && st.__rip >= (uint64_t)spin && st.__rip < (uint64_t)spin + 256, "thread_get_state of a running thread");
	CHECK(moves(&count[0]), "and it keeps running");
	{
		x86_thread_state_t u;

		n = x86_THREAD_STATE_COUNT;
		kr = thread_get_state(t, x86_THREAD_STATE, (thread_state_t)&u, &n);
		CHECK(kr == KERN_SUCCESS && u.tsh.flavor == x86_THREAD_STATE64, "the unified flavor");
	}
	n = 2;
	kr = thread_get_state(t, x86_THREAD_STATE64, (thread_state_t)&st, &n);
	printf("info get_state with a short count: %#x\n", kr);
	n = x86_THREAD_STATE64_COUNT;
	printf("info get_state flavor 99: %#x\n", thread_get_state(t, 99, (thread_state_t)&st, &n));
	printf("info set_state flavor 99: %#x\n", thread_set_state(t, 99, (thread_state_t)&st, x86_THREAD_STATE64_COUNT));
	printf("info thread_abort of a running thread: %#x\n", thread_abort(t));
	printf("info thread_terminate of a pthread: %#x\n", thread_terminate(t));
	CHECK(moves(&count[0]), "the pthread lives after thread_terminate");
	stop = 1;
	pthread_join(th[0], NULL);
	stop = 0;

	/* set_state */
	pthread_create(&th[0], NULL, asmloop, NULL);
	t = pthread_mach_thread_np(th[0]);
	moves(&asm_rounds);
	thread_suspend(t);
	n = x86_THREAD_STATE64_COUNT;
	thread_get_state(t, x86_THREAD_STATE64, (thread_state_t)&st, &n);
	CHECK(st.__r12 == 0x1111 && st.__r13 == 0x2222, "the registers of the suspended thread");
	st.__r12 = 0x3333;
	st.__r13 = 0;
	CHECK(thread_set_state(t, x86_THREAD_STATE64, (thread_state_t)&st, x86_THREAD_STATE64_COUNT) == KERN_SUCCESS, "thread_set_state");
	n = x86_THREAD_STATE64_COUNT;
	thread_get_state(t, x86_THREAD_STATE64, (thread_state_t)&st, &n);
	CHECK(st.__r12 == 0x3333, "get_state gives what was set");
	CHECK(asm_seen == 0, "nothing happens before the resume");
	thread_resume(t);
	usleep(100000);
	CHECK(asm_seen == 0x3333, "the resumed thread runs with the new registers");
	if (asm_seen)
		pthread_join(th[0], NULL);

	/* a thread that waits in a system call */
	pipe(rfd);
	pthread_create(&th[0], NULL, reader, NULL);
	t = pthread_mach_thread_np(th[0]);
	usleep(50000);
	CHECK(thread_suspend(t) == KERN_SUCCESS, "thread_suspend of a thread in read()");
	n = x86_THREAD_STATE64_COUNT;
	CHECK(thread_get_state(t, x86_THREAD_STATE64, (thread_state_t)&st, &n) == KERN_SUCCESS && st.__rip != 0 && st.__rsp != 0, "its registers");
	write(rfd[1], "x", 1);
	usleep(100000);
	CHECK(got == 0, "the read is done but the thread does not go on");
	thread_resume(t);
	usleep(100000);
	CHECK(got == 1, "resumed: the read returns");
	pthread_join(th[0], NULL);

	/* self suspension */
	pthread_create(&th[0], NULL, selfsusp, NULL);
	t = pthread_mach_thread_np(th[0]);
	usleep(100000);
	CHECK(selfphase == 1 && basic(t).suspend_count == 1, "a thread suspends itself");
	thread_resume(t);
	pthread_join(th[0], NULL);
	CHECK(selfphase == 2, "and is resumed by another");

	/* stop the world, as a collector does: spinning and system-calling threads, many rounds */
	for (i = 0; i < 6; i++)
		pthread_create(&th[i], NULL, i & 1 ? syscalls : spin, (void *)(long)i);
	usleep(100000);
	for (bad = 0, n = 0, i = 0; i < 2000; i++) {
		uint64_t snap[6];
		int k;

		for (k = 0; k < 6; k++) {
			x86_thread_state64_t s;
			mach_msg_type_number_t c = x86_THREAD_STATE64_COUNT;

			if (thread_suspend(pthread_mach_thread_np(th[k])) != KERN_SUCCESS ||
			    thread_get_state(pthread_mach_thread_np(th[k]), x86_THREAD_STATE64, (thread_state_t)&s, &c) != KERN_SUCCESS || s.__rsp == 0)
				bad++;
		}
		for (k = 0; k < 6; k++)
			snap[k] = count[k];
		for (k = 0; k < 2000; k++)
			__asm__ volatile("pause");
		for (k = 0; k < 6; k++)
			if (snap[k] != count[k])
				bad++;
		for (k = 5; k >= 0; k--)
			if (thread_resume(pthread_mach_thread_np(th[k])) != KERN_SUCCESS)
				bad++;
	}
	CHECK(bad == 0, "2000 rounds of stop the world");
	for (i = 0; i < 6; i++)
		CHECK(moves(&count[i]), "each thread still runs");
	stop = 1;
	for (i = 0; i < 6; i++)
		pthread_join(th[i], NULL);
	stop = 0;
}

struct shared { volatile uint64_t a, b; };

static void *
childspin(void *a)
{
	volatile uint64_t *c = a;

	for (;;)
		(*c)++;
}

static int
task_count(task_t task)
{
	mach_task_basic_info_data_t bi;
	mach_msg_type_number_t n = MACH_TASK_BASIC_INFO_COUNT;

	if (task_info(task, MACH_TASK_BASIC_INFO, (task_info_t)&bi, &n) != KERN_SUCCESS)
		return -1;
	return bi.suspend_count;
}

static void
tasks(void)
{
	struct shared *s = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
	task_suspension_token_t token;
	task_t task;
	pid_t pid, helper;
	kern_return_t kr;
	int st;

	if ((pid = fork()) == 0) {
		pthread_t th;

		pthread_create(&th, NULL, childspin, (void *)&s->b);
		childspin((void *)&s->a);
	}
	while (!s->a || !s->b)
		usleep(1000);
	kr = task_for_pid(mach_task_self(), pid, &task);
	if (kr != KERN_SUCCESS) {
		printf("info task_for_pid: %#x (run as root); task checks skipped\n", kr);
		kill(pid, SIGKILL);
		return;
	}
	CHECK(task_resume(task) == KERN_FAILURE, "task_resume of a task that is not suspended fails");
	CHECK(task_suspend(task) == KERN_SUCCESS, "task_suspend");
	CHECK(still(&s->a) && still(&s->b), "no thread of the task runs");
	CHECK(task_count(task) == 1, "task suspend_count 1");
	{
		thread_act_array_t list;
		mach_msg_type_number_t n = 0, c = x86_THREAD_STATE64_COUNT;
		x86_thread_state64_t ts;

		CHECK(task_threads(task, &list, &n) == KERN_SUCCESS && n == 2, "task_threads");
		CHECK(n > 0 && thread_get_state(list[n - 1], x86_THREAD_STATE64, (thread_state_t)&ts, &c) == KERN_SUCCESS &&
		    ts.__rip >= (uint64_t)childspin && ts.__rip < (uint64_t)childspin + 256, "registers of a thread of the other task");
	}
	CHECK(task_suspend(task) == KERN_SUCCESS && task_resume(task) == KERN_SUCCESS && still(&s->a), "task suspensions are counted");
	CHECK(task_resume(task) == KERN_SUCCESS && moves(&s->a) && moves(&s->b), "task_resume");
	CHECK(task_suspend2(task, &token) == KERN_SUCCESS && still(&s->a), "task_suspend2");
	CHECK(task_resume2(token) == KERN_SUCCESS && moves(&s->a), "task_resume2");
	CHECK(task_suspend2(task, &token) == KERN_SUCCESS && still(&s->a), "task_suspend2 again");
	mach_port_deallocate(mach_task_self(), token);
	CHECK(moves(&s->a), "a token that is dropped resumes the task");
	if ((helper = fork()) == 0) {
		task_t t2;

		if (task_for_pid(mach_task_self(), pid, &t2) != KERN_SUCCESS || task_suspend(t2) != KERN_SUCCESS)
			_exit(1);
		_exit(0);
	}
	waitpid(helper, &st, 0);
	usleep(100000);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0 && moves(&s->a), "the suspension of a process that ended is released");
	task_suspend(task);
	kill(pid, SIGKILL);
	CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st), "SIGKILL ends a suspended task");
}

/* a process ends, forks and executes while one of its threads is suspended */
static void
lifetime(void)
{
	pid_t pid;
	int st, i, bad = 0;

	for (i = 0; i < 20; i++) {
		if ((pid = fork()) == 0) {
			pthread_t th[3];
			pid_t c;
			int k, cs;

			for (k = 0; k < 3; k++)
				pthread_create(&th[k], NULL, k ? syscalls : spin, (void *)(long)k);
			usleep(5000);
			thread_suspend(pthread_mach_thread_np(th[0]));
			thread_suspend(pthread_mach_thread_np(th[1]));
			if ((c = fork()) == 0) {
				execl("/usr/bin/true", "true", (char *)NULL);
				_exit(3);
			}
			waitpid(c, &cs, 0);
			if (i & 1)
				execl("/usr/bin/true", "true", (char *)NULL);
			_exit(WIFEXITED(cs) && WEXITSTATUS(cs) == 0 ? 0 : 1);
		}
		if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
			bad++;
	}
	CHECK(bad == 0, "exit, fork and exec with suspended threads");
}

int
main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	alarm(120);
	threads();
	tasks();
	lifetime();
	printf("%s: %d failure(s)\n", fails ? "FAIL" : "ok", fails);
	return fails != 0;
}
