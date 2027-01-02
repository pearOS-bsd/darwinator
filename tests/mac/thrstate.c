/* Thread state flavors, set_state during a system call, thread_suspend2, exception ports, a suspended task's
 * workqueue.  The same program runs on macOS and on darwinator:
 *   clang -O1 -o thrstate thrstate.c && sudo ./thrstate        (task_for_pid needs root)
 * "ok"/"FAIL" lines are the checks; "info" lines print what the system answers (compare with macOS by diff). */
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/thread_status.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

/* looked up at run time: the libSystem of macOS 15 does not export them */
static kern_return_t (*thread_suspend2_p)(thread_t, mach_port_t *);
static kern_return_t (*thread_resume2_p)(mach_port_t);

static int fails;
static char *self_path;
#define	CHECK(c, what) do { if (c) printf("ok   %s\n", what); else { printf("FAIL %s (line %d)\n", what, __LINE__); fails++; } } while (0)

static volatile uint64_t spins;
static volatile int stop;
static volatile uint64_t watched, plain;
static volatile int traps;

static void
on_trap(int sig, siginfo_t *si, void *u)
{
	(void)sig; (void)si; (void)u;
	traps++;
}

static void *
spin(void *a)
{
	(void)a;
	while (!stop)
		spins++;
	return NULL;
}

static void *
writer(void *a)
{
	(void)a;
	while (!stop) {
		watched++;
		usleep(1000);
	}
	return NULL;
}

static kern_return_t
get(thread_t t, int flavor, void *state, unsigned cnt, unsigned *out)
{
	mach_msg_type_number_t n = cnt;
	kern_return_t kr = thread_get_state(t, flavor, (thread_state_t)state, &n);

	if (out != NULL)
		*out = n;
	return kr;
}

static void
flavors(void)
{
	static const struct { int f; unsigned c; const char *name; } fl[] = {
		{ 0, 3, "list" }, { 128, 4, "list_new" }, { 129, 5, "list_10_9" }, { 130, 6, "list_10_13" }, { 131, 7, "list_10_15" },
		{ 1, 16, "thread32" }, { 2, 131, "float32" }, { 3, 3, "exc32" }, { 4, 42, "thread64" }, { 5, 131, "float64" }, { 6, 4, "exc64" },
		{ 7, 44, "thread" }, { 8, 133, "float" }, { 9, 6, "exc" }, { 10, 8, "debug32" }, { 11, 16, "debug64" }, { 12, 18, "debug" },
		{ 13, 1, "none" }, { 16, 179, "avx32" }, { 17, 211, "avx64" }, { 18, 213, "avx" }, { 19, 611 - 400, "avx512_32" },
		{ 20, 611, "avx512_64" }, { 21, 613, "avx512" }, { 99, 4, "bad" },
	};
	pthread_t th;
	thread_t t;
	uint32_t buf[1400];
	unsigned n, i, k;

	stop = 0;
	pthread_create(&th, NULL, spin, NULL);
	t = pthread_mach_thread_np(th);
	usleep(10000);
	thread_suspend(t);
	for (i = 0; i < sizeof(fl) / sizeof(fl[0]); i++) {
		kern_return_t exact, less, more;
		unsigned ne, nm;

		memset(buf, 0, sizeof(buf));
		exact = get(t, fl[i].f, buf, fl[i].c, &ne);
		less = get(t, fl[i].f, buf, fl[i].c - 1, NULL);
		more = get(t, fl[i].f, buf, fl[i].c + 1, &nm);
		printf("info get %-10s exact %#x/%u less %#x more %#x/%u", fl[i].name, exact, exact ? 0 : ne, less, more, more ? 0 : nm);
		if (!exact && fl[i].c >= 2 && (fl[i].f == 7 || fl[i].f == 8 || fl[i].f == 9 || fl[i].f == 12 || fl[i].f == 18 || fl[i].f == 21))
			printf(" header %u %u", buf[0], buf[1]);
		if (!exact && fl[i].f >= 128) {
			for (k = 0; k < ne; k++)
				printf(" %u", buf[k]);
		}
		printf("\n");
	}
	/* set: what is refused */
	memset(buf, 0, sizeof(buf));
	printf("info set exc64 %#x\n", thread_set_state(t, 6, (thread_state_t)buf, 4));
	printf("info set debug32 %#x debug64 short %#x\n", thread_set_state(t, 10, (thread_state_t)buf, 8), thread_set_state(t, 11, (thread_state_t)buf, 14));
	printf("info set avx64 short %#x float64 short %#x\n", thread_set_state(t, 17, (thread_state_t)buf, 210), thread_set_state(t, 5, (thread_state_t)buf, 130));
	stop = 1;
	thread_resume(t);
	pthread_join(th, NULL);
	printf("info suspend of an ended thread %#x\n", thread_suspend(t));
}

static void
debugregs(void)
{
	pthread_t th;
	thread_t t;
	x86_debug_state64_t ds, back;
	x86_debug_state_t uds;
	unsigned n;
	kern_return_t kr;
	struct sigaction sa;
	int before;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = on_trap;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGTRAP, &sa, NULL);

	stop = 0;
	pthread_create(&th, NULL, writer, NULL);
	t = pthread_mach_thread_np(th);
	usleep(10000);
	thread_suspend(t);
	memset(&back, 0xff, sizeof(back));
	kr = get(t, x86_DEBUG_STATE64, &back, x86_DEBUG_STATE64_COUNT, &n);
	CHECK(kr == 0 && back.__dr0 == 0 && back.__dr7 == 0, "debug state of a new thread is zero");
	memset(&ds, 0, sizeof(ds));
	ds.__dr0 = (uint64_t)&watched;
	ds.__dr7 = 2;					/* a global enable */
	printf("info set debug64 global %#x\n", thread_set_state(t, x86_DEBUG_STATE64, (thread_state_t)&ds, x86_DEBUG_STATE64_COUNT));
	ds.__dr0 = 0xffff800000000000ULL;
	ds.__dr7 = 1;
	printf("info set debug64 kernel address %#x\n", thread_set_state(t, x86_DEBUG_STATE64, (thread_state_t)&ds, x86_DEBUG_STATE64_COUNT));
	ds.__dr7 = 1 | (2u << 18);			/* execution with a length */
	ds.__dr0 = (uint64_t)&watched;
	printf("info set debug64 execute with length %#x\n", thread_set_state(t, x86_DEBUG_STATE64, (thread_state_t)&ds, x86_DEBUG_STATE64_COUNT));
	ds.__dr4 = 4; ds.__dr5 = 5;
	ds.__dr7 = 1 | (1u << 16) | (2u << 18);		/* L0: write, 8 bytes */
	kr = thread_set_state(t, x86_DEBUG_STATE64, (thread_state_t)&ds, x86_DEBUG_STATE64_COUNT);
	CHECK(kr == 0, "set a write watchpoint on a thread");
	kr = get(t, x86_DEBUG_STATE64, &back, x86_DEBUG_STATE64_COUNT, &n);
	CHECK(kr == 0 && back.__dr0 == (uint64_t)&watched, "the watchpoint address reads back");
	printf("info debug64 dr4 %llu dr5 %llu dr6 %#llx dr7 %#llx\n", back.__dr4, back.__dr5, back.__dr6, back.__dr7);
	before = traps;
	watched = 100;					/* this thread has no watchpoint */
	CHECK(traps == before, "the watchpoint is the other thread's only");
	thread_resume(t);
	usleep(100000);
	CHECK(traps > before, "the watched write of that thread traps (SIGTRAP)");
	thread_suspend(t);
	memset(&uds, 0, sizeof(uds));
	kr = get(t, x86_DEBUG_STATE, &uds, x86_DEBUG_STATE_COUNT, &n);
	CHECK(kr == 0 && uds.dsh.flavor == x86_DEBUG_STATE64 && uds.uds.ds64.__dr0 == (uint64_t)&watched, "the unified debug state");
	printf("info dr6 after a hit %#llx\n", uds.uds.ds64.__dr6);
	uds.uds.ds64.__dr7 = 0;
	CHECK(thread_set_state(t, x86_DEBUG_STATE, (thread_state_t)&uds, x86_DEBUG_STATE_COUNT) == 0, "the watchpoint is cleared");
	thread_resume(t);
	usleep(50000);		/* a hit from before the suspension may still be on its way */
	before = traps;
	usleep(50000);
	CHECK(traps == before, "a cleared watchpoint does not trap");
	stop = 1;
	pthread_join(th, NULL);

	/* the calling thread */
	memset(&ds, 0, sizeof(ds));
	ds.__dr0 = (uint64_t)&plain;
	ds.__dr7 = 1 | (1u << 16) | (2u << 18);
	kr = thread_set_state(mach_thread_self(), x86_DEBUG_STATE64, (thread_state_t)&ds, x86_DEBUG_STATE64_COUNT);
	CHECK(kr == 0, "set a watchpoint on the calling thread");
	before = traps;
	plain = 1;
	CHECK(traps == before + 1, "the calling thread's write traps");
	stop = 0;
	pthread_create(&th, NULL, spin, NULL);
	t = pthread_mach_thread_np(th);
	memset(&back, 0xff, sizeof(back));
	get(t, x86_DEBUG_STATE64, &back, x86_DEBUG_STATE64_COUNT, &n);
	CHECK(back.__dr7 == 0, "a new thread does not get the watchpoint");
	stop = 1;
	pthread_join(th, NULL);
	ds.__dr7 = 0;
	thread_set_state(mach_thread_self(), x86_DEBUG_STATE64, (thread_state_t)&ds, x86_DEBUG_STATE64_COUNT);
	before = traps;
	plain = 2;
	CHECK(traps == before, "cleared on the calling thread");
}

/* ymm7 is loaded, the thread waits for go, then stores ymm7 */
static uint64_t ymm_in[4] = { 1, 2, 3, 4 }, ymm_out[4];
static volatile int go, ready;
static void *
ymm(void *a)
{
	__asm__ volatile(
	    "vmovdqu (%0), %%ymm7\n\t"
	    "movl $1, (%2)\n\t"
	    "1: cmpl $0, (%3)\n\t"
	    "je 1b\n\t"
	    "vmovdqu %%ymm7, (%1)\n\t"
	    "vzeroupper\n\t"
	    : : "r"(ymm_in), "r"(ymm_out), "r"(&ready), "r"(&go) : "memory", "xmm7", "cc");
	return a;
}

static void
avx(void)
{
	pthread_t th;
	thread_t t;
	x86_avx_state64_t as;
	x86_float_state64_t fs;
	uint64_t *lo, *hi;
	unsigned n;
	kern_return_t kr;
	int has = 0;
	size_t len = sizeof(has);

	sysctlbyname("hw.optional.avx1_0", &has, &len, NULL, 0);
	printf("info avx %d\n", has);
	if (!has)
		return;
	go = ready = 0;
	pthread_create(&th, NULL, ymm, NULL);
	t = pthread_mach_thread_np(th);
	while (!ready)
		usleep(1000);
	thread_suspend(t);
	memset(&as, 0xee, sizeof(as));
	kr = get(t, x86_AVX_STATE64, &as, x86_AVX_STATE64_COUNT, &n);
	lo = (uint64_t *)&as.__fpu_xmm7;
	hi = (uint64_t *)&as.__fpu_ymmh7;
	CHECK(kr == 0 && lo[0] == 1 && lo[1] == 2 && hi[0] == 3 && hi[1] == 4, "AVX state: both halves of ymm7");
	hi[0] = 33; hi[1] = 44; lo[0] = 11;
	CHECK(thread_set_state(t, x86_AVX_STATE64, (thread_state_t)&as, x86_AVX_STATE64_COUNT) == 0, "set AVX state");
	memset(&fs, 0, sizeof(fs));
	kr = get(t, x86_FLOAT_STATE64, &fs, x86_FLOAT_STATE64_COUNT, &n);
	lo = (uint64_t *)&fs.__fpu_xmm7;
	CHECK(kr == 0 && lo[0] == 11 && lo[1] == 2, "the float state is the low half");
	lo[1] = 22;
	CHECK(thread_set_state(t, x86_FLOAT_STATE64, (thread_state_t)&fs, x86_FLOAT_STATE64_COUNT) == 0, "set float state");
	go = 1;
	thread_resume(t);
	pthread_join(th, NULL);
	printf("info ymm7 after both sets %llu %llu %llu %llu\n", ymm_out[0], ymm_out[1], ymm_out[2], ymm_out[3]);
	/* a float state set on a thread that uses AVX and not AVX-512 clears the upper half (XNU fpu_set_fxstate);
	 * on a thread with AVX-512 registers in use XNU keeps them */
	has = 0;
	sysctlbyname("hw.optional.avx512f", &has, &len, NULL, 0);
	CHECK(ymm_out[0] == 11 && ymm_out[1] == 22 && ((ymm_out[2] == 0 && ymm_out[3] == 0) ||
	    (has && ymm_out[2] == 33 && ymm_out[3] == 44)), "the thread has the new ymm7");
}

static int sp[2];
static volatile uint64_t r_rax, r_rdx, r_r12, r_cf;

/* read(2) by hand, so the registers after the return can be seen */
static void *
rawread(void *a)
{
	static char c;
	uint64_t rax, rdx, r12, cf;

	__asm__ volatile(
	    "movq $0x1212, %%r12\n\t"
	    "movq $0x2000003, %%rax\n\t"		/* read */
	    "movl %4, %%edi\n\t"
	    "movq %5, %%rsi\n\t"
	    "movq $1, %%rdx\n\t"
	    "syscall\n\t"
	    "setc %%cl\n\t"
	    "movzbq %%cl, %3\n\t"
	    "movq %%rax, %0\n\t"
	    "movq %%rdx, %1\n\t"
	    "movq %%r12, %2\n\t"
	    : "=&r"(rax), "=&r"(rdx), "=&r"(r12), "=&r"(cf)
	    : "r"(sp[0]), "r"(&c)
	    : "rax", "rcx", "rdx", "rsi", "rdi", "r11", "r12", "memory", "cc");
	r_rax = rax; r_rdx = rdx; r_r12 = r12; r_cf = cf;
	return a;
}

static void
insyscall(void)
{
	pthread_t th;
	thread_t t;
	x86_thread_state64_t st, back;
	x86_exception_state64_t es;
	unsigned n;

	pipe(sp);
	pthread_create(&th, NULL, rawread, NULL);
	t = pthread_mach_thread_np(th);
	usleep(100000);
	thread_suspend(t);
	memset(&es, 0xee, sizeof(es));
	get(t, x86_EXCEPTION_STATE64, &es, x86_EXCEPTION_STATE64_COUNT, &n);
	printf("info exception state in a system call: trapno %u cpu %u err %#x address %s\n", es.__trapno, es.__cpu, es.__err, es.__faultvaddr ? "set" : "0");
	get(t, x86_THREAD_STATE64, &st, x86_THREAD_STATE64_COUNT, &n);
	CHECK(st.__r12 == 0x1212, "registers of a thread in a system call");
	st.__r12 = 0x5555;
	st.__rax = 0x7777;
	st.__rdx = 0x8888;
	CHECK(thread_set_state(t, x86_THREAD_STATE64, (thread_state_t)&st, x86_THREAD_STATE64_COUNT) == 0, "set_state in a system call");
	get(t, x86_THREAD_STATE64, &back, x86_THREAD_STATE64_COUNT, &n);
	CHECK(back.__r12 == 0x5555 && back.__rax == 0x7777 && back.__rdx == 0x8888, "the set registers read back at once");
	thread_resume(t);
	write(sp[1], "x", 1);
	pthread_join(th, NULL);
	CHECK(r_r12 == 0x5555, "the new r12 after the call returns");
	CHECK(r_rax == 1 && r_cf == 0, "the call's result is in rax");
	printf("info rdx after the call %#llx\n", r_rdx);
}

static void
suspend2(void)
{
	pthread_t th;
	thread_t t;
	mach_port_t tok = 0, tok2 = 0;
	mach_port_type_t type = 0;
	uint64_t v;
	kern_return_t kr;

	thread_suspend2_p = (kern_return_t (*)(thread_t, mach_port_t *))dlsym(RTLD_DEFAULT, "thread_suspend2");
	thread_resume2_p = (kern_return_t (*)(mach_port_t))dlsym(RTLD_DEFAULT, "thread_resume2");
	if (thread_suspend2_p == NULL || thread_resume2_p == NULL) {
		printf("info no thread_suspend2 in this system\n");
		return;
	}
	stop = 0;
	pthread_create(&th, NULL, spin, NULL);
	t = pthread_mach_thread_np(th);
	usleep(10000);
	kr = thread_suspend2_p(t, &tok);
	CHECK(kr == 0 && MACH_PORT_VALID(tok), "thread_suspend2 gives a token");
	mach_port_type(mach_task_self(), tok, &type);
	printf("info token right %#x\n", type);
	v = spins; usleep(50000);
	CHECK(spins == v, "the thread is stopped");
	CHECK(thread_resume2_p(tok) == 0, "thread_resume2");
	v = spins; usleep(50000);
	CHECK(spins != v, "the thread runs again");
	printf("info thread_resume2 of the used token %#x\n", thread_resume2_p(tok));
	kr = thread_suspend2_p(t, &tok);
	thread_suspend2_p(t, &tok2);
	printf("info two tokens have %s name\n", tok == tok2 ? "one" : "their own");
	CHECK(mach_port_deallocate(mach_task_self(), tok) == 0, "a token is dropped");
	usleep(20000);
	mach_port_deallocate(mach_task_self(), tok2);
	usleep(50000);
	v = spins; usleep(50000);
	printf("info after both tokens are dropped the thread %s\n", spins != v ? "runs" : "stays stopped");
	{
		struct thread_basic_info bi;
		mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;

		thread_info(t, THREAD_BASIC_INFO, (thread_info_t)&bi, &n);
		printf("info suspend_count after dropping the tokens %d\n", bi.suspend_count);
		while (bi.suspend_count-- > 0)
			thread_resume(t);
	}
	stop = 1;
	pthread_join(th, NULL);
}

#define	NEXC	32
static void
show(const char *what, kern_return_t kr, exception_mask_t *masks, mach_msg_type_number_t n, mach_port_t *ports,
    exception_behavior_t *beh, thread_state_flavor_t *fl, mach_port_t mine)
{
	unsigned i;

	printf("info %-28s %#x", what, kr);
	if (kr == 0) {
		printf(" count %u:", n);
		for (i = 0; i < n; i++)
			printf(" [mask %#x %s behavior %#x flavor %d]", masks[i], ports[i] == MACH_PORT_NULL ? "null" : ports[i] == mine ? "mine" : "other",
			    (unsigned)beh[i], fl[i]);
	}
	printf("\n");
}

static void
excports(void)
{
	exception_mask_t masks[NEXC];
	mach_port_t ports[NEXC], mine;
	exception_behavior_t beh[NEXC];
	thread_state_flavor_t fl[NEXC];
	mach_msg_type_number_t n;
	kern_return_t kr;
	pid_t pid;
	int status;

	mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine);
	mach_port_insert_right(mach_task_self(), mine, mine, MACH_MSG_TYPE_MAKE_SEND);
	/* a child: its exception ports are as a new program's */
	fflush(stdout);
	if ((pid = fork()) == 0) {
		mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine);
		mach_port_insert_right(mach_task_self(), mine, mine, MACH_MSG_TYPE_MAKE_SEND);
#define	TGET(what, m) do { n = NEXC; memset(ports, 0, sizeof(ports)); kr = task_get_exception_ports(mach_task_self(), (m), masks, &n, ports, beh, fl); show(what, kr, masks, n, ports, beh, fl, mine); } while (0)
#define	HGET(what, m) do { n = NEXC; memset(ports, 0, sizeof(ports)); kr = thread_get_exception_ports(mach_thread_self(), (m), masks, &n, ports, beh, fl); show(what, kr, masks, n, ports, beh, fl, mine); } while (0)
		HGET("thread, nothing set", EXC_MASK_ALL);
		TGET("task, as inherited", EXC_MASK_ALL);
		task_set_exception_ports(mach_task_self(), EXC_MASK_ALL, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
		TGET("task, cleared", EXC_MASK_ALL);
		task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS | EXC_MASK_ARITHMETIC, mine, EXCEPTION_STATE | MACH_EXCEPTION_CODES, x86_THREAD_STATE64);
		TGET("task, two set", EXC_MASK_ALL);
		TGET("task, one asked", EXC_MASK_BAD_ACCESS);
		TGET("task, mask 0", 0);
		TGET("task, mask bit 0", 1);
		n = 1;
		kr = task_get_exception_ports(mach_task_self(), EXC_MASK_ALL, masks, &n, ports, beh, fl);
		show("task, room for one", kr, masks, n, ports, beh, fl, mine);
		n = NEXC;
		kr = task_swap_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS | EXC_MASK_BREAKPOINT, mine, EXCEPTION_DEFAULT, THREAD_STATE_NONE, masks, &n, ports, beh, fl);
		show("task swap (old)", kr, masks, n, ports, beh, fl, mine);
		TGET("task, after the swap", EXC_MASK_ALL);
		n = NEXC;
		kr = thread_swap_exception_ports(mach_thread_self(), EXC_MASK_BREAKPOINT, mine, EXCEPTION_STATE, x86_THREAD_STATE, masks, &n, ports, beh, fl);
		show("thread swap (old)", kr, masks, n, ports, beh, fl, mine);
		HGET("thread, after the swap", EXC_MASK_ALL);
		n = NEXC;
		kr = thread_swap_exception_ports(mach_thread_self(), EXC_MASK_BREAKPOINT, mine, 9, x86_THREAD_STATE, masks, &n, ports, beh, fl);
		show("thread swap, bad behavior", kr, masks, n, ports, beh, fl, mine);
		fflush(stdout);
		_exit(0);
	}
	waitpid(pid, &status, 0);
}

/* the workqueue of a suspended task: events that arrive do not make threads until the task runs again */
static void
workq(void)
{
	int in[2], out[2];
	pid_t pid;
	task_t task;
	thread_act_array_t list;
	mach_msg_type_number_t n0, n1;
	char c;
	int status;

	pipe(in);
	pipe(out);
	fflush(stdout);
	if ((pid = fork()) == 0) {
		char a[16], b[16];

		snprintf(a, sizeof(a), "%d", in[0]);
		snprintf(b, sizeof(b), "%d", out[1]);
		execl(self_path, self_path, "workq", a, b, (char *)0);
		_exit(9);
	}
	close(in[0]);
	close(out[1]);
	CHECK(read(out[0], &c, 1) == 1, "the child has its event source");
	CHECK(task_for_pid(mach_task_self(), pid, &task) == 0, "task_for_pid");
	usleep(6000000);				/* idle workqueue threads end */
	CHECK(task_suspend(task) == 0, "task_suspend");
	task_threads(task, &list, &n0);
	write(in[1], "e", 1);
	usleep(300000);
	task_threads(task, &list, &n1);
	CHECK(n1 == n0, "no thread is made for an event while the task is suspended");
	printf("info threads of the suspended task before %u after %u\n", n0, n1);
	CHECK(task_resume(task) == 0, "task_resume");
	CHECK(read(out[0], &c, 1) == 1 && c == 'h', "the event is handled after the resume");
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
}

static void
workq_child(int in, int out)
{
	dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)in, 0, dispatch_get_global_queue(0, 0));

	dispatch_source_set_event_handler(s, ^{
		char c;

		if (read(in, &c, 1) == 1)
			write(out, "h", 1);
	});
	dispatch_resume(s);
	usleep(100000);
	write(out, "r", 1);
	for (;;)
		pause();
}

int
main(int argc, char **argv)
{
	self_path = argv[0];
	if (argc == 4 && strcmp(argv[1], "workq") == 0) {
		workq_child(atoi(argv[2]), atoi(argv[3]));
		return 0;
	}
	alarm(120);
	flavors();
	debugregs();
	avx();
	insyscall();
	suspend2();
	excports();
	workq();
	printf("%d failures\n", fails);
	return fails != 0;
}
