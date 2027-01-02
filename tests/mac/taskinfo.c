/*
 * task_info, thread_info, host_processor_info and processor_set_tasks: what macOS 26.7.2 answers (sizes, counts, errors and plausible values).
 * The same binary runs on a Mac and on darwinator.  As root it also asks for the tasks of the processor set.
 *   cc -O1 -o taskinfo tests/mac/taskinfo.c && sudo ./taskinfo
 */
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <mach/processor_info.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static volatile int stop;
static void *spin(void *a) { pthread_setname_np("spinner"); while (!stop) {} return 0; }
static void *sleeper(void *a) { pthread_setname_np("sleeper"); while (!stop) sleep(1); return 0; }

static uint64_t tv(time_value_t t) { return (uint64_t)t.seconds * 1000000 + t.microseconds; }

static void
counts(void)
{
	/* flavor, the count that is enough, the count returned when more is offered, kern_return_t */
	static const struct { int f, min, ret, kr; } t[] = {
		{ 1, 8, 8, 0 }, { 2, 8, 8, 0 }, { 3, 4, 4, 0 }, { 4, 8, 8, 0 }, { 5, 10, 10, 0 }, { 6, 8, 8, 0 }, { 7, 8, 8, 0 }, { 10, 1, 1, 0 }, { 11, 0, 0, KERN_INVALID_POLICY }, { 12, 0, 0, KERN_INVALID_POLICY },
		{ 13, 2, 2, 0 }, { 14, 0, 0, KERN_INVALID_ARGUMENT }, { 15, 8, 8, 0 }, { 16, 4, 4, 0 }, { 17, 4, 5, 0 }, { 18, 0, 0, KERN_INVALID_ARGUMENT }, { 19, 16, 16, 0 }, { 20, 12, 12, 0 },
		{ 21, 12, 94, 0 }, { 22, 36, 93, 0 }, { 23, 36, 93, 0 }, { 25, 8, 8, 0 }, { 26, 20, 94, 0 }, { 27, 0, 0, KERN_NOT_SUPPORTED }, { 28, 1, 1, 0 }, { 40, 0, 0, KERN_INVALID_ARGUMENT },
	};

	for (unsigned i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		natural_t buf[256];
		mach_msg_type_number_t c = 256;
		kern_return_t kr = task_info(mach_task_self(), t[i].f, (task_info_t)buf, &c);

		CHECK(kr == t[i].kr && (kr != 0 || (int)c == t[i].ret), "task flavor %d: kr %d count %u", t[i].f, kr, c);
		if (t[i].kr == 0) {
			c = t[i].min;
			kr = task_info(mach_task_self(), t[i].f, (task_info_t)buf, &c);
			CHECK(kr == 0, "task flavor %d with count %d: %d", t[i].f, t[i].min, kr);
			c = t[i].min - 1;
			kr = task_info(mach_task_self(), t[i].f, (task_info_t)buf, &c);
			CHECK(kr == KERN_INVALID_ARGUMENT, "task flavor %d with count %d: %d", t[i].f, t[i].min - 1, kr);
		}
	}
	/* TASK_VM_INFO answers the newest revision that fits */
	static const int rev[][2] = { { 36, 36 }, { 37, 36 }, { 38, 38 }, { 41, 38 }, { 42, 42 }, { 84, 84 }, { 85, 84 }, { 86, 86 }, { 87, 87 }, { 88, 87 }, { 89, 89 }, { 93, 93 } };
	for (unsigned i = 0; i < sizeof(rev) / sizeof(rev[0]); i++) {
		natural_t buf[256];
		mach_msg_type_number_t c = rev[i][0];
		kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)buf, &c);

		CHECK(kr == 0 && (int)c == rev[i][1], "TASK_VM_INFO %d: kr %d count %u", rev[i][0], kr, c);
	}
}

static void
memory(void)
{
	task_vm_info_data_t a, b;
	mach_task_basic_info_data_t m;
	struct task_basic_info_64 o;
	mach_msg_type_number_t c = TASK_VM_INFO_COUNT;
	size_t sz = 64 << 20;
	char *p;

	CHECK(task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&a, &c) == 0, "vm info");
	CHECK(a.page_size == 4096 && a.region_count > 10 && a.virtual_size > a.resident_size && a.phys_footprint > 100000 && a.internal > 100000 && a.min_address < a.max_address && a.max_address > 0x700000000000ULL,
	    "vm info: page %d regions %d rss %llu footprint %llu internal %llu", a.page_size, a.region_count, a.resident_size, a.phys_footprint, a.internal);
	p = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	memset(p, 1, sz);
	c = TASK_VM_INFO_COUNT;
	task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&b, &c);
	CHECK(b.phys_footprint >= a.phys_footprint + sz - (1 << 20) && b.phys_footprint < a.phys_footprint + sz + (8 << 20), "footprint %llu -> %llu", a.phys_footprint, b.phys_footprint);
	CHECK(b.resident_size >= a.resident_size + sz - (1 << 20) && b.virtual_size >= a.virtual_size + sz && b.internal >= a.internal + sz - (1 << 20), "sizes %llu -> %llu", a.resident_size, b.resident_size);
	CHECK(b.resident_size_peak >= b.resident_size, "peak");
	c = MACH_TASK_BASIC_INFO_COUNT;
	CHECK(task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&m, &c) == 0 && m.resident_size >= sz && m.resident_size_max >= m.resident_size && m.virtual_size > m.resident_size && m.policy == 1 && m.suspend_count == 0,
	    "basic info: rss %llu max %llu virtual %llu", m.resident_size, m.resident_size_max, m.virtual_size);
	c = TASK_BASIC_INFO_64_COUNT;
	CHECK(task_info(mach_task_self(), TASK_BASIC_INFO_64, (task_info_t)&o, &c) == 0 && o.suspend_count == 0 && o.resident_size >= sz && o.virtual_size > o.resident_size && o.policy == 1,
	    "basic info 64: %d rss %llu virtual %llu policy %d", o.suspend_count, o.resident_size, o.virtual_size, o.policy);
	munmap(p, sz);
	c = TASK_VM_INFO_COUNT;
	task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&b, &c);
	CHECK(b.phys_footprint < a.phys_footprint + (16 << 20), "footprint after unmap %llu", b.phys_footprint);
}

static void
times(void)
{
	struct task_thread_times_info tt, tt2;
	task_absolutetime_info_data_t at;
	task_events_info_data_t ev;
	task_power_info_data_t pw;
	mach_msg_type_number_t c;
	audit_token_t au;

	c = TASK_THREAD_TIMES_INFO_COUNT;
	CHECK(task_info(mach_task_self(), TASK_THREAD_TIMES_INFO, (task_info_t)&tt, &c) == 0 && tv(tt.user_time) > 100000, "thread times %llu", tv(tt.user_time));
	usleep(200000);
	c = TASK_THREAD_TIMES_INFO_COUNT;
	task_info(mach_task_self(), TASK_THREAD_TIMES_INFO, (task_info_t)&tt2, &c);
	CHECK(tv(tt2.user_time) + tv(tt2.system_time) > tv(tt.user_time) + tv(tt.system_time) + 100000, "the spinner's time runs: %llu -> %llu", tv(tt.user_time), tv(tt2.user_time));
	c = TASK_ABSOLUTETIME_INFO_COUNT;
	CHECK(task_info(mach_task_self(), TASK_ABSOLUTETIME_INFO, (task_info_t)&at, &c) == 0 && at.total_user >= at.threads_user && at.threads_user > 100000000ULL, "absolute times %llu %llu", at.total_user, at.threads_user);
	c = TASK_EVENTS_INFO_COUNT;
	CHECK(task_info(mach_task_self(), TASK_EVENTS_INFO, (task_info_t)&ev, &c) == 0 && ev.faults > 100 && ev.csw > 0, "events: faults %d csw %d", ev.faults, ev.csw);
	c = TASK_POWER_INFO_COUNT;
	CHECK(task_info(mach_task_self(), TASK_POWER_INFO, (task_info_t)&pw, &c) == 0 && pw.total_user > 100000000ULL, "power: %llu", pw.total_user);
	c = TASK_AUDIT_TOKEN_COUNT;
	CHECK(task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&au, &c) == 0 && au.val[1] == geteuid() && au.val[3] == getuid() && au.val[5] == (unsigned)getpid(), "audit token");
}

static void
threads(void)
{
	thread_act_array_t th;
	mach_msg_type_number_t n = 0, c;
	int spinner = 0, sleeping = 0;

	CHECK(task_threads(mach_task_self(), &th, &n) == 0 && n == 3, "threads %u", n);
	for (unsigned i = 0; i < n; i++) {
		thread_basic_info_data_t b;
		thread_identifier_info_data_t id;
		thread_extended_info_data_t e;
		integer_t raw[64];
		uint64_t tid;
		pthread_t pt = pthread_from_mach_thread_np(th[i]);

		c = THREAD_BASIC_INFO_COUNT;
		CHECK(thread_info(th[i], THREAD_BASIC_INFO, (thread_info_t)&b, &c) == 0 && c == THREAD_BASIC_INFO_COUNT && b.policy == 1 && b.suspend_count == 0, "basic %u", i);
		c = THREAD_EXTENDED_INFO_COUNT;
		CHECK(thread_info(th[i], THREAD_EXTENDED_INFO, (thread_info_t)&e, &c) == 0 && e.pth_policy == 1 && e.pth_maxpriority >= e.pth_priority && e.pth_priority > 0, "extended %u: %d %d", i, e.pth_priority, e.pth_maxpriority);
		c = THREAD_IDENTIFIER_INFO_COUNT;
		CHECK(thread_info(th[i], THREAD_IDENTIFIER_INFO, (thread_info_t)&id, &c) == 0 && c == THREAD_IDENTIFIER_INFO_COUNT && id.thread_id != 0 && id.thread_handle != 0 && id.dispatch_qaddr == id.thread_handle + 0xa0,
		    "identifier %u: tid %llu handle %#llx queue %#llx", i, id.thread_id, id.thread_handle, id.dispatch_qaddr);
		if (pt != 0 && pthread_threadid_np(pt, &tid) == 0)
			CHECK(tid == id.thread_id, "thread id %llu %llu", tid, id.thread_id);
		if (strcmp(e.pth_name, "spinner") == 0) {
			spinner = 1;
			CHECK(b.run_state == TH_STATE_RUNNING && tv(b.user_time) > 100000 && b.cpu_usage > 100 && b.cpu_usage <= TH_USAGE_SCALE && e.pth_user_time > 100000000ULL,
			    "spinner: state %d time %llu usage %d", b.run_state, tv(b.user_time), b.cpu_usage);
		} else if (strcmp(e.pth_name, "sleeper") == 0) {
			sleeping = 1;
			CHECK(b.run_state == TH_STATE_WAITING && b.cpu_usage < 100, "sleeper: state %d usage %d", b.run_state, b.cpu_usage);
		}
		struct { int f, kr, count; } o[] = { { 10, 0, 5 }, { 11, KERN_INVALID_POLICY, 0 }, { 12, KERN_INVALID_POLICY, 0 }, { 6, KERN_NOT_SUPPORTED, 0 }, { 2, KERN_INVALID_ARGUMENT, 0 } };
		for (unsigned k = 0; k < sizeof(o) / sizeof(o[0]); k++) {
			c = 64;
			kern_return_t kr = thread_info(th[i], o[k].f, (thread_info_t)raw, &c);

			CHECK(kr == o[k].kr && (kr != 0 || (int)c == o[k].count), "thread flavor %d: %d count %u", o[k].f, kr, c);
		}
		c = THREAD_BASIC_INFO_COUNT - 1;
		CHECK(thread_info(th[i], THREAD_BASIC_INFO, (thread_info_t)&b, &c) == KERN_INVALID_ARGUMENT, "short basic");
	}
	CHECK(spinner && sleeping, "threads by name");
}

static void
processors(void)
{
	natural_t cpus = 0;
	processor_info_array_t a = 0;
	mach_msg_type_number_t c = 0;
	int ncpu = 0;
	size_t len = sizeof(ncpu);

	sysctlbyname("hw.logicalcpu", &ncpu, &len, 0, 0);
	CHECK(host_processor_info(mach_host_self(), PROCESSOR_BASIC_INFO, &cpus, &a, &c) == 0 && (int)cpus == ncpu && c == cpus * PROCESSOR_BASIC_INFO_COUNT, "basic: %u cpus %u words", cpus, c);
	if (a != 0) {
		processor_basic_info_t p = (processor_basic_info_t)a;
		int masters = 0;

		for (unsigned i = 0; i < cpus; i++) {
			masters += p[i].is_master != 0;
			CHECK(p[i].cpu_type == CPU_TYPE_X86 && p[i].running == 1 && p[i].slot_num == (int)i, "cpu %u: type %d running %d slot %d", i, p[i].cpu_type, p[i].running, p[i].slot_num);
		}
		CHECK(masters == 1, "one master: %d", masters);
		vm_deallocate(mach_task_self(), (vm_address_t)a, c * sizeof(*a));
	}
	CHECK(host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &cpus, &a, &c) == 0 && (int)cpus == ncpu && c == cpus * CPU_STATE_MAX, "load: %u cpus %u words", cpus, c);
	if (a != 0) {
		processor_cpu_load_info_t p = (processor_cpu_load_info_t)a;
		uint64_t before = 0, after = 0;
		natural_t cpus2;
		processor_info_array_t a2;
		mach_msg_type_number_t c2;

		for (unsigned i = 0; i < cpus; i++)
			for (int k = 0; k < CPU_STATE_MAX; k++)
				before += p[i].cpu_ticks[k];
		usleep(500000);
		if (host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &cpus2, &a2, &c2) == 0) {
			processor_cpu_load_info_t q = (processor_cpu_load_info_t)a2;

			for (unsigned i = 0; i < cpus2; i++)
				for (int k = 0; k < CPU_STATE_MAX; k++)
					after += q[i].cpu_ticks[k];
		}
		/* 100 ticks a second for every processor */
		CHECK(after - before >= 35 * cpus && after - before <= 120 * cpus, "ticks in half a second: %llu of %u cpus", after - before, cpus);
	}
	CHECK(host_processor_info(mach_host_self(), 0, &cpus, &a, &c) == KERN_FAILURE, "no flavor");

	host_cpu_load_info_data_t h;
	c = HOST_CPU_LOAD_INFO_COUNT;
	CHECK(host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, (host_info_t)&h, &c) == 0 && h.cpu_ticks[CPU_STATE_IDLE] + h.cpu_ticks[CPU_STATE_USER] > 0, "host load");

	processor_set_name_t name;
	processor_set_t set;
	task_array_t tasks;

	CHECK(processor_set_default(mach_host_self(), &name) == 0, "default set");
	kern_return_t kr = host_processor_set_priv(mach_host_self(), name, &set);
	if (geteuid() != 0) {
		CHECK(kr == KERN_INVALID_ARGUMENT, "set control port without root: %d", kr);
		return;
	}
	CHECK(kr == 0, "set control port: %d", kr);
	c = 0;
	CHECK((kr = processor_set_tasks(set, &tasks, &c)) == 0 && c > 5, "tasks of the set: %d %u", kr, c);
	int self = 0;
	for (unsigned i = 0; kr == 0 && i < c; i++) {
		int pid = -1;

		if (pid_for_task(tasks[i], &pid) == 0 && pid == getpid())
			self = 1;
	}
	CHECK(self, "the own task is in the set");
	CHECK(processor_set_tasks(name, &tasks, &c) == KERN_INVALID_ARGUMENT, "the name port is not enough");
}

int
main(void)
{
	pthread_t a, b;
	volatile unsigned long x = 0;

	pthread_create(&a, 0, spin, 0);
	pthread_create(&b, 0, sleeper, 0);
	for (unsigned long i = 0; i < 300000000UL; i++) x += i;
	usleep(500000);
	counts();
	threads();
	times();
	memory();
	processors();
	stop = 1;
	printf("taskinfo: %d failure(s)\n", fails);
	return (fails != 0);
}
