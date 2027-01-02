/*
 * task_info, thread_info and host_processor_info: the flavors, layouts, counts and errors of XNU (osfmk/kern/task.c, thread.c, processor.c, mach/task_info.h,
 * mach/thread_info.h), as measured on macOS 26.7.2 (tests/mac/taskinfo.c runs on both).  The structures are packed to 4 bytes.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/resource.h>
#include <sys/smp.h>
#include <sys/pcpu.h>
#include <sys/sysent.h>
#include <sys/sx.h>
#include <sys/ucred.h>

#include "darwinator.h"
#include "codesign.h"
#include "darwin_cpuid.h"
#include "darwin_stats.h"

MALLOC_DECLARE(M_DARWIN_IPC);

#define	KERN_SUCCESS		0
#define	KERN_INVALID_ARGUMENT	4
#define	KERN_FAILURE		5
#define	KERN_INVALID_POLICY	28
#define	KERN_TERMINATED		37
#define	KERN_NOT_SUPPORTED	46

#define	POLICY_TIMESHARE	1
#define	HZ_XNU			100

extern int stathz;

uint32_t
darwin_ticks(uint64_t t)
{
	return ((uint32_t)(t * HZ_XNU / (uint64_t)(stathz > 0 ? stathz : hz)));
}

static void
put64(uint32_t *w, uint64_t v)
{
	memcpy(w, &v, 8);
}

/* time_value_t: seconds, microseconds */
static void
put_tv(uint32_t *w, uint64_t ns)
{
	w[0] = (uint32_t)(ns / 1000000000);
	w[1] = (uint32_t)(ns % 1000000000 / 1000);
}

/* TASK_VM_INFO: the revisions of struct task_vm_info that a caller may ask for (words) */
static const uint32_t vm_info_rev[] = { 93, 89, 87, 86, 84, 42, 38, 36 };

int
darwin_task_info(struct proc *p, uint32_t flavor, uint32_t room, uint32_t *out, uint32_t *n, int suspend_count)
{
	struct darwin_taskstat ts;
	struct darwin_vmstat vm;
	uint64_t dead_user, dead_system;
	uint32_t need, count;
	u_int i;

	*n = 0;
	switch (flavor) {
	case 1: case 2: case 4: case 6: case 7: need = 8; break;
	case 3: need = 4; break;
	case 5: need = 10; break;
	case 10: need = 1; break;
	case 11: case 12: return (KERN_INVALID_POLICY);
	case 13: need = 2; break;
	case 15: need = 8; break;
	case 16: need = 4; break;
	case 19: need = 16; break;
	case 20: case 21: need = 12; break;
	case 22: case 23: need = 36; break;
	case 25: need = 8; break;
	case 26: need = 20; break;
	case 27: case 29: case 30: case 31: return (KERN_NOT_SUPPORTED);
	case 28: need = 1; break;
	default: return (KERN_INVALID_ARGUMENT);
	}
	if (room < need)
		return (KERN_INVALID_ARGUMENT);
	count = need;
	memset(out, 0, room * 4);
	darwin_task_stats(p, &ts);
	/* the "user_time" of the basic flavors is the time of the threads that have ended */
	dead_user = ts.user_ns - ts.live_user_ns;
	dead_system = ts.system_ns - ts.live_system_ns;
	switch (flavor) {
	case 1:						/* TASK_ABSOLUTETIME_INFO */
		put64(out, ts.user_ns); put64(out + 2, ts.system_ns); put64(out + 4, ts.live_user_ns); put64(out + 6, ts.live_system_ns);
		break;
	case 2:						/* TASK_EVENTS_INFO: faults, pageins, cow_faults, messages sent and received, Mach and unix system calls, context switches */
		out[0] = (uint32_t)MIN(ts.faults, INT32_MAX); out[1] = (uint32_t)MIN(ts.pageins, INT32_MAX); out[7] = (uint32_t)MIN(ts.csw, INT32_MAX);
		break;
	case 3:						/* TASK_THREAD_TIMES_INFO */
		put_tv(out, ts.live_user_ns); put_tv(out + 2, ts.live_system_ns);
		break;
	case 4: case 6:					/* TASK_BASIC_INFO_32, BASIC2 (the peak instead of the resident size) */
		darwin_vm_stats(p, &vm);
		out[0] = suspend_count; out[1] = (uint32_t)vm.virtual_size; out[2] = (uint32_t)MIN(flavor == 6 ? vm.resident_peak : vm.resident, UINT32_MAX);
		put_tv(out + 3, dead_user); put_tv(out + 5, dead_system); out[7] = POLICY_TIMESHARE;
		break;
	case 5:						/* TASK_BASIC_INFO_64 */
		darwin_vm_stats(p, &vm);
		out[0] = suspend_count; put64(out + 1, vm.virtual_size); put64(out + 3, vm.resident);
		put_tv(out + 5, dead_user); put_tv(out + 7, dead_system); out[9] = POLICY_TIMESHARE;
		break;
	case 7:						/* TASK_KERNELMEMORY_INFO: not counted */
		break;
	case 10:					/* TASK_SCHED_TIMESHARE_INFO: base_priority */
		out[0] = DARWIN_BASEPRI;
		break;
	case 13:					/* TASK_SECURITY_TOKEN: euid, egid */
		PROC_LOCK(p); out[0] = p->p_ucred->cr_uid; out[1] = p->p_ucred->cr_gid; PROC_UNLOCK(p);
		break;
	case 15:					/* TASK_AUDIT_TOKEN: auid euid egid ruid rgid pid asid pidversion */
		PROC_LOCK(p);
		out[0] = darwin_auid_of_asid(DARWIN_ASID_BASE + (int32_t)p->p_ucred->cr_ruid);
		out[1] = p->p_ucred->cr_uid; out[2] = p->p_ucred->cr_gid; out[3] = p->p_ucred->cr_ruid; out[4] = p->p_ucred->cr_rgid;
		out[5] = (uint32_t)p->p_pid; out[6] = DARWIN_ASID_BASE + (uint32_t)p->p_ucred->cr_ruid;
		PROC_UNLOCK(p);
		out[7] = darwin_cs_pidversion((pid_t)out[5]);
		break;
	case 16:					/* TASK_AFFINITY_TAG_INFO: no affinity sets */
		break;
	case 19:					/* TASK_EXTMOD_INFO: the UUID of the executable; nothing was modified from outside */
		PROC_LOCK(p);
		if ((p->p_flag & P_WEXIT) == 0) {
			_PHOLD(p);
			PROC_UNLOCK(p);
			darwin_exe_uuid(p, (uint8_t *)out);
			PRELE(p);
		} else
			PROC_UNLOCK(p);
		break;
	case 20:					/* MACH_TASK_BASIC_INFO */
		darwin_vm_stats(p, &vm);
		put64(out, vm.virtual_size); put64(out + 2, vm.resident); put64(out + 4, vm.resident_peak);
		put_tv(out + 6, dead_user); put_tv(out + 8, dead_system); out[10] = POLICY_TIMESHARE; out[11] = suspend_count;
		break;
	case 21: case 26:				/* TASK_POWER_INFO(_V2): total user and system time, wakeups (not counted).  XNU does not set the count: the caller's stays */
		put64(out, ts.user_ns); put64(out + 2, ts.system_ns);
		count = room;
		break;
	case 22: case 23:				/* TASK_VM_INFO(_PURGEABLE) */
		for (i = 0; i < nitems(vm_info_rev); i++)
			if (room >= vm_info_rev[i]) {
				count = vm_info_rev[i];
				break;
			}
		darwin_vm_stats(p, &vm);
		put64(out, vm.virtual_size); out[2] = vm.regions; out[3] = PAGE_SIZE;
		put64(out + 4, vm.resident); put64(out + 6, vm.resident_peak);
		put64(out + 12, vm.internal); put64(out + 14, vm.internal);
		put64(out + 16, vm.resident > vm.internal ? vm.resident - vm.internal : 0);
		put64(out + 18, vm.resident > vm.internal ? vm.resident - vm.internal : 0);
		put64(out + 30, vm.compressed); put64(out + 32, vm.compressed); put64(out + 34, vm.compressed);
		if (count >= 38)
			put64(out + 36, vm.internal + vm.compressed);		/* phys_footprint */
		if (count >= 42) {
			put64(out + 38, vm.min_address); put64(out + 40, vm.max_address);
		}
		if (count >= 84)
			put64(out + 42, vm.internal + vm.compressed);		/* ledger_phys_footprint_peak */
		if (count >= 86)
			put64(out + 84, (uint64_t)physmem * PAGE_SIZE);		/* limit_bytes_remaining */
		break;
	case 25:					/* TASK_WAIT_STATE_INFO: deprecated, zeros */
		break;
	case 28:					/* TASK_FLAGS_INFO: TF_64B_ADDR | TF_64B_DATA */
		out[0] = 3;
		break;
	}
	*n = count;
	return (KERN_SUCCESS);
}

int
darwin_thread_info(pid_t pid, lwpid_t tid, uint32_t flavor, uint32_t room, uint32_t *out, uint32_t *n, int task_suspend_count)
{
	struct darwin_thstat *th, t;
	struct proc *p;
	uint32_t need;
	int i, count;

	*n = 0;
	switch (flavor) {
	case 3: need = 10; break;
	case 4: need = 6; break;
	case 5: need = 28; break;
	case 6: return (KERN_NOT_SUPPORTED);
	case 10: need = 5; break;
	case 11: case 12: return (KERN_INVALID_POLICY);
	default: return (KERN_INVALID_ARGUMENT);
	}
	if (room < need)
		return (KERN_INVALID_ARGUMENT);
	if ((p = pfind(pid)) == NULL)
		return (KERN_TERMINATED);
	if ((p->p_flag & P_WEXIT) != 0) {
		PROC_UNLOCK(p);
		return (KERN_TERMINATED);
	}
	_PHOLD(p);
	PROC_UNLOCK(p);
	th = darwin_thread_stats(p, &count);
	PRELE(p);
	for (i = 0; i < count && th[i].tid != (uint64_t)tid; i++)
		;
	if (i == count) {
		free(th, M_DARWIN);
		return (KERN_TERMINATED);
	}
	t = th[i];
	free(th, M_DARWIN);
	if (task_suspend_count > 0)
		t.run_state = 3;
	switch (flavor) {
	case 3:						/* THREAD_BASIC_INFO: user and system time, cpu_usage, policy, run_state, flags, suspend_count, sleep_time */
		put_tv(out, t.user_ns); put_tv(out + 2, t.system_ns);
		out[4] = t.cpu_usage; out[5] = POLICY_TIMESHARE; out[6] = t.run_state; out[8] = t.suspend_count;
		break;
	case 4:						/* THREAD_IDENTIFIER_INFO: thread_id, thread_handle, dispatch_qaddr.  XNU leaves the count as it was */
		put64(out, t.tid); put64(out + 2, t.handle); put64(out + 4, t.handle != 0 ? t.handle + DARWIN_TSD_DISPATCH_QUEUE : 0);
		need = room;
		break;
	case 5:						/* THREAD_EXTENDED_INFO: struct proc_threadinfo */
		put64(out, t.user_ns); put64(out + 2, t.system_ns);
		out[4] = t.cpu_usage; out[5] = POLICY_TIMESHARE; out[6] = t.run_state; out[9] = t.priority; out[10] = t.priority; out[11] = DARWIN_MAXPRI_USER;
		memcpy(out + 12, t.name, 64);
		break;
	case 10:					/* THREAD_SCHED_TIMESHARE_INFO: max, base, current priority, depressed, depress priority */
		out[0] = DARWIN_MAXPRI_USER; out[1] = t.priority; out[2] = t.priority; out[3] = 0; out[4] = 0xffffffffu;
		break;
	}
	*n = need;
	return (KERN_SUCCESS);
}

int
darwin_processor_info(uint32_t flavor, uint32_t *cpus, uint32_t **info, uint32_t *words)
{
	uint32_t *w;
	int i, k = 0, per;

	if (flavor == 1)
		per = 5;				/* PROCESSOR_BASIC_INFO: cpu_type, cpu_subtype, running, slot_num, is_master */
	else if (flavor == 2)
		per = 4;				/* PROCESSOR_CPU_LOAD_INFO: ticks user, system, idle, nice */
	else
		return (KERN_FAILURE);
	w = malloc((size_t)mp_ncpus * per * 4, M_DARWIN_IPC, M_WAITOK | M_ZERO);
	CPU_FOREACH(i) {
		struct pcpu *pc = pcpu_find(i);

		if (pc == NULL || k >= mp_ncpus)
			continue;
		if (flavor == 1) {
#if defined(__amd64__)
			w[k * per] = 7;
			w[k * per + 1] = darwin_cpuinfo()->cpuid_cpu_subtype;
#else
			w[k * per] = 0x0100000c;
#endif
			w[k * per + 2] = 1;
			w[k * per + 3] = k;
			w[k * per + 4] = k == 0;
		} else {
			w[k * per] = darwin_ticks(pc->pc_cp_time[CP_USER]);
			w[k * per + 1] = darwin_ticks(pc->pc_cp_time[CP_SYS] + pc->pc_cp_time[CP_INTR]);
			w[k * per + 2] = darwin_ticks(pc->pc_cp_time[CP_IDLE]);
			w[k * per + 3] = darwin_ticks(pc->pc_cp_time[CP_NICE]);
		}
		k++;
	}
	*cpus = k;
	*words = k * per;
	*info = w;
	return (KERN_SUCCESS);
}
