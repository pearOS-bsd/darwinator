/*
 * Numbers about processes and threads from what FreeBSD counts, in the units and meanings of XNU (osfmk/kern/task.c, thread.c, bsd_kern.c): CPU time in mach absolute
 * time, memory as the footprint ledger would see it (anonymous pages in memory and in swap), thread states and priorities.  Used by task_info, thread_info, proc_info
 * and proc_pid_rusage.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/resource.h>
#include <sys/resourcevar.h>
#include <sys/rwlock.h>
#include <sys/sched.h>
#include <sys/sysent.h>
#include <sys/sx.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <vm/swap_pager.h>

#include "darwinator.h"
#include "darwin_stats.h"

extern int darwin_thread_suspend_count(lwpid_t);	/* mach_suspend.c */

static uint64_t
tv_ns(const struct timeval *tv)
{
	return ((uint64_t)tv->tv_sec * 1000000000ULL + (uint64_t)tv->tv_usec * 1000);
}

/* the process is locked */
static void
fill_thread(struct proc *p, struct thread *td, struct darwin_thstat *s)
{
	struct rusage ru;
	fixpt_t pct;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	memset(s, 0, sizeof(*s));
	s->tid = (uint64_t)td->td_tid;
	s->handle = darwin_thread_tsd(td);
	PROC_STATLOCK(p);
	thread_lock(td);
	rufetchtd(td, &ru);
	pct = sched_pctcpu(td);
	s->run_state = TD_IS_SLEEPING(td) || TD_IS_SUSPENDED(td) || TD_IS_SWAPPED(td) || TD_ON_LOCK(td) || TD_AWAITING_INTR(td) ? 3 : 1;
	thread_unlock(td);
	PROC_STATUNLOCK(p);
	s->user_ns = tv_ns(&ru.ru_utime);
	s->system_ns = tv_ns(&ru.ru_stime);
	s->cpu_usage = (int)MIN((uint64_t)pct * 1000 / FSCALE, 1000);
	s->priority = MAX(0, MIN(DARWIN_MAXPRI_USER, DARWIN_BASEPRI - p->p_nice));
	/* a thread without a name of its own carries the process name here; a Mac shows an empty one */
	if (strncmp(td->td_name, p->p_comm, sizeof(td->td_name)) != 0)
		strlcpy(s->name, td->td_name, sizeof(s->name));
}

struct darwin_thstat *
darwin_thread_stats(struct proc *p, int *count)
{
	struct darwin_thstat *s;
	struct thread *td;
	int i, n, cap;

	PROC_LOCK(p);
	cap = p->p_numthreads + 8;
	PROC_UNLOCK(p);
	s = malloc((size_t)cap * sizeof(*s), M_DARWIN, M_WAITOK | M_ZERO);
	n = 0;
	PROC_LOCK(p);
	FOREACH_THREAD_IN_PROC(p, td) {
		if (n < cap)
			fill_thread(p, td, &s[n++]);
	}
	PROC_UNLOCK(p);
	/* in creation order, as the threads of a task are on XNU (thread ids rise) */
	for (i = 1; i < n; i++) {
		struct darwin_thstat t = s[i];
		int k;

		for (k = i - 1; k >= 0 && s[k].tid > t.tid; k--)
			s[k + 1] = s[k];
		s[k + 1] = t;
	}
	for (i = 0; i < n; i++) {
		s[i].suspend_count = darwin_thread_suspend_count((lwpid_t)s[i].tid);
		if (s[i].suspend_count > 0)
			s[i].run_state = 3;
	}
	*count = n;
	return (s);
}

void
darwin_task_stats(struct proc *p, struct darwin_taskstat *s)
{
	struct darwin_thstat *th;
	struct rusage ru;
	struct timeval u, sy;
	int i, n;

	memset(s, 0, sizeof(*s));
	th = darwin_thread_stats(p, &n);
	for (i = 0; i < n; i++) {
		s->live_user_ns += th[i].user_ns;
		s->live_system_ns += th[i].system_ns;
		s->running += th[i].run_state == 1;
	}
	free(th, M_DARWIN);
	s->threads = n;
	PROC_LOCK(p);
	PROC_STATLOCK(p);
	rufetchcalc(p, &ru, &u, &sy);
	PROC_STATUNLOCK(p);
	if (p->p_stats != NULL) {
		s->child_user_ns = tv_ns(&p->p_stats->p_cru.ru_utime);
		s->child_system_ns = tv_ns(&p->p_stats->p_cru.ru_stime);
	}
	PROC_UNLOCK(p);
	s->user_ns = MAX(tv_ns(&u), s->live_user_ns);
	s->system_ns = MAX(tv_ns(&sy), s->live_system_ns);
	s->faults = (uint64_t)ru.ru_minflt + ru.ru_majflt;
	s->pageins = (uint64_t)ru.ru_majflt;
	s->csw = (uint64_t)ru.ru_nvcsw + ru.ru_nivcsw;
}

#define	DW_SEEN	8192

void
darwin_vm_stats(struct proc *p, struct darwin_vmstat *s)
{
	struct vmspace *vms;
	struct vm_map_entry *e;
	vm_map_t map;
	vm_object_t *seen, o, next;
	int nseen = 0, i;
	struct rusage ru;

	memset(s, 0, sizeof(*s));
	PROC_LOCK(p);
	PROC_STATLOCK(p);
	rufetch(p, &ru);
	PROC_STATUNLOCK(p);
	PROC_UNLOCK(p);
	if ((vms = vmspace_acquire_ref(p)) == NULL)
		return;
	seen = malloc(DW_SEEN * sizeof(*seen), M_DARWIN, M_WAITOK);
	map = &vms->vm_map;
	vm_map_lock_read(map);
	s->virtual_size = map->size;
	s->regions = (uint32_t)map->nentries;
	s->min_address = vm_map_min(map);
	s->max_address = vm_map_max(map);
	VM_MAP_ENTRY_FOREACH(e, map) {
		if ((e->eflags & (MAP_ENTRY_IS_SUB_MAP | MAP_ENTRY_GUARD)) != 0 || (o = e->object.vm_object) == NULL)
			continue;
		VM_OBJECT_RLOCK(o);
		while (o != NULL) {
			if ((o->flags & OBJ_ANON) != 0) {
				/* one object under several entries (a split mapping) counts once */
				for (i = nseen - 1; i >= 0 && seen[i] != o; i--)
					;
				if (i < 0) {
					if (nseen < DW_SEEN)
						seen[nseen++] = o;
					s->internal += (uint64_t)o->resident_page_count * PAGE_SIZE;
					if ((o->flags & OBJ_SWAP) != 0)
						s->compressed += (uint64_t)swap_pager_swapped_pages(o) * PAGE_SIZE;
				}
			}
			if ((next = o->backing_object) != NULL)
				VM_OBJECT_RLOCK(next);
			VM_OBJECT_RUNLOCK(o);
			o = next;
		}
	}
	vm_map_unlock_read(map);
	s->resident = (uint64_t)pmap_resident_count(vmspace_pmap(vms)) * PAGE_SIZE;
	s->resident_peak = MAX(s->resident, (uint64_t)ru.ru_maxrss * 1024);
	vmspace_free(vms);
	free(seen, M_DARWIN);
}
