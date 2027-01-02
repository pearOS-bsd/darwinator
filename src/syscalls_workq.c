/*
 * The workqueue of libpthread: the kernel side that libdispatch's global queues stand on (workq_open, workq_kernreturn).  Modelled on the pthread workqueue of XNU (bsd/pthread/pthread_workqueue.c
 * and libpthread/kern/kern_support.c, Apple open source), much smaller: a process asks for threads (WQOPS_QUEUE_REQTHREADS) and the kernel makes them, each with its own stack and pthread
 * structure, and starts them at the entry that libpthread registered (start_wqthread) with (pthread, kport, stack bottom, kevent list, flags, count of kevents).  A thread that has no more
 * work calls workq_kernreturn again (WQOPS_THREAD_RETURN and the kevent variants): it parks in the kernel, and is restarted at the same entry when there is more to do: threads asked for, or
 * events on the kqueue of the workqueue (kevent_qos with fd -1: libdispatch's sources, Mach ports among them), which are handed out in the kevent list on the stack of the thread.  An idle
 * thread ends after a few seconds.  No workloops, no cooperative pool, no QoS accounting: one pool, the threads asked for and one poller for the events.
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <sys/signalvar.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/thr.h>
#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <machine/frame.h>
#include <machine/pcb.h>
#include <machine/md_var.h>
#ifdef __amd64__
#include <machine/segments.h>
#endif
#include <bsm/audit_kevents.h>

#include "mach_suspend.h"
#include "darwinator.h"
extern int darwin_wl_stale_check;
struct wqdl { int tid; int64_t id; uint64_t qs, em, ev, ea; int ticks; };
static struct wqdl wq_dl[32];
static unsigned wq_dl_n;
void darwin_wq_dump_deliveries(void);
void
darwin_wq_dump_deliveries(void)
{
	int i;

	for (i = 0; i < 32; i++) {
		struct wqdl *r = &wq_dl[(wq_dl_n + i) % 32];

		if (r->tid != 0)
			printf("darwinator:   delivery tid %d wl %#lx state %#lx mask %#lx want %#lx addr %#lx ticks %d\n", r->tid, (u_long)r->id, (u_long)r->qs, (u_long)r->em, (u_long)r->ev, (u_long)r->ea, r->ticks);
	}
}

#define	WQOPS_THREAD_RETURN		0x004
#define	WQOPS_QUEUE_NEWSPISUPP		0x010
#define	WQOPS_QUEUE_REQTHREADS		0x020
#define	WQOPS_QUEUE_REQTHREADS2		0x030
#define	WQOPS_THREAD_KEVENT_RETURN	0x040
#define	WQOPS_SET_EVENT_MANAGER_PRIORITY	0x080
#define	WQOPS_THREAD_WORKLOOP_RETURN	0x100
#define	WQOPS_SHOULD_NARROW		0x200
#define	WQOPS_SETUP_DISPATCH		0x400

#define	WQ_FLAG_THREAD_PRIO_QOS		0x00004000
#define	WQ_FLAG_THREAD_OVERCOMMIT	0x00010000
#define	WQ_FLAG_THREAD_REUSE		0x00020000
#define	WQ_FLAG_THREAD_NEWSPI		0x00040000
#define	WQ_FLAG_THREAD_KEVENT		0x00080000
#define	WQ_FLAG_THREAD_EVENT_MANAGER	0x00100000
#define	PTHREAD_PRIORITY_EVENT_MANAGER	0x02000000
#define	WQ_FLAG_THREAD_WORKLOOP		0x00400000
#define	WQ_FLAG_THREAD_TSD_BASE_SET	0x00200000
#define	WQ_FLAG_THREAD_COOPERATIVE	0x01000000	/* a thread of the cooperative pool: libpthread's _pthread_wqthread (26.7.2, decompiled) turns it into _PTHREAD_PRIORITY_COOPERATIVE_FLAG (0x08000000), so libdispatch drains the cooperative root queue */

#define	WQ_STACK_SIZE		(512 * 1024)		/* PTH_DEFAULT_STACKSIZE */
#define	WQ_KEVENT_LIST_LEN	16
#define	WQ_KEVENT_SIZE		72			/* sizeof(struct kevent_qos_s) */
#define	WQ_KEVENT_DATA_SIZE	(32 * 1024)
#define	WQ_MAX_THREADS		32
#define	WQ_NO_REQUEST		(-1)			/* wq_spawn: a thread that starts parked */
#define	WQ_IDLE_LIFE		(5 * hz)
#define	WQ_NREQ			128			/* workloops with a thread request, and workloops that a thread looks at (launchservicesd has more than 16: its listener did not get a thread and never answered) */
#define	WQ_POLL			MAX(1, hz / 500)	/* 2 ms: how often a parked thread looks at its kqueue */
#define	TSD_OFFSET		0xe0			/* the TSD block in the pthread structure */

struct wqthr {
	struct thread	*td;
	lwpid_t		tid;
	uint64_t	stackaddr, self;
	int		used;
	int		prio;			/* the QoS (thread QoS tier) of the work that it was asked for */
	int64_t		bound;			/* the workloop that this thread is working for (0: none) */
	int		parked;			/* in wq_park, looking for work */
	int		ismgr;			/* this thread is the event manager of libdispatch now (there is one at a time: it takes a lock that a second one cannot) */
	int		fresh;			/* not in user space yet: its first entry is without WQ_FLAG_THREAD_REUSE */
	struct wqp	*w;
};

struct wqp {
	struct proc	*p;
	pid_t		pid;
	uint64_t	wqstart, pthsize;
	int		want;			/* threads asked for and not started yet (the sum of want_q) */
	int		wantqos;		/* the QoS of the last request (shown by the dump) */
	int		mgr;			/* an event manager thread is out */
	int		want_oc;		/* the same for the requests with the overcommit flag (libdispatch has separate root queues for them: the thread must say that it is for them) */
	int		wantqos_oc;
	int		want_co, want_co_q[8];	/* the requests of the cooperative pool (WQOPS_QUEUE_REQTHREADS2, Swift concurrency's root queues): libdispatch counts a request as pending (dgq_pending) until a thread
						 * of the same root queue starts, so a request served by a thread of another root queue stopped every later request of both (a cooperative request read as priority 0 started
						 * user-initiated threads: that root queue's count went to -8, the cooperative one stayed at 1 and its work, then the Metal completion queue behind it, never ran) */
	int		want_q[8], want_oc_q[8];	/* the requests by QoS: each thread starts at the QoS that was asked for, because libdispatch drains the root queue of that QoS (with one QoS
						 * for all, two requests at different QoS sent both threads to the last one, and the work on the other root queue waited forever: a dispatch_sync
						 * of CoreImage that never got its queue) */
	int		nthreads;
	struct { int64_t id; lwpid_t tid; } wl[WQ_NREQ];		/* the workloops that a thread works for now: one thread at a time for each */
	struct { int64_t id; uint64_t udata; uint32_t qos; uint64_t eaddr, emask, evalue, gen; } req[WQ_NREQ];	/* thread requests of workloops (libdispatch wakes a serial queue with one); gen: which version of the request this is (a new one at every add or update) */
	uint64_t	reqgen;			/* the last generation handed out */
	struct wqthr	thr[WQ_MAX_THREADS];
};

/* one entry per process that uses the workqueue, allocated at its first use and kept for reuse (never freed: a thread of a dying process may still hold
 * the pointer).  It was a static table of 16: the 17th Mach process of a session (ControlCenter next to the stubs and services) got no entry, so no thread,
 * and its listeners never answered (cfprefsd, opendirectoryd: every client waited for ever). */
#define	WQ_MAX_PROCS		256
static struct wqp *wqs[WQ_MAX_PROCS];
static bool wq_full_said;
SYSCTL_DECL(_kern_darwinator);
static int darwin_wq_trace;
SYSCTL_INT(_kern_darwinator, OID_AUTO, wq_trace, CTLFLAG_RW, &darwin_wq_trace, 0, "log the requests for threads of the workqueue and the threads that take them");
static struct mtx wq_mtx;
MTX_SYSINIT(darwin_wq, &wq_mtx, "darwin workqueue", MTX_DEF);

static MALLOC_DEFINE(M_DARWIN_WQ, "darwin_wq", "darwinator workqueue");
static MALLOC_DEFINE(M_DARWIN_WQP, "darwin_wqp", "darwinator workqueue of a process");

static struct wqp *
wq_get(struct proc *p, bool create)
{
	int i, reuse = -1, empty = -1;

	for (i = 0; i < (int)nitems(wqs); i++) {
		if (wqs[i] == NULL) { if (empty < 0) empty = i; continue; }
		if (wqs[i]->p == p && wqs[i]->pid == p->p_pid)
			return (wqs[i]);
		if (wqs[i]->p == NULL && reuse < 0)
			reuse = i;
	}
	if (!create)
		return (NULL);
	if (reuse < 0) {
		if (empty < 0 || (wqs[empty] = malloc(sizeof(struct wqp), M_DARWIN_WQP, M_NOWAIT | M_ZERO)) == NULL) {
			if (!wq_full_said) { wq_full_said = true; printf("darwinator: %s[%d]: no workqueue entry left (%d processes): its queues get no threads\n", p->p_comm, p->p_pid, (int)nitems(wqs)); }
			return (NULL);
		}
		reuse = empty;
	}
	memset(wqs[reuse], 0, sizeof(*wqs[reuse]));
	wqs[reuse]->p = p; wqs[reuse]->pid = p->p_pid;
	return (wqs[reuse]);
}

/* debugging: the last thread-request operations on workloops (kern.darwinator.wl_dump prints them): A add, a add found stale (ignored), D delete, d delete found stale (ESTALE),
 * S served to a thread, X dropped as stale when about to be served, E events of a workloop handed out without a request, R errors of the changes given back to the thread */
static struct { pid_t pid; lwpid_t tid; char op; int64_t id; uint64_t qs, mask, val; int ticks; } trlog[512];
static volatile u_int trlog_n;
void darwin_trlog(struct thread *td, char op, int64_t id, uint64_t qs, uint64_t mask, uint64_t val);
void
darwin_trlog(struct thread *td, char op, int64_t id, uint64_t qs, uint64_t mask, uint64_t val)
{
	u_int i = atomic_fetchadd_int(&trlog_n, 1) % nitems(trlog);

	trlog[i].pid = td->td_proc->p_pid; trlog[i].tid = td->td_tid; trlog[i].op = op; trlog[i].id = id; trlog[i].qs = qs; trlog[i].mask = mask; trlog[i].val = val; trlog[i].ticks = ticks;
}
static int trlog_pid;
SYSCTL_INT(_kern_darwinator, OID_AUTO, trlog_pid, CTLFLAG_RW, &trlog_pid, 0, "wl_dump prints the thread-request log of this process (0: none)");

/* debugging: the thread requests that wait and the workloops that threads work for (sysctl kern.darwinator.wl_dump), with the state word of each queue read now */
void
darwin_wq_dump_all(void)
{
	struct { struct proc *p; pid_t pid; int64_t id; uint64_t ea, em, ev; lwpid_t tid; } snap[64];
	int n = 0, i, k;

	mtx_lock(&wq_mtx);
	for (i = 0; i < (int)nitems(wqs) && n < 60; i++) {
		if (wqs[i] == NULL || wqs[i]->p == NULL) continue;
		if (trlog_pid != 0 && wqs[i]->pid != trlog_pid) continue;	/* only the process whose log is asked for (the snapshot has room for 62) */
		for (k = 0; k < WQ_NREQ && n < 62; k++)
			if (wqs[i]->req[k].id != 0) { snap[n].p = wqs[i]->p; snap[n].pid = wqs[i]->pid; snap[n].id = wqs[i]->req[k].id; snap[n].ea = wqs[i]->req[k].eaddr; snap[n].em = wqs[i]->req[k].emask; snap[n].ev = wqs[i]->req[k].evalue; snap[n].tid = 0; n++; }
		printf("darwinator: wq pid %d: threads %d, wanted %d (qos %d) overcommit %d (qos %d), manager out %d\n", wqs[i]->pid, wqs[i]->nthreads, wqs[i]->want, wqs[i]->wantqos, wqs[i]->want_oc, wqs[i]->wantqos_oc, wqs[i]->mgr);
		for (k = 0; k < WQ_MAX_THREADS; k++)
			if (wqs[i]->thr[k].used)
				printf("darwinator:   thread %d tid %d: parked %d bound %#lx manager %d qos %d wait %s\n", k, wqs[i]->thr[k].tid, wqs[i]->thr[k].parked, (u_long)wqs[i]->thr[k].bound, wqs[i]->thr[k].ismgr, wqs[i]->thr[k].prio,
				    wqs[i]->thr[k].td != NULL && wqs[i]->thr[k].td->td_wmesg != NULL ? wqs[i]->thr[k].td->td_wmesg : "-");
		for (k = 0; k < WQ_NREQ && n < 62; k++)
			if (wqs[i]->wl[k].id != 0 && wqs[i]->wl[k].tid != 0) {		/* (a released slot keeps its id with tid 0: not shown) */ snap[n].p = wqs[i]->p; snap[n].pid = wqs[i]->pid; snap[n].id = wqs[i]->wl[k].id; snap[n].ea = 0; snap[n].em = 0; snap[n].ev = 0; snap[n].tid = wqs[i]->wl[k].tid; n++; }
	}
	mtx_unlock(&wq_mtx);
	if (trlog_pid != 0) {
		u_int e = trlog_n, j;

		for (j = e > nitems(trlog) ? e - nitems(trlog) : 0; j < e; j++) {
			u_int x = j % nitems(trlog);

			if (trlog[x].pid == trlog_pid)
				printf("darwinator: tr %c tid %d wl %#lx state %#lx mask %#lx value %#lx ticks %d\n", trlog[x].op, trlog[x].tid, (u_long)trlog[x].id, (u_long)trlog[x].qs, (u_long)trlog[x].mask, (u_long)trlog[x].val, trlog[x].ticks);
		}
	}
	for (i = 0; i < n; i++) {
		uint64_t qs = 0;
		struct proc *p = pfind(snap[i].pid);

		if (p != NULL && p == snap[i].p && snap[i].ea != 0) {
			_PHOLD(p); PROC_UNLOCK(p);
			(void)proc_readmem(curthread, p, (vm_offset_t)snap[i].ea, &qs, 8);
			PRELE(p);
		} else if (p != NULL)
			PROC_UNLOCK(p);
		if (snap[i].tid != 0)
			printf("darwinator: wl bound   pid %d wl %#lx served by tid %d\n", snap[i].pid, (u_long)snap[i].id, snap[i].tid);
		else
			printf("darwinator: wl request pid %d wl %#lx state %#lx mask %#lx want %#lx\n", snap[i].pid, (u_long)snap[i].id, (u_long)qs, (u_long)snap[i].em, (u_long)snap[i].ev);
	}
}

void
darwin_wq_exit(struct proc *p)
{
	mtx_lock(&wq_mtx);
	{
		struct wqp *w = wq_get(p, false);

		if (w != NULL)
			memset(w, 0, sizeof(*w));
	}
	mtx_unlock(&wq_mtx);
}

/* the thread QoS tier of a pthread_priority_t: the QoS is a one-hot field in bits 8..21 of the priority (maintenance 1, background 2, utility 3, legacy 4, default 5, user initiated 6, user interactive 7); the field is empty for "unspecified" */
static int
qos_of_priority(uint32_t pri)
{
	uint32_t v = (pri & 0x003fff00) >> 8;

	return (v != 0 ? ffs((int)v) : 5);
}

/* the registers of a thread of the pool: where it starts (libpthread's start_wqthread) and what it gets */
static void
wq_set_regs(struct thread *td, struct wqthr *t, uint64_t wqstart, uint64_t kevent_list, uint32_t flags, uint32_t nkevents, uint64_t stack_top)
{
	if (t->fresh) {		/* libpthread sets its structure up at the entry without the flag */
		flags &= ~(uint32_t)WQ_FLAG_THREAD_REUSE;
		t->fresh = 0;
	}
#if defined(__amd64__)
	td->td_frame->tf_rdi = t->self;
	td->td_frame->tf_rsi = ((uint32_t)t->tid << 8) | 0x03;
	td->td_frame->tf_rdx = t->stackaddr + PAGE_SIZE;
	td->td_frame->tf_rcx = kevent_list;
	td->td_frame->tf_r8 = flags;
	td->td_frame->tf_r9 = nkevents;
	td->td_frame->tf_rip = wqstart;
	td->td_frame->tf_rsp = stack_top;
	td->td_pcb->pcb_gsbase = t->self + TSD_OFFSET;
	set_pcb_flags(td->td_pcb, PCB_FULL_IRET);
	td->td_frame->tf_gs = _ugssel;
#else
	/* arm64: the same six arguments in x0..x5 (XNU's workq_setup_thread), the TSD base in TPIDRRO_EL0 (what libpthread reads there) */
	td->td_frame->tf_x[0] = t->self;
	td->td_frame->tf_x[1] = ((uint32_t)t->tid << 8) | 0x03;
	td->td_frame->tf_x[2] = t->stackaddr + PAGE_SIZE;
	td->td_frame->tf_x[3] = kevent_list;
	td->td_frame->tf_x[4] = flags;
	td->td_frame->tf_x[5] = nkevents;
	td->td_frame->tf_elr = wqstart;
	td->td_frame->tf_sp = stack_top;
	td->td_pcb->pcb_tpidrro_el0 = t->self + TSD_OFFSET;
#endif
}

struct wq_start {
	struct wqthr	*t;
	uint64_t	wqstart;
	int		qos;
	bool		mgr;			/* the event manager thread of libdispatch: it comes out with the KEVENT and EVENT_MANAGER flags and an empty list */
	bool		park;			/* no request is behind it: it starts parked, in the kernel */
};

static void wq_parked_start(void *arg, struct trapframe *frame);

static int
wq_initthr(struct thread *td, void *thunk)
{
	struct wq_start *ws = thunk;
	int error;
	stack_t st;

	st.ss_sp = (void *)(uintptr_t)(ws->t->self - 16); st.ss_size = 16;
	error = cpu_set_upcall(td, (void (*)(void *))(uintptr_t)ws->wqstart, NULL, &st);
	if (error != 0)
		return (error);
	darwin_susp_newthread(td);
	ws->t->td = td; ws->t->tid = td->td_tid;
	if (ws->park) {
		cpu_fork_kthread_handler(td, (void (*)(void *))wq_parked_start, ws->t);
		return (0);
	}
	ws->t->fresh = 0;		/* the entry below is its first one */
	if (ws->mgr)
		wq_set_regs(td, ws->t, ws->wqstart, ws->t->self - (uint64_t)WQ_KEVENT_LIST_LEN * WQ_KEVENT_SIZE, WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_PRIO_QOS | WQ_FLAG_THREAD_TSD_BASE_SET | WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_EVENT_MANAGER | (uint32_t)ws->qos, 0,
		    (ws->t->self - (uint64_t)WQ_KEVENT_LIST_LEN * WQ_KEVENT_SIZE - 16 - WQ_KEVENT_DATA_SIZE) & ~0xfULL);
	else
		wq_set_regs(td, ws->t, ws->wqstart, 0, WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_PRIO_QOS | WQ_FLAG_THREAD_TSD_BASE_SET | ((ws->qos & 0x100) ? WQ_FLAG_THREAD_OVERCOMMIT : 0) | ((ws->qos & 0x200) ? WQ_FLAG_THREAD_COOPERATIVE : 0) | (uint32_t)(ws->qos & 0xf), 0, (ws->t->self - 64) & ~0xfULL);
	return (0);
}

/* makes a thread of the pool (the lock is held on entry and on return); with qos WQ_NO_REQUEST the thread starts parked.  As on XNU (workq_add_new_idle_thread) a thread never
 * reaches the entry without a request, an event or the manager's role behind it: libdispatch takes each plain entry as the answer to a request of that root queue and counts it
 * off (dgq_pending).  The spare threads went to user space at birth, the count of the default queue went below zero and its later requests were never made: a timer source on it
 * waited until something else woke the queue (CFRunLoopRunInMode did not come back at its time-out). */
static int
wq_spawn(struct thread *td, struct wqp *w, int qos, bool mgr)
{
	struct wq_start ws;
	struct mmap_args ma;
	struct wqthr *t = NULL;
	uint64_t size, base;
	int i, error;

	for (i = 0; i < WQ_MAX_THREADS; i++)
		if (!w->thr[i].used) { t = &w->thr[i]; break; }
	if (t == NULL)
		return (EAGAIN);
	t->used = 1;
	t->ismgr = mgr;
	t->fresh = 1;
	t->w = w;
	t->bound = 0;
	t->parked = qos == WQ_NO_REQUEST;	/* at once, so that it is counted as parked before it runs */
	if (mgr) w->mgr = 1;
	w->nthreads++;
	mtx_unlock(&wq_mtx);
	size = round_page(PAGE_SIZE + WQ_STACK_SIZE + w->pthsize);
	ma = (struct mmap_args){ .addr = NULL, .len = size, .prot = PROT_READ | PROT_WRITE, .flags = MAP_ANON | MAP_PRIVATE, .fd = -1, .pos = 0 };
	error = sys_mmap(td, &ma);
	if (error == 0) {
		base = td->td_retval[0];
		t->stackaddr = base;
		t->self = base + PAGE_SIZE + WQ_STACK_SIZE;
		ws.t = t; ws.wqstart = w->wqstart; ws.qos = qos; ws.mgr = mgr; ws.park = qos == WQ_NO_REQUEST;
		error = thread_create(td, NULL, wq_initthr, &ws);
		if (error != 0) {
			struct munmap_args ua = { .addr = (void *)base, .len = size };

			(void)sys_munmap(td, &ua);
		}
	}
	mtx_lock(&wq_mtx);
	if (error != 0) {
		printf("darwinator: %s[%d]: cannot make a thread of the workqueue pool (%d)\n", td->td_proc->p_comm, td->td_proc->p_pid, error);
		t->used = 0;
		t->parked = 0;
		w->nthreads--;
	}
	return (error);
}

static struct wqthr *
wq_self(struct wqp *w, struct thread *td)
{
	int i;

	for (i = 0; i < WQ_MAX_THREADS; i++)
		if (w->thr[i].used && w->thr[i].tid == td->td_tid)
			return (&w->thr[i]);
	return (NULL);
}

static bool
wl_busy(struct wqp *w, int64_t id)
{
	int i;

	for (i = 0; i < WQ_NREQ; i++)
		if (w->wl[i].id == id && w->wl[i].tid != 0)
			return (true);
	return (false);
}

static bool
wl_claim(struct wqp *w, int64_t id, lwpid_t tid)
{
	int i, freei = -1;

	for (i = 0; i < WQ_NREQ; i++) {
		if (w->wl[i].id == id) { if (w->wl[i].tid != 0) return (false); w->wl[i].tid = tid; return (true); }
		if (w->wl[i].tid == 0 && freei < 0) freei = i;		/* a slot that nobody works for is free (wl_release keeps the id: with only id == 0 counted, a program that had made WQ_NREQ workloops could have no thread for a new one, and CoreImage makes many) */
	}
	if (freei < 0)
		return (false);
	w->wl[freei].id = id; w->wl[freei].tid = tid;
	return (true);
}

static void
wl_release(struct wqp *w, int64_t id)
{
	int i;

	for (i = 0; i < WQ_NREQ; i++)
		if (w->wl[i].id == id)
			w->wl[i].tid = 0;
}

/* takes one request for a thread (the lock is held): the overcommit ones first, then by QoS from the highest, as XNU serves them; the QoS, or -1 when there is none */
/* kind: 0 a plain request, 1 overcommit, 2 cooperative */
static int
wq_take(struct wqp *w, int *kind)
{
	int q;

	for (q = 7; q >= 0; q--)
		if (w->want_oc_q[q] > 0) { w->want_oc_q[q]--; w->want_oc--; *kind = 1; return (q); }
	for (q = 7; q >= 0; q--)
		if (w->want_q[q] > 0) { w->want_q[q]--; w->want--; *kind = 0; return (q); }
	for (q = 7; q >= 0; q--)
		if (w->want_co_q[q] > 0) { w->want_co_q[q]--; w->want_co--; *kind = 2; return (q); }
	w->want = w->want_oc = w->want_co = 0;
	return (-1);
}
static uint32_t wq_kind_flags(int kind) { return (kind == 1 ? WQ_FLAG_THREAD_OVERCOMMIT : kind == 2 ? WQ_FLAG_THREAD_COOPERATIVE : 0); }
static const char *wq_kind_name(int kind) { return (kind == 1 ? " overcommit" : kind == 2 ? " cooperative" : ""); }

/* gives a request back (a thread could not be made for it) */
static void
wq_untake(struct wqp *w, int q, int kind)
{
	if (kind == 1) { w->want_oc_q[q]++; w->want_oc++; } else if (kind == 2) { w->want_co_q[q]++; w->want_co++; } else { w->want_q[q]++; w->want++; }
}

/* the thread of the pool that comes back: it parks until there is work, and then starts again at the entry (the lock is not held) */
/* A thread of the pool leaves the park with work: when no other thread of the pool is parked any more, a new one is made, so that there is always one that
 * looks at the kqueues.  XNU asks for a thread when an event comes (kqworkq_request_thread); here the events are found by the parked threads that poll,
 * so with every thread of the pool busy (bound to a workloop and blocked in user space, as coreservicesd's reader of a notify pipe and its waiter on a
 * condition) the messages of its clients came and nobody took them: coreservicesd stopped answering, and every program that asked it hung. */
static int darwin_wq_spare = 1;
SYSCTL_INT(_kern_darwinator, OID_AUTO, wq_spare, CTLFLAG_RW, &darwin_wq_spare, 0, "keep one parked thread in every workqueue pool (0: only for tests)");

/* tests/c/wqreq.c: how long (microseconds) a thread of the pool waits between taking a request and reading the state of its queue, with the lock off.  The window is a few hundred
 * nanoseconds; the test widens it, so that libdispatch's update of the request comes inside it on every round. */
static int darwin_wq_judge_delay;
SYSCTL_INT(_kern_darwinator, OID_AUTO, wq_judge_delay_us, CTLFLAG_RW, &darwin_wq_judge_delay, 0, "wait this long (us) before a pool thread reads the state of a requested queue (0: only tests set it)");

static void
wq_keep_spare(struct thread *td, struct wqp *w, struct wqthr *self)
{
	int i, parked = 0;

	if (!darwin_wq_spare)
		return;
	mtx_lock(&wq_mtx);
	for (i = 0; i < WQ_MAX_THREADS; i++)
		if (&w->thr[i] != self && w->thr[i].used && w->thr[i].parked)
			parked++;
	if (parked == 0 && w->nthreads < WQ_MAX_THREADS && w->wqstart != 0) {
		int error = wq_spawn(td, w, WQ_NO_REQUEST, false);

		if (darwin_wq_trace)
			printf("darwinator: %s[%d]: no parked thread left: a spare one (error %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, error);
	}
	mtx_unlock(&wq_mtx);
}

static int
wq_park_loop(struct thread *td, struct wqp *w, struct wqthr *t, uint64_t item, int nevents, bool kevent_return)
{
	uint64_t kevent_list, data_buf, davail, top;
	int64_t ids[WQ_NREQ], first_kq;
	int count, error, n, k, quiet = 0;
	uint32_t kqcursor = 0;
	uint64_t wqstart;
	const uint32_t base_flags = WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_PRIO_QOS | WQ_FLAG_THREAD_REUSE | WQ_FLAG_THREAD_TSD_BASE_SET | WQ_FLAG_THREAD_KEVENT | 5;

	kevent_list = t->self - (uint64_t)WQ_KEVENT_LIST_LEN * WQ_KEVENT_SIZE;
	data_buf = kevent_list - 16 - WQ_KEVENT_DATA_SIZE;		/* 8 bytes before the kevent list: the id of the workloop */
	wqstart = w->wqstart;
	/* the changes that the thread brings go to the kqueue that it worked for (its workloop, or the one of the workqueue) */
	first_kq = t->bound != 0 ? t->bound : -1;
	if (kevent_return) {
		davail = WQ_KEVENT_DATA_SIZE; count = 0;
		error = darwin_wq_kevent(td, first_kq, item, nevents, kevent_list, 0, data_buf, &davail, &count);
		if (darwin_debug >= 2)
			printf("darwinator: %s[%d]: the changes of the thread (%d) for the kqueue %ld: error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, nevents, (long)first_kq, error);
		/* A change of a workloop's thread that fails comes back to the SAME thread, which stays bound to the workloop (XNU: workq_handle_stack_events starts it again with the error events
		 * instead of parking it).  libdispatch needs this for the thread request that it takes back with its last drain (EV_DELETE in the deferred list): ESTALE says that the queue has work
		 * again, and the thread drains it.  The error was dropped, and the thread parked with libdispatch believing the request gone.  Errors of the other filters are left out as before. */
		if (error == 0 && count > 0 && t->bound != 0) {
			uint8_t errs[WQ_KEVENT_LIST_LEN * WQ_KEVENT_SIZE];
			int j, m = 0;

			for (j = 0; j < MIN(count, WQ_KEVENT_LIST_LEN); j++) {
				uint8_t *e = errs + m * WQ_KEVENT_SIZE;
				int16_t filter;
				uint16_t fl;

				if (copyin((void *)(uintptr_t)(item + (uint64_t)j * WQ_KEVENT_SIZE), e, WQ_KEVENT_SIZE) != 0)
					break;
				memcpy(&filter, e + 8, 2); memcpy(&fl, e + 10, 2);
				if (filter == -17 && (fl & 0x4000 /* EV_ERROR */) != 0)
					m++;
			}
			if (m > 0 && copyout(errs, (void *)(uintptr_t)kevent_list, (size_t)m * WQ_KEVENT_SIZE) == 0) {
				uint64_t kqid = (uint64_t)t->bound;

				(void)copyout(&kqid, (void *)(uintptr_t)(kevent_list - 8), sizeof(kqid));
				darwin_trlog(td, 'R', t->bound, 0, 0, (uint64_t)m);
				wq_set_regs(td, t, wqstart, kevent_list, base_flags | WQ_FLAG_THREAD_WORKLOOP, (uint32_t)m, data_buf & ~0xfULL);
				return (EJUSTRETURN);
			}
		}
		if (darwin_debug >= 2 && error != 0 && nevents > 0) {
			uint8_t c[72];

			if (copyin((void *)item, c, sizeof(c)) == 0) {
				uint64_t id; int16_t fl; uint16_t fg; uint32_t ff;

				memcpy(&id, c, 8); memcpy(&fl, c + 8, 2); memcpy(&fg, c + 10, 2); memcpy(&ff, c + 24, 4);
				printf("darwinator: %s[%d]: the failed change: ident %#lx filter %d flags %#x fflags %#x\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)id, fl, fg, ff);
			}
		}
	}
	if (t->bound != 0) {
		mtx_lock(&wq_mtx);
		wl_release(w, t->bound);
		mtx_unlock(&wq_mtx);
		t->bound = 0;
	}
	mtx_lock(&wq_mtx);
	if (t->ismgr) { t->ismgr = 0; w->mgr = 0; }
	mtx_unlock(&wq_mtx);
	t->parked = 1;
	for (;;) {
		/* a suspended task takes no work and gets no threads (XNU workq_proc_suspended): the events stay for later */
		if (darwin_task_suspend_count(td->td_proc) > 0)
			goto idle;
		/* work that was asked for */
		mtx_lock(&wq_mtx);
		if (w->want > 0 || w->want_oc > 0 || w->want_co > 0) {
			int kind = 0;
			int qos = wq_take(w, &kind);

			if (qos < 0) { mtx_unlock(&wq_mtx); goto nowant; }
			if (darwin_wq_trace)
				printf("darwinator: %s[%d] tid %d: takes a request: qos %d%s (left %d / %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, qos, wq_kind_name(kind), w->want, w->want_oc);
			t->parked = 0;
			mtx_unlock(&wq_mtx);
			wq_set_regs(td, t, wqstart, 0, (base_flags & ~WQ_FLAG_THREAD_KEVENT & ~0xfu) | wq_kind_flags(kind) | (uint32_t)qos, 0, (t->self - 64) & ~0xfULL);
			wq_keep_spare(td, w, t);
			return (EJUSTRETURN);
		}
		mtx_unlock(&wq_mtx);
nowant:
		mtx_lock(&wq_mtx);
		/* a thread request of a workloop that nobody serves */
		for (k = 0; k < WQ_NREQ; k++) {	/* every slot: darwin_wq_request fills any of the WQ_NREQ (a request beyond the 16th was never served: the icon agent hung with ~50 waiting) */
			if (darwin_wl_stale_check && w->req[k].id != 0 && w->req[k].eaddr != 0 && w->req[k].emask != 0) {		/* the queue was taken (or emptied) since the request: the state is not the one that the request was made for (libdispatch aborts: "Invalid wlh state") */
				uint64_t qs = 0;
				uint64_t ea = w->req[k].eaddr, em = w->req[k].emask, ev = w->req[k].evalue, gen = w->req[k].gen;
				int64_t rid0 = w->req[k].id;

				mtx_unlock(&wq_mtx);
				if (darwin_wq_judge_delay > 0)
					DELAY(darwin_wq_judge_delay);
				if (copyin((void *)(uintptr_t)ea, &qs, 8) == 0 && (qs & 0xfffffffcULL) != 0 && (qs & 1) != 0) {
					/* the queue is owned by a thread that does a dispatch_sync on it (the owner is in the lock bits of dq_state: NOTE_WL_DISCOVER_OWNER makes XNU read it): as XNU does, the request is not served while somebody owns the workloop;
					 * it stays, and the thread that looks again (the pool polls) takes it when the owner has gone (libdispatch aborts when it gets the queue locked by another thread and not enqueued any more) */
					mtx_lock(&wq_mtx);
					continue;
				}
				if (qs != 0 && (qs & em & ~0x700000000ULL) != (ev & em & ~0x700000000ULL)) {
					if (darwin_debug >= 2)
						printf("darwinator: %s[%d]: the request of the workloop %#lx is stale (state %#lx mask %#lx want %#lx)\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)rid0, (u_long)qs, (u_long)em, (u_long)ev);
					mtx_lock(&wq_mtx);
					/* The request is dropped only if it is still the one that was judged: the lock was off for the read of the queue state, and libdispatch may have changed the request in that time (a
					 * second NOTE_WL_THREAD_REQUEST for the same workloop updates mask and value to the new state).  Dropping on the old mask and value threw away the new request, whose state matched:
					 * the workloop never got its thread, and the first message of an XPC connection (the connection's queue is such a workloop) was never sent: Apple's mdfind lost 6 of 100 connections to a
					 * 30-line echo server.  A request that changed is looked at again from its new values. */
					if (w->req[k].id == rid0 && w->req[k].gen == gen) {
						darwin_trlog(td, 'X', rid0, qs, em, ev);
						w->req[k].id = 0;
					} else
						k--;
					continue;
				}
				mtx_lock(&wq_mtx);
				if (w->req[k].id != rid0 || w->req[k].gen != gen) {	/* changed while the lock was off (see above): judge the new version */
					k--;
					continue;
				}
			}
			if (w->req[k].id != 0 && !wl_busy(w, w->req[k].id) && wl_claim(w, w->req[k].id, td->td_tid)) {
				int64_t rid = w->req[k].id;
				uint64_t udata = w->req[k].udata, kqid = (uint64_t)rid;
				uint32_t rqos = w->req[k].qos;
				uint8_t ev[WQ_KEVENT_SIZE];

				w->req[k].id = 0;
				t->parked = 0;
				darwin_trlog(td, 'S', rid, 0, w->req[k].emask, w->req[k].evalue);
				if (darwin_debug >= 2) {
					uint64_t qs2 = 0;

					if (w->req[k].eaddr != 0) (void)copyin((void *)(uintptr_t)w->req[k].eaddr, &qs2, 8);
					printf("darwinator: serving workloop %#lx: state now %#lx (mask %#lx want %#lx)\n", (u_long)rid, (u_long)qs2, (u_long)w->req[k].emask, (u_long)w->req[k].evalue);
				}
				if (darwin_debug >= 2)
					printf("darwinator: %s[%d]: a thread serves the request of the workloop %#lx\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)rid);
				{
					uint64_t qn = 0;
					struct wqdl *r;

					if (w->req[k].eaddr != 0) (void)copyin((void *)(uintptr_t)w->req[k].eaddr, &qn, 8);
					r = &wq_dl[wq_dl_n++ % 32]; r->tid = td->td_tid; r->id = rid; r->qs = qn; r->em = w->req[k].emask; r->ev = w->req[k].evalue; r->ea = w->req[k].eaddr; r->ticks = ticks;
				}
				mtx_unlock(&wq_mtx);
				memset(ev, 0, sizeof(ev));
				memcpy(ev, &kqid, 8);					/* ident: the workloop */
				{ int16_t flt = -17; uint16_t fl = 0x0005; memcpy(ev + 8, &flt, 2); memcpy(ev + 10, &fl, 2); }
				memcpy(ev + 12, &rqos, 4);
				memcpy(ev + 16, &udata, 8);
				{ uint32_t ff = 0x1; memcpy(ev + 24, &ff, 4); }			/* NOTE_WL_THREAD_REQUEST */
				(void)copyout(ev, (void *)kevent_list, sizeof(ev));
				(void)copyout(&kqid, (void *)(kevent_list - 8), sizeof(kqid));
				davail = WQ_KEVENT_DATA_SIZE; count = 0;
				error = darwin_wq_kevent(td, rid, 0, 0, kevent_list + WQ_KEVENT_SIZE, WQ_KEVENT_LIST_LEN - 1, data_buf, &davail, &count);
				t->bound = rid;
				top = (data_buf + davail) & ~0xfULL;
				wq_set_regs(td, t, wqstart, kevent_list, base_flags | WQ_FLAG_THREAD_WORKLOOP, (uint32_t)(count + 1), top);
				wq_keep_spare(td, w, t);
			return (EJUSTRETURN);
			}
		}
		mtx_unlock(&wq_mtx);
		/* events of the workloops: the thread works for the first that has some (and nobody else works for) */
		n = darwin_wq_kq_ids(td, ids, WQ_NREQ, &kqcursor, (quiet % 32) == 31);	/* the ones with an event pending; every 32nd look at all of them (a pending count that is read without the lock is a hint) */
		for (k = 0; k < n; k++) {
			bool got;

			mtx_lock(&wq_mtx);
			got = !wl_busy(w, ids[k]) && wl_claim(w, ids[k], td->td_tid);
			mtx_unlock(&wq_mtx);
			if (!got)
				continue;
			davail = WQ_KEVENT_DATA_SIZE; count = 0;
			error = darwin_wq_kevent(td, ids[k], 0, 0, kevent_list, WQ_KEVENT_LIST_LEN, data_buf, &davail, &count);
			if (error == 0 && count > 0) {
				uint64_t kqid = (uint64_t)ids[k];
				t->parked = 0;
				darwin_trlog(td, 'E', ids[k], 0, 0, (uint64_t)count);

				if (darwin_debug >= 2)
					printf("darwinator: %s[%d]: a thread serves %d event(s) of the workloop %#lx (no thread request)\n", td->td_proc->p_comm, td->td_proc->p_pid, count, (u_long)kqid);
				(void)copyout(&kqid, (void *)(kevent_list - 8), sizeof(kqid));
				t->bound = ids[k];
				top = (data_buf + davail) & ~0xfULL;
				wq_set_regs(td, t, wqstart, kevent_list, base_flags | WQ_FLAG_THREAD_WORKLOOP, (uint32_t)count, top);
				wq_keep_spare(td, w, t);
			return (EJUSTRETURN);
			}
			mtx_lock(&wq_mtx);
			wl_release(w, ids[k]);
			mtx_unlock(&wq_mtx);
		}
		/* events of the kqueue of the workqueue (not while the event manager is out: its events are for it, and a second manager would fail on its lock) */
		bool claimed;

		davail = WQ_KEVENT_DATA_SIZE; count = 0;
		mtx_lock(&wq_mtx);
		n = w->mgr;
		if (n == 0)
			w->mgr = 1;			/* claimed before the look: two threads that look at once would both find events and both become the manager (libdispatch: "Locking the manager should not fail") */
		mtx_unlock(&wq_mtx);
		claimed = n == 0;
		if (!claimed && darwin_debug >= 1 && (quiet % 500) == 499) {		/* the event manager has been out for long: who is it? */
			int q;

			mtx_lock(&wq_mtx);
			for (q = 0; q < WQ_MAX_THREADS; q++)
				if (w->thr[q].used && w->thr[q].ismgr)
					printf("darwinator: %s[%d]: the event manager is thread %d (tid %d), out for a long time (wait: %s)\n", td->td_proc->p_comm, td->td_proc->p_pid, q, w->thr[q].td != NULL ? (int)w->thr[q].td->td_tid : -1, w->thr[q].td != NULL && w->thr[q].td->td_wmesg != NULL ? w->thr[q].td->td_wmesg : "-");
			mtx_unlock(&wq_mtx);
		}
		error = claimed ? darwin_wq_kevent(td, -1, 0, 0, kevent_list, WQ_KEVENT_LIST_LEN, data_buf, &davail, &count) : 0;
		if (claimed && !(error == 0 && count > 0)) {		/* nothing: the claim goes back */
			mtx_lock(&wq_mtx);
			w->mgr = 0;
			mtx_unlock(&wq_mtx);
			claimed = false;
		}
		if (error == 0 && count > 0) {
			t->parked = 0;
			if (darwin_debug >= 2) {
				int16_t f0 = 0;

				(void)copyin((void *)(kevent_list + 8), &f0, sizeof(f0));
				printf("darwinator: %s[%d]: %d event(s) of the workqueue kqueue to a thread of the pool (first: filter %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, count, f0);
			}
			top = (data_buf + davail) & ~0xfULL;
			{
				/* the events of the workqueue's own kqueue are the event manager's (the timers of libdispatch, its manager queue), except a batch of Mach messages only: those
				 * are for an ordinary thread, which runs the queue that they wake (the manager thread only drains the manager queue, so a message for an XPC listener stayed unread) */
				bool only_mach = true;
				int j;

				for (j = 0; j < (int)count; j++) {
					int16_t fj = 0;

					if (copyin((void *)(kevent_list + (uint64_t)j * WQ_KEVENT_SIZE + 8), &fj, sizeof(fj)) != 0 || fj != -8)
						only_mach = false;
				}
				mtx_lock(&wq_mtx);
				if (!only_mach) { t->ismgr = 1; w->mgr = 1; }		/* the claim becomes the manager */
				else if (claimed) w->mgr = 0;				/* only Mach messages: an ordinary thread, the claim goes back */
				mtx_unlock(&wq_mtx);
				wq_set_regs(td, t, wqstart, kevent_list, base_flags | (only_mach ? 0 : WQ_FLAG_THREAD_EVENT_MANAGER), (uint32_t)count, top);
			}
			wq_keep_spare(td, w, t);
			return (EJUSTRETURN);
		}
		/* a thread beyond the first two that was idle for long sleeps for long (a request for threads wakes it): the first two look at the kqueues.  A thread does not end here: libpthread keeps
		 * every thread in its list, and the memory of one that ended is gone, so the next new thread would write there */
idle:
		quiet++;
		error = tsleep(t, PCATCH, "wqpark", (t - w->thr) >= 2 ? hz : WQ_POLL * (1 + MIN(quiet / 100, 9)));	/* the poll backs off while nothing comes (up to 20 ms): launchservicesd has 16 workloops and two threads that looked at all of them 500 times a second used 1.5 CPUs */
		if (error == EINTR || error == ERESTART) {
			/* A parked thread never goes back to user space for a signal or a stop: libpthread takes a return from workq_kernreturn as a fault (ud2 in start_wqthread, "died of signal 4":
			 * the Dock at some boots).  It goes on parking; only the end of the process takes it out.  The end of the process includes a SIGKILL that is pending for it: kill(2) does not
			 * set P_WKILLED (only killproc() does), the signal ends the process when a thread that it picked returns to user space, and FreeBSD picks the oldest thread that is left,
			 * which is a parked thread of the pool once the main thread has gone (dispatch_main).  Without this the thread went round the loop with tsleep giving ERESTART at once
			 * (the signal stays pending), at 50 to 100 % CPU, and the process could never be killed: every killed Mach daemon of the session ended so (load 45, 6 FPS).  XNU (workq_unpark_continue, Apple open source) ends a parked thread whose wait is interrupted (THREAD_INTERRUPTED: UT_WORKQ_DYING, workq_unpark_for_death_and_unlock) and
			 * never lets it return to user space; here only the end of the process takes a thread out. */
			bool leaving;

			leaving = curproc_sigkilled();
			PROC_LOCK(td->td_proc);
			leaving = leaving || (td->td_proc->p_flag & (P_WEXIT | P_SINGLE_EXIT | P_WKILLED)) != 0;
			/* a stop (single threading for exec or fork, SIGSTOP, a debugger): suspend here, as at the user boundary.  thread_suspend_check wants the process lock
			 * (without it the kernel panicked: page fault in __mtx_unlock_sleep) */
			if (!leaving)
				(void)thread_suspend_check(0);
			PROC_UNLOCK(td->td_proc);
			if (leaving)
				break;
			continue;
		}
		if (error != 0 && error != EWOULDBLOCK)
			break;
	}
	return (error == ERESTART ? EINTR : error);
}

/* The signals are blocked while a thread is parked (the kernel gives a signal of the process to another thread), and the thread's mask comes back when it leaves with work to do. */
static int
wq_park(struct thread *td, struct wqp *w, struct wqthr *t, uint64_t item, int nevents, bool kevent_return)
{
	sigset_t all, old;
	int error;

	SIGFILLSET(all);
	SIG_CANTMASK(all);
	(void)kern_sigprocmask(td, SIG_SETMASK, &all, &old, 0);
	error = wq_park_loop(td, w, t, item, nevents, kevent_return);
	(void)kern_sigprocmask(td, SIG_SETMASK, &old, NULL, 0);
	return (error);
}

/* the first run of a thread made without a request: it parks, and reaches user space when there is something for it (or never, when the process ends) */
static void
wq_parked_start(void *arg, struct trapframe *frame)
{
	struct thread *td = curthread;
	struct wqthr *t = arg;
	bool dying;

	do {
		if (wq_park(td, t->w, t, 0, 0, false) == EJUSTRETURN)
			break;
		PROC_LOCK(td->td_proc);
		dying = (td->td_proc->p_flag & (P_WEXIT | P_SINGLE_EXIT | P_WKILLED)) != 0;
		PROC_UNLOCK(td->td_proc);
	} while (!dying && !curproc_sigkilled());
	fork_return(td, frame);
}

int
darwin_workq_open(struct thread *td, struct darwin_args *uap __unused)
{
	td->td_retval[0] = 0;
	return (0);
}

int
darwin_workq_kernreturn(struct thread *td, struct darwin_args *uap)
{
	struct wqp *w;
	uint64_t wqstart, pthsize;
	int options = (int)uap->a[0], arg2 = (int)uap->a[2], error = 0;
	uint32_t arg3 = (uint32_t)uap->a[3];

	td->td_retval[0] = 0;
	if (darwin_debug >= 2)
		printf("darwinator: %s[%d]: workq_kernreturn(options %#x, item %#lx, arg2 %d, arg3 %#x)\n", td->td_proc->p_comm, td->td_proc->p_pid, options, (u_long)uap->a[1], arg2, arg3);
	if (!darwin_pth_info(td->td_proc, &wqstart, &pthsize))
		return (EINVAL);
	switch (options) {
	case WQOPS_QUEUE_NEWSPISUPP:
	case WQOPS_SET_EVENT_MANAGER_PRIORITY:
	case WQOPS_SETUP_DISPATCH:
		return (0);
	case WQOPS_SHOULD_NARROW:
		td->td_retval[0] = 0;
		return (0);
	case WQOPS_QUEUE_REQTHREADS:
	case WQOPS_QUEUE_REQTHREADS2: {
		/* XNU's workq_kernreturn: REQTHREADS2 is the request of the cooperative pool (libpthread's _pthread_workqueue_add_cooperativethreads, 26.7.2: __workq_kernreturn(0x30, NULL, count, priority)),
		 * with the same arguments as REQTHREADS: the count in arg2, the priority in arg3 (it was read from the item, NULL: priority 0) */
		int n = arg2 > 0 ? arg2 : 0;
		bool coop = options == WQOPS_QUEUE_REQTHREADS2;
		uint32_t pri = arg3;
		int qos = qos_of_priority(pri);

		if ((pri & PTHREAD_PRIORITY_EVENT_MANAGER) != 0) {	/* libdispatch asks for its event manager: one thread that comes out as such */
			mtx_lock(&wq_mtx);
			w = wq_get(td->td_proc, true);
			if (w == NULL) { mtx_unlock(&wq_mtx); return (EAGAIN); }
			w->wqstart = wqstart; w->pthsize = pthsize;
			if (w->mgr != 0) { mtx_unlock(&wq_mtx); return (0); }
			if (darwin_debug >= 2)
				printf("darwinator: %s[%d]: the event manager thread is asked for\n", td->td_proc->p_comm, td->td_proc->p_pid);
			error = wq_spawn(td, w, qos, true);
			mtx_unlock(&wq_mtx);
			return (error == EAGAIN ? 0 : error);
		}

		mtx_lock(&wq_mtx);
		w = wq_get(td->td_proc, true);
		if (w == NULL) { mtx_unlock(&wq_mtx); return (EAGAIN); }
		w->wqstart = wqstart; w->pthsize = pthsize;
		if (qos < 0 || qos > 7)
			qos = 4;
		if (darwin_wq_trace)
			printf("darwinator: %s[%d] tid %d: asks for %d thread(s): priority %#x qos %d%s (wanted %d / %d, threads %d)\n", td->td_proc->p_comm, td->td_proc->p_pid, td->td_tid, n, pri, qos, coop ? " cooperative" : (pri & 0x80000000u) ? " overcommit" : "", w->want, w->want_oc, w->nthreads);
		if ((pri & 0x003fff00) == 0 && (pri & PTHREAD_PRIORITY_EVENT_MANAGER) == 0) {	/* no QoS: XNU's workq_reqthreads answers EINVAL (a thread of a QoS made up here would be counted by a root queue that did not ask) */
			mtx_unlock(&wq_mtx);
			return (EINVAL);
		}
		if (coop) {
			n = MIN(n, WQ_MAX_THREADS - w->want_co_q[qos]);
			w->want_co_q[qos] += n; w->want_co += n;
		} else if ((pri & 0x80000000u) != 0) {			/* _PTHREAD_PRIORITY_OVERCOMMIT_FLAG */
			n = MIN(n, WQ_MAX_THREADS - w->want_oc_q[qos]);
			w->want_oc_q[qos] += n; w->want_oc += n; w->wantqos_oc = qos;
		} else {
			n = MIN(n, WQ_MAX_THREADS - w->want_q[qos]);
			w->want_q[qos] += n; w->want += n; w->wantqos = qos;
		}
		{
			int i, idle = 0, woken = 0;

			for (i = 0; i < WQ_MAX_THREADS; i++)		/* wake the parked threads first: they take the work (as many as the requests: waking all of them at every request kept 33 threads of launchservicesd at 4 CPUs) */
				if (w->thr[i].used && w->thr[i].td != NULL && w->thr[i].parked) {
					if (woken < MAX((int)n, 1)) { wakeup(&w->thr[i]); woken++; }
					idle++;
				}
			/* a new thread only for the requests that no parked thread takes (idle counted every thread of the pool: each request made a new thread until the pool was full) */
			while ((w->want > 0 || w->want_oc > 0 || w->want_co > 0) && w->nthreads < WQ_MAX_THREADS && w->want + w->want_oc + w->want_co > idle) {
				int kind = 0;
				int tq = wq_take(w, &kind);		/* the new thread starts with this request */

				if (tq < 0)
					break;
				error = wq_spawn(td, w, tq | (kind == 1 ? 0x100 : kind == 2 ? 0x200 : 0), false);
				if (darwin_wq_trace)
					printf("darwinator: %s[%d]: a new thread for a request: qos %d%s: error %d\n", td->td_proc->p_comm, td->td_proc->p_pid, tq, wq_kind_name(kind), error);
				if (error != 0) { wq_untake(w, tq, kind); break; }
			}
			{	/* the new threads go to their requests at once: one stays parked for the events that come next (wq_keep_spare) */
				int parked = 0;

				for (i = 0; i < WQ_MAX_THREADS; i++)
					if (w->thr[i].used && w->thr[i].parked) parked++;
				if (darwin_wq_spare && parked == 0 && w->nthreads < WQ_MAX_THREADS && w->nthreads > 0)
					(void)wq_spawn(td, w, WQ_NO_REQUEST, false);
			}
		}
		mtx_unlock(&wq_mtx);
		return (error == EAGAIN ? 0 : error);
	}
	case WQOPS_THREAD_RETURN:
	case WQOPS_THREAD_KEVENT_RETURN:
	case WQOPS_THREAD_WORKLOOP_RETURN: {
		struct wqthr *t;

		mtx_lock(&wq_mtx);
		w = wq_get(td->td_proc, false);
		t = w != NULL ? wq_self(w, td) : NULL;
		mtx_unlock(&wq_mtx);
		if (t == NULL)
			return (EINVAL);
		return (wq_park(td, w, t, uap->a[1], arg2, options != WQOPS_THREAD_RETURN));
	}
	default:
		return (EINVAL);
	}
}


/*
 * EVFILT_WORKLOOP with NOTE_WL_THREAD_REQUEST: libdispatch asks the kernel for a thread to run the serial queue that is a workloop (the change is made in kevent_id; with EV_DELETE the request is
 * taken back).  The request stays until a thread of the pool takes it: it is then handed out as the first event of the list (the same change, as XNU does), with the other events of the
 * workloop after it.  The check of the queue state (ext[0..2]) that XNU makes is not made: a thread may come for a queue that has no more work, which dispatch accepts.
 */
void
darwin_wq_request(struct thread *td, int64_t id, uint64_t udata, uint32_t qos, bool add, uint64_t eaddr, uint64_t emask, uint64_t evalue)
{
	struct wqp *w;
	uint64_t wqstart, pthsize;
	int i, freei = -1, parked = 0;

	if (darwin_debug >= 2)
		printf("darwinator: %s[%d]: thread request for the workloop %#lx: %s\n", td->td_proc->p_comm, td->td_proc->p_pid, (u_long)id, add ? "add" : "delete");
	if (!darwin_pth_info(td->td_proc, &wqstart, &pthsize)) {
		printf("darwinator: %s[%d]: thread request of a workloop but no pthread workqueue information (the request is lost)\n", td->td_proc->p_comm, td->td_proc->p_pid);
		return;
	}
	mtx_lock(&wq_mtx);
	w = wq_get(td->td_proc, true);
	if (w == NULL) { mtx_unlock(&wq_mtx); return; }
	w->wqstart = wqstart; w->pthsize = pthsize;
	for (i = 0; i < WQ_NREQ; i++) {
		if (w->req[i].id == id) {
			if (add) { w->req[i].udata = udata; w->req[i].qos = qos; w->req[i].eaddr = eaddr; w->req[i].emask = emask; w->req[i].evalue = evalue; w->req[i].gen = ++w->reqgen; } else w->req[i].id = 0;
			freei = -2;
			break;
		}
		if (w->req[i].id == 0 && freei == -1) freei = i;
	}
	if (add && freei >= 0) { w->req[freei].id = id; w->req[freei].udata = udata; w->req[freei].qos = qos; w->req[freei].eaddr = eaddr; w->req[freei].emask = emask; w->req[freei].evalue = evalue; w->req[freei].gen = ++w->reqgen; }
	if (add) {
		for (i = 0; i < WQ_MAX_THREADS; i++)
			if (w->thr[i].used && w->thr[i].td != NULL) {
				wakeup(&w->thr[i]);
				if (w->thr[i].parked) parked++;
			}
		if (parked == 0 && w->nthreads < WQ_MAX_THREADS)
			(void)wq_spawn(td, w, WQ_NO_REQUEST, false);
	}
	mtx_unlock(&wq_mtx);
}

/* a change in the kqueue of the workqueue: make sure that one thread of the pool looks at it (the events of the sources of libdispatch are handed out only to a thread of the pool) */
void
darwin_wq_note(struct thread *td)
{
	struct wqp *w;
	uint64_t wqstart, pthsize;

	if (!darwin_pth_info(td->td_proc, &wqstart, &pthsize)) {
		printf("darwinator: %s[%d]: sources of the workqueue but no pthread workqueue information: no thread of the pool will look at them\n", td->td_proc->p_comm, td->td_proc->p_pid);
		return;
	}
	mtx_lock(&wq_mtx);
	w = wq_get(td->td_proc, true);
	if (w != NULL && w->nthreads == 0) {
		w->wqstart = wqstart; w->pthsize = pthsize;
		(void)wq_spawn(td, w, WQ_NO_REQUEST, false);
	} else if (w != NULL) {
		int i;

		for (i = 0; i < 2; i++)			/* only the first two threads look at the kqueues (the others sleep): a program that adds sources all the time woke all of them (33 in launchservicesd) and used 4 CPUs */
			if (w->thr[i].used && w->thr[i].td != NULL)
				wakeup(&w->thr[i]);
	}
	mtx_unlock(&wq_mtx);
}
