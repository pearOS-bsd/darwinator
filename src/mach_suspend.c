/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Suspension of threads and tasks, and the registers of other threads, as XNU (xnu-12377.121.6 osfmk/kern/thread_act.c,
 * task.c): counted thread and task holds; a held thread stops before its next instruction in user space; the call that
 * suspends it returns when it does not run user code any more; thread_get_state and thread_set_state hold a running
 * thread for the time of the copy.  Java, .NET, JavaScriptCore and Boehm stop the world with these calls: an answer
 * "success" for a thread that keeps running corrupts their heaps.
 *
 * A held thread gets an AST (TDA_MOD1): on the way back to user space it sleeps in the handler.  Its user registers are
 * then in td_frame, as are those of any thread that does not run (the entry from user space puts them there).
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/eventhandler.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <sys/reg.h>
#include <sys/queue.h>
#include <sys/sched.h>
#include <sys/signalvar.h>
#include <sys/sleepqueue.h>
#include <sys/smp.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>

#include <machine/cpu.h>
#include <machine/frame.h>
#include <machine/pcb.h>
#include <machine/psl.h>
#include <machine/reg.h>
#include <machine/smp.h>

#include "mach_suspend.h"

#define	KR_SUCCESS		0
#define	KR_INVALID_ARGUMENT	4
#define	KR_FAILURE		5
#define	KR_TERMINATED		37

#define	THREAD_STATE64		4		/* x86_THREAD_STATE64 */
#define	FLOAT_STATE64		5
#define	THREAD_STATE		7		/* the unified form: flavor, count, state */
#define	THREAD_STATE64_COUNT	42
#define	FLOAT_STATE64_COUNT	131

static MALLOC_DEFINE(M_DSUSP, "darwinsusp", "darwinator thread suspension");

struct dthr {
	LIST_ENTRY(dthr) link;
	struct thread	*td;
	lwpid_t		 tid;
	int		 stops;			/* XNU user_stop_count */
	int		 holds;			/* a get_state / set_state in progress */
	bool		 parked;
#if defined(__amd64__)
	bool		 have_regs, have_fp;	/* a state set while the thread was in the kernel: applied on its way out */
	struct reg	 regs;
	struct fpreg	 fp;
#endif
};
struct dholder {
	LIST_ENTRY(dholder) link;
	pid_t		 pid;			/* a process that holds a legacy (task_suspend) hold of the task */
};
struct dtask {
	LIST_ENTRY(dtask) link;
	struct proc	*p;
	pid_t		 pid;
	int		 stops, legacy;		/* XNU user_stop_count, legacy_stop_count */
	LIST_HEAD(, dholder) holders;
};

static struct mtx ds_mtx;
static LIST_HEAD(, dthr) ds_threads = LIST_HEAD_INITIALIZER(ds_threads);
static LIST_HEAD(, dtask) ds_tasks = LIST_HEAD_INITIALIZER(ds_tasks);
static bool ds_unloading;
static int ds_parked;
static eventhandler_tag ds_exit_tag, ds_dtor_tag;

static struct dthr *
ds_find(const struct thread *td)
{
	struct dthr *r;

	LIST_FOREACH(r, &ds_threads, link)
		if (r->td == td && r->tid == td->td_tid)
			return (r);
	return (NULL);
}

static struct dtask *
ds_task(const struct proc *p)
{
	struct dtask *t;

	LIST_FOREACH(t, &ds_tasks, link)
		if (t->p == p && t->pid == p->p_pid)
			return (t);
	return (NULL);
}

static bool
ds_held(const struct thread *td, const struct dthr *r)
{
	const struct dtask *t;

	if (ds_unloading)
		return (false);
	if (r != NULL && r->stops + r->holds > 0)
		return (true);
	t = ds_task(td->td_proc);
	return (t != NULL && t->stops > 0);
}

/* The record of a thread; nr is a new record made before the lock was taken (freed here when it is not used). */
static struct dthr *
ds_get(struct thread *td, struct dthr **nr)
{
	struct dthr *r = ds_find(td);

	if (r == NULL) {
		r = *nr;
		*nr = NULL;
		r->td = td;
		r->tid = td->td_tid;
		LIST_INSERT_HEAD(&ds_threads, r, link);
	}
	return (r);
}

#if defined(__amd64__)
static void
ds_apply(struct thread *td, struct dthr *r)
{
	struct trapframe *tf = td->td_frame;
	const struct reg *s = &r->regs;

	if (r->have_regs) {
		tf->tf_rax = s->r_rax; tf->tf_rbx = s->r_rbx; tf->tf_rcx = s->r_rcx; tf->tf_rdx = s->r_rdx;
		tf->tf_rdi = s->r_rdi; tf->tf_rsi = s->r_rsi; tf->tf_rbp = s->r_rbp; tf->tf_rsp = s->r_rsp;
		tf->tf_r8 = s->r_r8; tf->tf_r9 = s->r_r9; tf->tf_r10 = s->r_r10; tf->tf_r11 = s->r_r11;
		tf->tf_r12 = s->r_r12; tf->tf_r13 = s->r_r13; tf->tf_r14 = s->r_r14; tf->tf_r15 = s->r_r15;
		tf->tf_rip = s->r_rip;
		tf->tf_rflags = (tf->tf_rflags & ~(register_t)PSL_USERCHANGE) | (s->r_rflags & PSL_USERCHANGE);
		set_pcb_flags(td->td_pcb, PCB_FULL_IRET);	/* every register comes back, rcx and r11 too */
		r->have_regs = false;
	}
	if (r->have_fp) {
		(void)set_fpregs(td, &r->fp);
		r->have_fp = false;
	}
}
#endif

/* The process is going away: its threads must not stay parked. */
static bool
ds_dying(struct thread *td)
{
	struct proc *p = td->td_proc;

	return ((p->p_flag & (P_WKILLED | P_WEXIT)) != 0 || SIGISMEMBER(td->td_siglist, SIGKILL) || SIGISMEMBER(p->p_siglist, SIGKILL));
}

static void
ds_ast(struct thread *td, int asts __unused)
{
	struct proc *p = td->td_proc;
	struct dthr *r, *nr;

	nr = malloc(sizeof(*nr), M_DSUSP, M_WAITOK | M_ZERO);
	mtx_lock(&ds_mtx);
	r = ds_find(td);
	while (ds_held(td, r) && !ds_dying(td)) {
		r = ds_get(td, &nr);
		if (P_SHOULDSTOP(p) || td_ast_pending(td, TDA_SUSPEND)) {	/* exit, fork, exec, job control: theirs comes first, then park again */
			r->parked = false;
			mtx_unlock(&ds_mtx);
			PROC_LOCK(p);
			(void)thread_suspend_check(0);
			PROC_UNLOCK(p);
			mtx_lock(&ds_mtx);
			r = ds_find(td);
			continue;
		}
		if (!r->parked) {
			r->parked = true;
			wakeup(&ds_threads);
		}
		ds_parked++;
		(void)mtx_sleep(r, &ds_mtx, PUSER, "dsusp", hz / 10 + 1);	/* not interruptible by signals, as a suspended thread of XNU; the time limit sees SIGKILL */
		ds_parked--;
		r = ds_find(td);
	}
	if (r != NULL) {
		r->parked = false;
#if defined(__amd64__)
		ds_apply(td, r);
#endif
		if (r->stops == 0 && r->holds == 0) {
			LIST_REMOVE(r, link);
			free(r, M_DSUSP);
		}
	}
	mtx_unlock(&ds_mtx);
	free(nr, M_DSUSP);
}

/* Makes the thread come to the AST; true when it is on a processor now.  ds_mtx is held. */
static bool
ds_poke(struct thread *t2)
{
	int cpu;
	bool running;

	ast_sched(t2, TDA_MOD1);
	if (t2 == curthread)
		return (false);
	thread_lock(t2);
	running = TD_IS_RUNNING(t2);
	cpu = t2->td_oncpu;
	thread_unlock(t2);
	if (running && cpu != NOCPU)
		ipi_cpu(cpu, IPI_AST);
	return (running);
}

static struct thread *
ds_lookup(pid_t pid, lwpid_t tid)
{
	struct thread *t2 = tdfind(tid, pid);		/* returns with the process locked */

	return (t2);
}

/* Waits until the thread does not run user code: parked, or off the processor with the AST on its way. */
static void
ds_wait(pid_t pid, lwpid_t tid)
{
	struct thread *t2;
	struct proc *p;
	struct dthr *r;
	bool stopped;

	if (tid == curthread->td_tid)
		return;
	for (;;) {
		if ((t2 = ds_lookup(pid, tid)) == NULL)
			return;
		p = t2->td_proc;
		mtx_lock(&ds_mtx);
		r = ds_find(t2);
		stopped = (r != NULL && r->parked) || !ds_poke(t2);
		mtx_unlock(&ds_mtx);
		PROC_UNLOCK(p);
		if (stopped)
			return;
		pause("dswait", 1);
	}
}

static void
ds_release(struct thread *t2, struct dthr *r)
{
	wakeup(r);
	if (r->stops == 0 && r->holds == 0 && !r->parked
#if defined(__amd64__)
	    && !r->have_regs && !r->have_fp
#endif
	    ) {
		LIST_REMOVE(r, link);
		free(r, M_DSUSP);
	} else if (t2 != NULL)
		ds_poke(t2);
}

int
darwin_thread_suspend(struct thread *td, pid_t pid, lwpid_t tid)
{
	struct dthr *r, *nr;
	struct thread *t2;
	struct proc *p;

	nr = malloc(sizeof(*nr), M_DSUSP, M_WAITOK | M_ZERO);
	if ((t2 = ds_lookup(pid, tid)) == NULL) {
		free(nr, M_DSUSP);
		return (KR_TERMINATED);
	}
	p = t2->td_proc;
	mtx_lock(&ds_mtx);
	r = ds_get(t2, &nr);
	r->stops++;
	ds_poke(t2);
	mtx_unlock(&ds_mtx);
	PROC_UNLOCK(p);
	free(nr, M_DSUSP);
	if (tid != td->td_tid)
		ds_wait(pid, tid);
	return (KR_SUCCESS);
}

int
darwin_thread_resume(struct thread *td __unused, pid_t pid, lwpid_t tid)
{
	struct dthr *r;
	struct thread *t2;
	struct proc *p;
	int kr = KR_FAILURE;

	if ((t2 = ds_lookup(pid, tid)) == NULL)
		return (KR_TERMINATED);
	p = t2->td_proc;
	mtx_lock(&ds_mtx);
	if ((r = ds_find(t2)) != NULL && r->stops > 0) {
		r->stops--;
		ds_release(t2, r);
		kr = KR_SUCCESS;
	}
	mtx_unlock(&ds_mtx);
	PROC_UNLOCK(p);
	return (kr);
}

/* thread_abort, thread_abort_safely: an interruptible wait ends with EINTR */
int
darwin_thread_abort(pid_t pid, lwpid_t tid)
{
	struct thread *t2;
	struct proc *p;

	if ((t2 = ds_lookup(pid, tid)) == NULL)
		return (KR_TERMINATED);
	p = t2->td_proc;
	if (t2 != curthread) {
		thread_lock(t2);
		if (TD_ON_SLEEPQ(t2) && (t2->td_flags & TDF_SINTR) != 0)
			sleepq_abort(t2, EINTR);	/* drops the thread lock */
		else
			thread_unlock(t2);
	}
	PROC_UNLOCK(p);
	return (KR_SUCCESS);
}

/* a temporary hold: 0 and the thread is stopped, or a kern_return_t */
static int
ds_hold(pid_t pid, lwpid_t tid)
{
	struct dthr *r, *nr;
	struct thread *t2;
	struct proc *p;

	nr = malloc(sizeof(*nr), M_DSUSP, M_WAITOK | M_ZERO);
	if ((t2 = ds_lookup(pid, tid)) == NULL) {
		free(nr, M_DSUSP);
		return (KR_TERMINATED);
	}
	p = t2->td_proc;
	mtx_lock(&ds_mtx);
	r = ds_get(t2, &nr);
	r->holds++;
	ds_poke(t2);
	mtx_unlock(&ds_mtx);
	PROC_UNLOCK(p);
	free(nr, M_DSUSP);
	ds_wait(pid, tid);
	return (KR_SUCCESS);
}

/* the thread with its process locked and ds_mtx held */
static struct thread *
ds_held_thread(pid_t pid, lwpid_t tid, struct dthr **rp)
{
	struct thread *t2;

	if ((t2 = ds_lookup(pid, tid)) == NULL)
		return (NULL);
	mtx_lock(&ds_mtx);
	if ((*rp = ds_find(t2)) == NULL) {
		mtx_unlock(&ds_mtx);
		PROC_UNLOCK(t2->td_proc);
		return (NULL);
	}
	return (t2);
}

static void
ds_drop(struct thread *t2, struct dthr *r)
{
	struct proc *p = t2->td_proc;

	r->holds--;
	ds_release(t2, r);
	mtx_unlock(&ds_mtx);
	PROC_UNLOCK(p);
}

#if defined(__amd64__)
static void
ds_regs_from_frame(const struct trapframe *tf, struct reg *s)
{
	bzero(s, sizeof(*s));
	s->r_rax = tf->tf_rax; s->r_rbx = tf->tf_rbx; s->r_rcx = tf->tf_rcx; s->r_rdx = tf->tf_rdx;
	s->r_rdi = tf->tf_rdi; s->r_rsi = tf->tf_rsi; s->r_rbp = tf->tf_rbp; s->r_rsp = tf->tf_rsp;
	s->r_r8 = tf->tf_r8; s->r_r9 = tf->tf_r9; s->r_r10 = tf->tf_r10; s->r_r11 = tf->tf_r11;
	s->r_r12 = tf->tf_r12; s->r_r13 = tf->tf_r13; s->r_r14 = tf->tf_r14; s->r_r15 = tf->tf_r15;
	s->r_rip = tf->tf_rip; s->r_rflags = tf->tf_rflags; s->r_cs = tf->tf_cs;
}

/* x86_thread_state64_t: rax rbx rcx rdx rdi rsi rbp rsp r8 .. r15 rip rflags cs fs gs */
static void
ds_state64(const struct reg *s, uint32_t *out)
{
	uint64_t v[21] = { s->r_rax, s->r_rbx, s->r_rcx, s->r_rdx, s->r_rdi, s->r_rsi, s->r_rbp, s->r_rsp, s->r_r8, s->r_r9,
	    s->r_r10, s->r_r11, s->r_r12, s->r_r13, s->r_r14, s->r_r15, s->r_rip, s->r_rflags, s->r_cs, 0, 0 };

	memcpy(out, v, sizeof(v));
}

static int
ds_parse64(const uint32_t *in, struct reg *s)
{
	uint64_t v[21];

	memcpy(v, in, sizeof(v));
	if (v[7] >= VM_MAXUSER_ADDRESS || v[16] >= VM_MAXUSER_ADDRESS)	/* XNU: the stack and the program counter are canonical user addresses */
		return (KR_INVALID_ARGUMENT);
	bzero(s, sizeof(*s));
	s->r_rax = v[0]; s->r_rbx = v[1]; s->r_rcx = v[2]; s->r_rdx = v[3]; s->r_rdi = v[4]; s->r_rsi = v[5]; s->r_rbp = v[6];
	s->r_rsp = v[7]; s->r_r8 = v[8]; s->r_r9 = v[9]; s->r_r10 = v[10]; s->r_r11 = v[11]; s->r_r12 = v[12]; s->r_r13 = v[13];
	s->r_r14 = v[14]; s->r_r15 = v[15]; s->r_rip = v[16]; s->r_rflags = v[17];	/* cs, fs, gs stay, as on XNU (USER_CS) */
	return (KR_SUCCESS);
}
#endif

int
darwin_thread_get_state(struct thread *td, pid_t pid, lwpid_t tid, uint32_t flavor, uint32_t *state, uint32_t *count)
{
#if defined(__amd64__)
	struct dthr *r = NULL;
	struct thread *t2;
	struct reg regs;
	struct fpreg fp;
	uint32_t need, max = *count;
	bool self = tid == td->td_tid;
	int kr;

	need = flavor == THREAD_STATE64 ? THREAD_STATE64_COUNT : flavor == THREAD_STATE ? THREAD_STATE64_COUNT + 2 :
	    flavor == FLOAT_STATE64 ? FLOAT_STATE64_COUNT : 0;
	if (need == 0 || max < need)
		return (KR_INVALID_ARGUMENT);
	if (self) {
		ds_regs_from_frame(td->td_frame, &regs);
		if (flavor == FLOAT_STATE64)
			(void)fill_fpregs(td, &fp);
	} else {
		if ((kr = ds_hold(pid, tid)) != KR_SUCCESS)
			return (kr);
		if ((t2 = ds_held_thread(pid, tid, &r)) == NULL)
			return (KR_TERMINATED);
		if (r->have_regs)
			regs = r->regs;
		else
			ds_regs_from_frame(t2->td_frame, &regs);
		if (flavor == FLOAT_STATE64) {
			if (r->have_fp)
				fp = r->fp;
			else {
				mtx_unlock(&ds_mtx);		/* fill_fpregs saves the FPU: the process stays locked */
				(void)fill_fpregs(t2, &fp);
				mtx_lock(&ds_mtx);
				r = ds_find(t2);
			}
		}
		MPASS(r != NULL);
		ds_drop(t2, r);
	}
	bzero(state, need * 4);
	if (flavor == THREAD_STATE64)
		ds_state64(&regs, state);
	else if (flavor == THREAD_STATE) {
		state[0] = THREAD_STATE64;
		state[1] = THREAD_STATE64_COUNT;
		ds_state64(&regs, state + 2);
	} else
		memcpy(state + 2, &fp, sizeof(fp));	/* two reserved words, then the FXSAVE image */
	*count = need;
	return (KR_SUCCESS);
#else
	return (KR_INVALID_ARGUMENT);
#endif
}

int
darwin_thread_set_state(struct thread *td, pid_t pid, lwpid_t tid, uint32_t flavor, const uint32_t *state, uint32_t count)
{
#if defined(__amd64__)
	struct dthr *r, *nr;
	struct thread *t2;
	struct reg regs;
	struct fpreg fp;
	bool self = tid == td->td_tid;
	int kr;

	if (flavor == THREAD_STATE64 && count >= THREAD_STATE64_COUNT)
		kr = ds_parse64(state, &regs);
	else if (flavor == THREAD_STATE && count >= THREAD_STATE64_COUNT + 2 && state[0] == THREAD_STATE64 && state[1] == THREAD_STATE64_COUNT)
		kr = ds_parse64(state + 2, &regs);
	else if (flavor == FLOAT_STATE64 && count == FLOAT_STATE64_COUNT) {
		memcpy(&fp, state + 2, sizeof(fp));
		kr = KR_SUCCESS;
	} else
		kr = KR_INVALID_ARGUMENT;
	if (kr != KR_SUCCESS)
		return (kr);
	if (self) {		/* applied on the way out of this call, after its return value */
		nr = malloc(sizeof(*nr), M_DSUSP, M_WAITOK | M_ZERO);
		mtx_lock(&ds_mtx);
		r = ds_get(td, &nr);
		if (flavor == FLOAT_STATE64) {
			r->fp = fp; r->have_fp = true;
		} else {
			r->regs = regs; r->have_regs = true;
		}
		mtx_unlock(&ds_mtx);
		ast_sched(td, TDA_MOD1);
		free(nr, M_DSUSP);
		return (KR_SUCCESS);
	}
	if ((kr = ds_hold(pid, tid)) != KR_SUCCESS)
		return (kr);
	if ((t2 = ds_held_thread(pid, tid, &r)) == NULL)
		return (KR_TERMINATED);
	if (flavor == FLOAT_STATE64) {
		r->fp = fp; r->have_fp = true;
	} else {
		r->regs = regs; r->have_regs = true;
	}
	ds_drop(t2, r);
	return (KR_SUCCESS);
#else
	return (KR_INVALID_ARGUMENT);
#endif
}

int
darwin_thread_suspend_count(lwpid_t tid)
{
	struct dthr *r;
	int n = 0;

	mtx_lock(&ds_mtx);
	LIST_FOREACH(r, &ds_threads, link)
		if (r->tid == tid)
			n = r->stops;
	mtx_unlock(&ds_mtx);
	return (n);
}

int
darwin_task_suspend_count(struct proc *p)
{
	struct dtask *t;
	int n;

	mtx_lock(&ds_mtx);
	n = (t = ds_task(p)) != NULL ? t->stops : 0;
	mtx_unlock(&ds_mtx);
	return (n);
}

static void
ds_task_free(struct dtask *t)
{
	struct dholder *h;

	while ((h = LIST_FIRST(&t->holders)) != NULL) {
		LIST_REMOVE(h, link);
		free(h, M_DSUSP);
	}
	LIST_REMOVE(t, link);
	free(t, M_DSUSP);
}

/* the task may run again: wake its parked threads */
static void
ds_wake_proc(const struct proc *p)
{
	struct dthr *r;

	LIST_FOREACH(r, &ds_threads, link)
		if (r->td->td_proc == p)
			wakeup(r);
}

int
darwin_task_suspend(struct thread *td, pid_t pid, int legacy)
{
	struct dtask *t, *nt;
	struct dholder *h, *nh;
	struct thread *t2;
	struct proc *p;
	lwpid_t *tids = NULL;
	int n = 0, max = 0, i;

	nt = malloc(sizeof(*nt), M_DSUSP, M_WAITOK | M_ZERO);
	nh = malloc(sizeof(*nh), M_DSUSP, M_WAITOK | M_ZERO);
again:
	if ((p = pfind(pid)) == NULL) {
		free(nt, M_DSUSP);
		free(nh, M_DSUSP);
		free(tids, M_DSUSP);
		return (KR_INVALID_ARGUMENT);
	}
	if (p->p_numthreads > max) {
		max = p->p_numthreads + 8;
		PROC_UNLOCK(p);
		free(tids, M_DSUSP);
		tids = malloc(max * sizeof(*tids), M_DSUSP, M_WAITOK);
		goto again;
	}
	mtx_lock(&ds_mtx);
	if ((t = ds_task(p)) == NULL) {
		t = nt;
		nt = NULL;
		t->p = p;
		t->pid = pid;
		LIST_INIT(&t->holders);
		LIST_INSERT_HEAD(&ds_tasks, t, link);
	}
	t->stops++;
	if (legacy) {
		t->legacy++;
		LIST_FOREACH(h, &t->holders, link)
			if (h->pid == td->td_proc->p_pid)
				break;
		if (h == NULL) {
			nh->pid = td->td_proc->p_pid;
			LIST_INSERT_HEAD(&t->holders, nh, link);
			nh = NULL;
		}
	}
	FOREACH_THREAD_IN_PROC(p, t2) {
		tids[n++] = t2->td_tid;
		ds_poke(t2);
	}
	mtx_unlock(&ds_mtx);
	PROC_UNLOCK(p);
	for (i = 0; i < n; i++)
		ds_wait(pid, tids[i]);
	free(nt, M_DSUSP);
	free(nh, M_DSUSP);
	free(tids, M_DSUSP);
	return (KR_SUCCESS);
}

int
darwin_task_resume(struct thread *td __unused, pid_t pid, int legacy)
{
	struct dtask *t;
	struct proc *p;
	int kr = KR_FAILURE;

	if ((p = pfind(pid)) == NULL)
		return (KR_INVALID_ARGUMENT);
	mtx_lock(&ds_mtx);
	if ((t = ds_task(p)) != NULL && t->stops > 0) {
		if (legacy && t->legacy > 0)
			t->legacy--;
		if (--t->stops == 0) {
			ds_task_free(t);
			ds_wake_proc(p);
		}
		kr = KR_SUCCESS;
	}
	mtx_unlock(&ds_mtx);
	PROC_UNLOCK(p);
	return (kr);
}

void
darwin_susp_newthread(struct thread *newtd)
{
	struct dtask *t;

	mtx_lock(&ds_mtx);
	if ((t = ds_task(newtd->td_proc)) != NULL && t->stops > 0)
		newtd->td_ast |= TDAI(TDA_MOD1);	/* the thread is not visible yet */
	mtx_unlock(&ds_mtx);
}

/* A process ends: its records go; the last holder of a task_suspend releases the legacy holds, as XNU does when the
 * last send right to the resume port goes (task_suspension_no_senders). */
static void
ds_proc_exit(void *arg __unused, struct proc *p)
{
	struct dtask *t, *tn;
	struct dholder *h;

	mtx_lock(&ds_mtx);
	LIST_FOREACH_SAFE(t, &ds_tasks, link, tn) {
		if (t->p == p) {
			ds_task_free(t);
			continue;
		}
		LIST_FOREACH(h, &t->holders, link)
			if (h->pid == p->p_pid)
				break;
		if (h == NULL)
			continue;
		LIST_REMOVE(h, link);
		free(h, M_DSUSP);
		if (LIST_EMPTY(&t->holders)) {
			t->stops -= MIN(t->legacy, t->stops);
			t->legacy = 0;
			if (t->stops == 0) {
				struct proc *tp = t->p;

				ds_task_free(t);
				ds_wake_proc(tp);
			}
		}
	}
	mtx_unlock(&ds_mtx);
}

static void
ds_thread_dtor(void *arg __unused, struct thread *td)
{
	struct dthr *r, *rn;

	mtx_lock(&ds_mtx);
	LIST_FOREACH_SAFE(r, &ds_threads, link, rn)
		if (r->td == td) {
			LIST_REMOVE(r, link);
			free(r, M_DSUSP);
		}
	mtx_unlock(&ds_mtx);
}

int
darwin_susp_init(void)
{
	mtx_init(&ds_mtx, "darwin suspend", NULL, MTX_DEF);
	ds_unloading = false;
	ds_exit_tag = EVENTHANDLER_REGISTER(process_exit, ds_proc_exit, NULL, EVENTHANDLER_PRI_ANY);
	ds_dtor_tag = EVENTHANDLER_REGISTER(thread_dtor, ds_thread_dtor, NULL, EVENTHANDLER_PRI_ANY);
	ast_register(TDA_MOD1, ASTR_ASTF_REQUIRED, 0, ds_ast);
	return (0);
}

void
darwin_susp_fini(void)
{
	struct dthr *r;
	struct dtask *t;

	mtx_lock(&ds_mtx);
	ds_unloading = true;
	LIST_FOREACH(r, &ds_threads, link)
		wakeup(r);
	while (ds_parked > 0)
		(void)mtx_sleep(&ds_parked, &ds_mtx, 0, "dsfini", hz / 10 + 1);
	mtx_unlock(&ds_mtx);
	ast_deregister(TDA_MOD1);
	EVENTHANDLER_DEREGISTER(process_exit, ds_exit_tag);
	EVENTHANDLER_DEREGISTER(thread_dtor, ds_dtor_tag);
	while ((r = LIST_FIRST(&ds_threads)) != NULL) {
		LIST_REMOVE(r, link);
		free(r, M_DSUSP);
	}
	while ((t = LIST_FIRST(&ds_tasks)) != NULL)
		ds_task_free(t);
	mtx_destroy(&ds_mtx);
}
