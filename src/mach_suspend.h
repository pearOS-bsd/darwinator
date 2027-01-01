/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Suspension of threads and tasks, and the registers of other threads (XNU osfmk/kern/thread_act.c, task.c).
 */
#ifndef _DARWINATOR_MACH_SUSPEND_H_
#define	_DARWINATOR_MACH_SUSPEND_H_

#include <sys/types.h>

struct proc;
struct thread;
struct trapframe;

int	darwin_susp_init(void);
void	darwin_susp_fini(void);

/* thread_suspend / thread_resume / thread_abort of the thread tid of the process pid: they return a kern_return_t */
int	darwin_thread_suspend(struct thread *td, pid_t pid, lwpid_t tid);
int	darwin_thread_resume(struct thread *td, pid_t pid, lwpid_t tid);
int	darwin_thread_abort(pid_t pid, lwpid_t tid);
/* thread_get_state / thread_set_state: state holds *count 32-bit words (at most DARWIN_STATE_MAX) */
#define	DARWIN_STATE_MAX	132
int	darwin_thread_get_state(struct thread *td, pid_t pid, lwpid_t tid, uint32_t flavor, uint32_t *state, uint32_t *count);
int	darwin_thread_set_state(struct thread *td, pid_t pid, lwpid_t tid, uint32_t flavor, const uint32_t *state, uint32_t count);
/* thread_info / task_info: the suspend count of XNU (user_stop_count) */
int	darwin_thread_suspend_count(lwpid_t tid);
int	darwin_task_suspend_count(struct proc *p);

/* task_suspend, task_resume (legacy = 1) and task_suspend2, task_resume2 (legacy = 0) */
int	darwin_task_suspend(struct thread *td, pid_t pid, int legacy);
int	darwin_task_resume(struct thread *td, pid_t pid, int legacy);

/* a thread that is being made in a suspended task parks before its first instruction */
void	darwin_susp_newthread(struct thread *newtd);

#endif
