/* darwinator: numbers about processes and threads (CPU time, memory, states) for task_info, thread_info, proc_info and proc_pid_rusage */
#ifndef _DARWIN_STATS_H_
#define _DARWIN_STATS_H_

struct proc;
struct thread;

/* one thread; times in nanoseconds (mach absolute time on x86) */
struct darwin_thstat {
	uint64_t	tid, handle;		/* handle: the TSD base (cthread_self), what libproc names a thread with */
	uint64_t	user_ns, system_ns;
	int		cpu_usage;		/* TH_USAGE_SCALE (1000) */
	int		run_state;		/* TH_STATE_RUNNING 1, WAITING 3 */
	int		suspend_count;
	int		priority;		/* of 63, 31 is the default as in XNU */
	char		name[64];
};

struct darwin_vmstat {
	uint64_t	virtual_size, resident, resident_peak;
	uint64_t	internal, compressed;	/* anonymous pages in memory, and in swap */
	uint64_t	min_address, max_address;
	uint32_t	regions;
};

struct darwin_taskstat {
	uint64_t	user_ns, system_ns;	/* every thread that ran */
	uint64_t	live_user_ns, live_system_ns;	/* the threads that are alive */
	uint64_t	child_user_ns, child_system_ns;
	uint64_t	faults, pageins, csw;
	int		threads, running;
};

/* all threads of the process (M_DARWIN, the caller frees); p is held by the caller and not locked */
struct darwin_thstat *darwin_thread_stats(struct proc *p, int *count);
void	darwin_task_stats(struct proc *p, struct darwin_taskstat *);
void	darwin_vm_stats(struct proc *p, struct darwin_vmstat *);
uint64_t darwin_thread_tsd(struct thread *);

/* mach_info.c: the Mach answers.  Each returns a kern_return_t; *n is the count of the 32 bit words written */
#define	DARWIN_TASK_INFO_MAX	94		/* TASK_INFO_MAX of the MIG interface */
int	darwin_task_info(struct proc *, uint32_t flavor, uint32_t room, uint32_t *out, uint32_t *n, int suspend_count);
int	darwin_thread_info(pid_t, lwpid_t, uint32_t flavor, uint32_t room, uint32_t *out, uint32_t *n, int task_suspend_count);
int	darwin_processor_info(uint32_t flavor, uint32_t *cpus, uint32_t **info, uint32_t *words);	/* info: M_DARWIN_IPC, the caller's */
uint32_t darwin_ticks(uint64_t statclock_ticks);	/* FreeBSD's statclock ticks as the 100 a second of XNU */

#define	DARWIN_TSD_DISPATCH_QUEUE	0xa0	/* TSD slot 20: thread_identifier_info.dispatch_qaddr */
#define	DARWIN_BASEPRI		31
#define	DARWIN_MAXPRI_USER	63
#endif
