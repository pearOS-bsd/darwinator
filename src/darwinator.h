/* darwinator: shared declarations. */
#ifndef _DARWINATOR_H_
#define _DARWINATOR_H_

#include <sys/param.h>
#include <sys/malloc.h>

MALLOC_DECLARE(M_DARWIN);

/*
 * IPPROTO_IP (level 0) option and control-message numbers: Darwin's are not FreeBSD's for the ones a UDP / QUIC socket sets (Darwin netinet/in.h: IP_RECVTTL 24, IP_RECVTOS 27,
 * IP_DONTFRAG 28; FreeBSD: IP_RECVTTL 65, IP_DONTFRAG 67, IP_RECVTOS 68).  Without this setsockopt(IP_DONTFRAG) failed with ENOPROTOOPT on every UDP socket of Network.framework.
 * The control message of IP_RECVTTL / IP_RECVTOS carries the option's number as its type.
 */
static inline int
darwin_ipopt_to_bsd(int n)
{
	return (n == 24 ? 65 : n == 27 ? 68 : n == 28 ? 67 : n);
}

static inline int
darwin_ipopt_from_bsd(int n)
{
	return (n == 65 ? 24 : n == 68 ? 27 : n == 67 ? 28 : n);
}

struct thread;
struct image_params;
struct sysentvec;
struct sysent;

extern struct sysentvec darwin_sysvec;
/* darwinator.c: fills darwin_sysvec and the comm page once, at the first exec of a Mach-O file */
int darwin_runtime_init(void);
extern struct sysent darwin_sysent[];
extern const char *darwin_syscallnames[];
extern const int darwin_nsyscalls;
/* the argument registers of a call, as td->td_sa.args holds them: what every function of the table receives */
/* the audit session of a process: one session for each user (asid 100000 + uid, as getaudit_addr and the audit token say); the owner of a user's session is that user (auid = uid, as in the
 * ssh or login session of a Mac: auid 501 asid 101064), the session of root (daemons) has no owner (AU_DEFAUDITID) */
#define	DARWIN_ASID_BASE	100000
#define	DARWIN_AU_DEFAUDITID	0xffffffffu
static inline uint32_t darwin_auid_of_asid(int32_t asid) { return (asid > DARWIN_ASID_BASE ? (uint32_t)(asid - DARWIN_ASID_BASE) : DARWIN_AU_DEFAUDITID); }

struct darwin_args {
	register_t a[8];
};

#define	DARWIN_NSYSCALLS	1216		/* BSD class: numbers below 1024 (xnu has them up to about 560); machdep class: 1024 + number (below 64); Mach traps: 1088 + number (below 128) */
#define	DARWIN_MACHDEP_BASE	1024
#define	DARWIN_MACH_BASE	1088
extern int darwin_debug;
/* applekeystore.c: one call of the AppleKeyStore user client (selector, scalars, input struct) -> IOReturn */
int darwin_aks_call(struct thread *td, uint32_t sel, const uint64_t *sc, uint32_t nsc, const uint8_t *in, uint32_t inlen, uint64_t *osc, uint32_t *nosc, uint8_t *out, uint32_t *outlen);
bool darwin_entitled(struct thread *td, const char *key);
bool darwin_has_signature(struct thread *td);
extern int darwin_necp_trace;
struct proc;
void darwin_kq_exit(struct proc *p);
void darwin_procinfo_syscalls_init(void);
void darwin_name_prime(struct thread *, int dirfd, const char *upath);
void darwin_wq_exit(struct proc *p);
void darwin_wl_sync_exit(struct proc *p);
int darwin_workq_open(struct thread *, struct darwin_args *);
int darwin_workq_kernreturn(struct thread *, struct darwin_args *);
int darwin_pth_info(struct proc *p, uint64_t *wqstart, uint64_t *pthsize);
int darwin_wq_kq_ids(struct thread *td, int64_t *ids, int max, uint32_t *cursor, bool all);
long darwin_thread_port_tid(struct thread *td, uint32_t name);
int darwin_wq_kevent(struct thread *td, int64_t kqid, uint64_t in, int nin, uint64_t out, int nout, uint64_t dout, uint64_t *davail, int *count);
void darwin_wq_note(struct thread *td);
uint32_t darwin_thread_kport(struct thread *td);
int darwin_work_interval_ctl(struct thread *, struct darwin_args *);
/* syscalls_admin.c */
int	darwin_mount(struct thread *, struct darwin_args *);
int	darwin_unmount(struct thread *, struct darwin_args *);
int	darwin_memorystatus_get_level(struct thread *, struct darwin_args *);
int	darwin_memorystatus_level(void);
int	darwin_memorystatus_pressure(void);
void darwin_wq_request(struct thread *td, int64_t id, uint64_t udata, uint32_t qos, bool add, uint64_t eaddr, uint64_t emask, uint64_t evalue);
void darwin_pth_exit(struct proc *p);
struct thread;
void *darwin_mach_port_for_event(struct thread *td, uint32_t name);
int darwin_mach_event_receive(struct thread *td, uint32_t name, uint32_t option, uint64_t buf, uint32_t bufsize, uint32_t *msgsize);
extern int darwin_stop;
extern int darwin_dyld;			/* kern.darwinator.dyld: run a dynamic Mach-O with the dyld that the file names */

/* what the stack of a program that starts in dyld has: the mach_header of the program, then argc, argv, envp, and the "apple" strings (offsets in the string area) */
struct darwin_auxargs {
	uint64_t	mh;
	int		n;
	uint32_t	off[8];
};

/* The Darwin system call number space: the top byte of the number selects a class. */
#define	DARWIN_CLASS_MACH	1	/* Mach traps */
#define	DARWIN_CLASS_UNIX	2	/* BSD system calls */
#define	DARWIN_CLASS_MACHDEP	3
#define	DARWIN_CLASS_DIAG	4

int	darwin_oflags(int);				/* Darwin open flags -> FreeBSD's */
int	darwin_kopen(struct thread *, int, const char *, int, int);	/* openat with Darwin flags, O_SYMLINK included */
int	darwin_errno(int);				/* FreeBSD errno -> Darwin errno */
/* macpolicy.c: the Quarantine and Sandbox policies */
void	darwin_macpol_fork(struct proc *, struct proc *);
void	darwin_macpol_exit(struct proc *);
void	darwin_macpol_unload(void);
struct darwin_sbx;
struct darwin_sbx *darwin_macpol_sbx(pid_t);
void	darwin_macpol_extend(pid_t, const char *cls, const char *path);
int	darwin_quarantine_syscall(struct thread *, int, uint64_t);
int	darwin_sandbox_syscall(struct thread *, int, uint64_t, bool *);
bool	darwin_qtn_new(struct thread *, int, const char *);
void	darwin_qtn_created(struct thread *, int, const char *, int);
int	darwin_qtn_mkdir(struct thread *, struct darwin_args *);
int	darwin_qtn_symlink(struct thread *, struct darwin_args *);
int	darwin_qtn_mkfifo(struct thread *, struct darwin_args *);
bool	darwin_qtn_no_setxattr(struct thread *, const char *);
/* the handler of the signals of faults when the process has Mach exception handlers (mach_ipc.c: darwin_exc_catch, darwin_exc_raise) */
#define	DARWIN_EXC_CATCHER	((sig_t)(uintptr_t)0xda55e1c0)
int	darwin_exc_raise(struct thread *, ksiginfo_t *);
void	darwin_exc_crash(struct thread *, ksiginfo_t *);	/* the process dies of this signal: EXC_CRASH */
void	darwin_exc_rearm(struct proc *);	/* exec and sigaction(): catch the signals again when the task has handler ports */
void	darwin_bus_catch(struct proc *);	/* darwin_amd64.c: SIGBUS of a Darwin process goes through darwin_sendsig (a general protection fault is SIGSEGV) */
void	darwin_sigmask_init(void);	/* per architecture: the signal mask put back after a Mach exception handler (amd64) */
void	darwin_sigmask_fini(void);
void	darwin_sigframe_init(struct sysentvec *);	/* per architecture: the signal frame in Darwin's layout (amd64) */
void	darwin_machdep_syscalls_init(void);		/* per architecture */
void	darwin_commpage_init(void);			/* per architecture: the "comm page" that Darwin maps in every process (amd64) */
int	darwin_commpage_map(struct vmspace *);	/* maps it into a new process */
void	darwin_commpage_fini(void);
void	darwin_commpage_set_atm_config(uint32_t);	/* host_set_atm_diagnostic_flag */
uint64_t darwin_mach_abs(void);		/* mach_absolute_time as a program reads it, in ns: the clock of the deadlines that programs give */
int	darwin_cpu_optional(const char *);	/* hw.optional.<name> on x86: 0, 1, or -1 for no such name */
void	darwin_stack_init(struct sysentvec *);	/* where the stack of a Darwin process is */
dev_t	darwin_to_dev(int32_t);				/* Darwin dev_t (major << 24 | minor) <-> FreeBSD's */
int32_t	darwin_from_dev(dev_t);
struct stat;
struct proc;
/* nspace.c: the dataless-file resolver upcall */
void	darwin_nspace_init(void);
void	darwin_nspace_exit(struct proc *);
uint32_t darwin_nspace_flags(const struct stat *);	/* SF_DATALESS for a marked object */
int	darwin_nspace_sysctl_index(const char *);
int	darwin_nspace_sysctl(struct thread *, int, void *, size_t *, const void *, size_t);
/* syscalls_sysvipc.c: kern.sysv.ipcs.* (ipcs) */
int	darwin_sysvipc_index(const char *);
int	darwin_sysvipc_sysctl(struct thread *, int, void *, size_t *, const void *, size_t);
/* mach_ipc.c: a kernel message to host special port 30 (filecoordinationd) */
int	darwin_mach_nspace_send(const void *, uint32_t);
/* syscalls_compat.c: setiopolicy_np values (scope 0 process, 1 thread) */
int	darwin_iopolicy_thread(struct thread *, int);
int	darwin_iopolicy_process(struct thread *, int);
void	darwin_iopolicy_set(struct thread *, int, int, int);
void	darwin_iopolicy_fork(struct proc *, struct proc *);
void	darwin_iopolicy_exit(struct proc *);
void	darwin_exec_info(struct proc *, uint64_t, uint64_t, const uint8_t *);	/* mach_ipc.c: what exec notes of the images */
void	darwin_exec_image(struct proc *, uint64_t, uint64_t);
bool	darwin_exec_image_range(struct proc *, uint64_t *, uint64_t *);
int	darwin_set_dyld_info(struct proc *, uint64_t, uint64_t);
void	darwin_exe_uuid(struct proc *, uint8_t *);
int	darwin_has_entitlement(struct thread *, const char *);	/* syscalls_posix.c: the executable's code signature has the entitlement set to true */
size_t	darwin_volume_path(const char *, char *, size_t);	/* syscalls_event.c: the path of a file of the data volume as xnu reports it (/System/Volumes/Data/...) */
uint64_t	darwin_file_id(const struct stat *);	/* syscalls_event.c: st_ino, made unique per tmpfs mount (every tmpfs shows as the data volume) */
int	darwin_idpath_lookup(struct thread *, uint32_t, uint64_t, char *, size_t);	/* syscalls_event.c: the path of a file id getattrlist handed out (fsgetpath) */
struct statfs;
struct stat;
bool	darwin_mount_overlay(const struct statfs *);	/* syscalls_event.c: a mount of this system's own construction, not a volume of a Mac */
bool	darwin_mount_foreign(const struct statfs *);	/* a volume of its own: not the root, devfs or an overlay */
int	darwin_statfs_out(const struct statfs *, void *);
int	darwin_statfs_out_vol(const struct statfs *, void *, int);
int	darwin_sigprocmask(struct thread *, struct darwin_args *);
int	darwin_stat_out(struct thread *, const struct stat *, void *);
/* rootless.c: System Integrity Protection marks (system extended attributes) shown to Mac programs as flags and attributes */
#define	DARWIN_SF_RESTRICTED	0x00080000
enum uio_seg;
uint32_t darwin_rootless_flags(struct thread *, int fd, int dfd, const char *path, enum uio_seg, bool nofollow);
bool	darwin_rootless_name(const char *);
bool	darwin_rootless_dyld_restricted(struct thread *);
int	darwin_rootless_getxattr(struct thread *, int fd, int dfd, const char *path, bool nofollow, const char *name, void *ubuf, size_t usize);
size_t	darwin_rootless_listxattr(struct thread *, int fd, int dfd, const char *path, bool nofollow, char *kbuf, size_t klen, size_t kmax);
int	darwin_msgflags_pub(int);
void	darwin_event_syscalls_init(void);		/* syscalls_event.c */
void	darwin_ipc_syscalls_init(void);		/* mach_ipc.c */
void	darwin_mach_init(void);
void	darwin_cpu_number_init(void);	/* the IDT limit of each CPU carries its number (what XNU does and _os_cpu_number reads) */
void	darwin_cpu_number_fini(void);
void	darwin_mach_fini(void);
void	darwin_spawn_syscalls_init(void);		/* syscalls_spawn.c */
void	darwin_sem_syscalls_init(void);		/* syscalls_sem.c */
int	darwin_semwait_signal(struct thread *, struct darwin_args *);	/* mach_ipc.c */
int	darwin_fileport_makeport(struct thread *, struct darwin_args *);
int	darwin_fileport_makefd(struct thread *, struct darwin_args *);
void	darwin_misc_syscalls_init(void);		/* syscalls_misc.c */
void	darwin_dyld_syscalls_fini(void);
void	darwin_voltime_init(void);		/* volume_times.c: when each volume was mounted */
void	darwin_voltime_fini(void);
int	darwin_fsctl(struct thread *, struct darwin_args *);	/* HFSIOC_GET_MOUNT_TIME, HFSIOC_GET_LAST_MTIME */
void	darwin_wq_dump_all(void);
void	darwin_dyld_syscalls_init(void);		/* syscalls_dyld.c */
void	darwin_proc_syscalls_init(void);		/* syscalls_proc.c */
int	darwin_sysctl(struct thread *, struct darwin_args *);	/* syscalls_sysctl.c */
int	darwin_sysctlbyname(struct thread *, struct darwin_args *);
/* syscalls_prealloc.c */
extern volatile u_int darwin_vstate_count;
int	darwin_prealloc_add(struct vnode *, off_t, struct ucred *);
int	darwin_prealloc_transfer(struct vnode *, struct vnode *, struct ucred *);
void	darwin_prealloc_write(struct vnode *, off_t, off_t);
void	darwin_prealloc_resized(struct vnode *);
int64_t	darwin_prealloc_blocks(dev_t, ino_t);
int	darwin_global_nocache(struct vnode *, bool, struct ucred *, bool *);
/* syscalls_fcntl.c: the writes and ftruncate of a program */
struct write_args; struct writev_args; struct pwrite_args; struct pwritev_args; struct ftruncate_args;
int	darwin_sys_write(struct thread *, struct write_args *);
int	darwin_sys_writev(struct thread *, struct writev_args *);
int	darwin_sys_pwrite(struct thread *, struct pwrite_args *);
int	darwin_sys_pwritev(struct thread *, struct pwritev_args *);
int	darwin_sys_ftruncate(struct thread *, struct ftruncate_args *);
int	darwin_fcntl(struct thread *, struct darwin_args *);	/* syscalls_fcntl.c */
int	darwin_sysctl_proc(struct thread *, int *, u_int, void *, void *, bool);
int	darwin_sysctl_procargs2(struct thread *, int, void *, void *);
void	darwin_apfs_syscalls_init(void);		/* syscalls_apfs.c */
bool	darwin_has_rename_flags(void);			/* syscalls_apfs.c */
int	darwin_path_of_id(struct thread *, uint32_t, uint64_t, char *, size_t);	/* syscalls_more.c: the path of a file id (fsgetpath) */
void	darwin_compat_syscalls_init(void);		/* syscalls_compat.c */
void	darwin_necp_syscalls_init(void);		/* syscalls_necp.c */
void	necp_policy_syscalls_init(void);		/* syscalls_necp_policy.c */
void	necp_policy_fini(void);
extern u_int darwin_necp_npolicies;
void	nxnu_agent_fini(void);
void	darwin_necp_exit(struct proc *p);		/* its NECP clients go */
void	darwin_sync_syscalls_init(void);		/* syscalls_sync.c: psynch, workq, the Mach traps */
void	darwin_posix_syscalls_init(void);		/* syscalls_posix.c */
void	darwin_more_syscalls_init(void);		/* syscalls_more.c */
void	darwin_syscalls_init(void);			/* fills the unused entries with nosys */
int	darwin_fetch_syscall_args(struct thread *);	/* per architecture (darwin_<arch>.c) */
int	macho_imgact(struct image_params *);		/* the image activator */

#define	DPRINTF(...)	do { if (darwin_debug) printf("darwinator: " __VA_ARGS__); } while (0)

#endif
