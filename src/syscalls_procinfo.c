/*
 * proc_info (336, and proc_info_extended_id 545): what libproc is made of.  The flavors, layouts, sizes, permissions and errors of XNU (bsd/kern/proc_info.c), as
 * measured on macOS 26.7.2 (tests/mac/procinfo.c runs on both): processes (listpids, BSD and task information, path), open files (list, vnodes, sockets, pipes,
 * kqueues, POSIX semaphores and shared memory), current directory, threads, memory regions and resource usage (proc_pid_rusage).
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/ksem.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/selinfo.h>
#include <sys/pipe.h>
#include <sys/proc.h>
#include <sys/protosw.h>
#include <sys/domain.h>
#include <sys/queue.h>
#include <sys/resourcevar.h>
#include <sys/rwlock.h>
#include <sys/selinfo.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/tty.h>
#include <sys/ucred.h>
#include <sys/event.h>
#include <sys/eventvar.h>
#include <sys/vnode.h>
#include <net/vnet.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_pcb.h>
#include <netinet/tcp_var.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_extern.h>
#include <vm/vm_object.h>
#include <vm/swap_pager.h>
#include <bsm/audit_kevents.h>

#include "darwinator.h"
#include "darwin_cpuid.h"
#include "darwin_stats.h"
#include "darwin_proc_info.h"

/* callnum */
#define	CALL_LISTPIDS		1
#define	CALL_PIDINFO		2
#define	CALL_PIDFDINFO		3
#define	CALL_SETCONTROL		5
#define	CALL_DIRTYCONTROL	8
#define	CALL_PIDRUSAGE		9
#define	CALL_SET_DYLD_IMAGES	15

/* PROC_PIDINFO flavors */
enum { PI_LISTFDS = 1, PI_TASKALL = 2, PI_BSD = 3, PI_TASK = 4, PI_THREAD = 5, PI_LISTTHREADS = 6, PI_REGION = 7, PI_REGIONPATH_INFO = 8, PI_VNODEPATH = 9,
    PI_THREADPATH = 10, PI_PATH = 11, PI_SHORTBSD = 13, PI_THREADID64 = 15, PI_UNIQID = 17, PI_BSD_UNIQID = 18, PI_ARCH = 19, PI_REGIONPATH_INFO2 = 22,
    PI_LISTTHREADIDS = 28, PI_REGIONPATH = 31 };

#define	FDTYPE_VNODE	1
#define	FDTYPE_SOCKET	2
#define	FDTYPE_PSHM	3
#define	FDTYPE_PSEM	4
#define	FDTYPE_KQUEUE	5
#define	FDTYPE_PIPE	6

#define	SM_COW		1
#define	SM_PRIVATE	2
#define	SM_EMPTY	3
#define	SM_SHARED	4

struct uniqid {					/* struct proc_uniqidentifierinfo */
	uint8_t		uuid[16];
	uint64_t	uniqueid, puniqueid, reserve[3];
};
_Static_assert(sizeof(struct uniqid) == 56, "uniqidentifierinfo");

static uint64_t opaque_cookie;		/* kernel addresses are given out as handles only after this is mixed in (XNU permutes them too) */

static uint64_t
opaque(const void *p)
{
	return (p == NULL ? 0 : (uint64_t)(uintptr_t)p ^ opaque_cookie);
}

static int
darwin_p_stat(struct proc *p)
{
	if (p->p_state == PRS_NEW)
		return (1);			/* SIDL */
	if (p->p_state == PRS_ZOMBIE)
		return (5);			/* SZOMB */
	if (P_SHOULDSTOP(p))
		return (4);			/* SSTOP */
	return (2);				/* SRUN */
}

/* p_stats->p_start counts from boot; Darwin gives the time of day */
static void
start_time(struct proc *p, struct timeval *tv, uint64_t *since_boot_ns)
{
	struct timeval bt;

	memset(tv, 0, sizeof(*tv));
	if (p->p_stats != NULL)
		*tv = p->p_stats->p_start;
	if (since_boot_ns != NULL)
		*since_boot_ns = (uint64_t)tv->tv_sec * 1000000000 + (uint64_t)tv->tv_usec * 1000;
	getboottime(&bt);
	timevaladd(tv, &bt);
}

/* ---- the process ---- */

static uint32_t
proc_flags(struct proc *p)
{
	struct pgrp *pg = p->p_pgrp;
	uint32_t f = 0x10;			/* PROC_FLAG_LP64: every Darwin process is */

	if (p->p_flag & P_SYSTEM) f |= 1;
	if (p->p_flag & P_TRACED) f |= 2;
	if (p->p_flag & P_WEXIT) f |= 4;
	if (p->p_flag & P_PPWAIT) f |= 8;
	if (pg != NULL && pg->pg_session != NULL) {
		if (pg->pg_session->s_leader == p) f |= 0x20;
		if (pg->pg_session->s_ttyvp != NULL) f |= 0x40;
	}
	if (p->p_flag & P_CONTROLT) f |= 0x80;
	if (p->p_flag & P_SUGID) f |= 0x2000;
	if (p->p_flag & P_EXEC) f |= 0x4000;
	return (f);
}

/* the process is locked */
static void
fill_bsdinfo(struct proc *p, struct darwin_proc_bsdinfo *b)
{
	struct ucred *cr = p->p_ucred;
	struct pgrp *pg = p->p_pgrp;
	struct timeval start;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	memset(b, 0, sizeof(*b));
	b->pbi_flags = proc_flags(p);
	b->pbi_status = (uint32_t)darwin_p_stat(p);
	b->pbi_xstatus = (uint32_t)p->p_xsig;
	b->pbi_pid = (uint32_t)p->p_pid;
	b->pbi_ppid = (uint32_t)(p->p_pptr != NULL ? p->p_pptr->p_pid : 0);
	if (cr != NULL) {
		b->pbi_uid = cr->cr_uid; b->pbi_gid = cr->cr_gid; b->pbi_ruid = cr->cr_ruid; b->pbi_rgid = cr->cr_rgid;
		b->pbi_svuid = cr->cr_svuid; b->pbi_svgid = cr->cr_svgid;
	}
	strlcpy(b->pbi_comm, p->p_comm, sizeof(b->pbi_comm));
	strlcpy(b->pbi_name, p->p_comm, sizeof(b->pbi_name));
	if (p->p_state == PRS_NORMAL && p->p_fd != NULL)
		b->pbi_nfiles = (uint32_t)atomic_load_ptr(&p->p_fd->fd_files)->fdt_nfiles;
	b->e_tdev = 0xffffffffu;		/* NODEV */
	if (pg != NULL) {
		b->pbi_pgid = (uint32_t)pg->pg_id;
		if ((p->p_flag & P_CONTROLT) != 0 && pg->pg_session != NULL && pg->pg_session->s_ttyp != NULL) {
			struct tty *tp = pg->pg_session->s_ttyp;

			b->e_tdev = (uint32_t)darwin_from_dev(tty_udev(tp));
			b->e_tpgid = tp->t_pgrp != NULL ? (uint32_t)tp->t_pgrp->pg_id : 0;
		}
	}
	b->pbi_nice = p->p_nice;
	start_time(p, &start, NULL);
	b->pbi_start_tvsec = (uint64_t)start.tv_sec;
	b->pbi_start_tvusec = (uint64_t)start.tv_usec;
}

static void
fill_shortinfo(struct proc *p, struct darwin_proc_bsdshortinfo *s)
{
	struct darwin_proc_bsdinfo b;

	fill_bsdinfo(p, &b);
	memset(s, 0, sizeof(*s));
	s->pbsi_pid = b.pbi_pid; s->pbsi_ppid = b.pbi_ppid; s->pbsi_pgid = b.pbi_pgid; s->pbsi_status = b.pbi_status;
	memcpy(s->pbsi_comm, b.pbi_comm, sizeof(s->pbsi_comm));
	s->pbsi_flags = b.pbi_flags;
	s->pbsi_uid = b.pbi_uid; s->pbsi_gid = b.pbi_gid; s->pbsi_ruid = b.pbi_ruid; s->pbsi_rgid = b.pbi_rgid; s->pbsi_svuid = b.pbi_svuid; s->pbsi_svgid = b.pbi_svgid;
}

/* the process is held, not locked */
static void
fill_taskinfo(struct proc *p, struct darwin_proc_taskinfo *t)
{
	struct darwin_taskstat ts;
	struct darwin_vmstat vm;
	int nice;

	memset(t, 0, sizeof(*t));
	darwin_task_stats(p, &ts);
	darwin_vm_stats(p, &vm);
	PROC_LOCK(p);
	nice = p->p_nice;
	PROC_UNLOCK(p);
	t->pti_virtual_size = vm.virtual_size;
	t->pti_resident_size = vm.resident;
	t->pti_total_user = ts.user_ns; t->pti_total_system = ts.system_ns;
	t->pti_threads_user = ts.live_user_ns; t->pti_threads_system = ts.live_system_ns;
	t->pti_policy = 1;
	t->pti_faults = (int32_t)MIN(ts.faults, INT32_MAX);
	t->pti_pageins = (int32_t)MIN(ts.pageins, INT32_MAX);
	t->pti_csw = (int32_t)MIN(ts.csw, INT32_MAX);
	t->pti_threadnum = ts.threads;
	t->pti_numrunning = ts.running;
	t->pti_priority = DARWIN_BASEPRI - nice;
}

static void
fill_uniqid(struct thread *td, struct proc *p, struct uniqid *u)
{
	static const uint8_t nil[16];

	memset(u, 0, sizeof(*u));
	darwin_exe_uuid(p, u->uuid);		/* the LC_UUID of the executable */
	PROC_LOCK(p);
	u->uniqueid = (uint64_t)p->p_pid + ((uint64_t)time_second << 20);
	u->puniqueid = p->p_pptr != NULL ? (uint64_t)p->p_pptr->p_pid : 0;
	PROC_UNLOCK(p);
	if (memcmp(u->uuid, nil, 16) == 0)
		memcpy(u->uuid, &u->uniqueid, 8);
}

/* ---- the list of processes ---- */

static int
list_pids(struct thread *td, uint32_t type, uint32_t typeinfo, char *ubuf, int bufsize)
{
	struct proc *p;
	int *pids, cap, n = 0, error;

	if (ubuf == NULL) {
		td->td_retval[0] = (nprocs + 20) * sizeof(int);
		return (0);
	}
	if (bufsize < (int)sizeof(int))
		return (ENOMEM);
	cap = MIN(bufsize / (int)sizeof(int), maxproc);
	pids = malloc((size_t)cap * sizeof(int), M_DARWIN, M_WAITOK);
	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		struct pgrp *pg;
		bool ok = false;

		if (n >= cap)
			break;
		PROC_LOCK(p);
		pg = p->p_pgrp;
		if (p->p_state != PRS_NEW && p_cansee(td, p) == 0) {
			switch (type) {
			case 1: ok = true; break;				/* PROC_ALL_PIDS */
			case 2: ok = pg != NULL && pg->pg_id == (pid_t)typeinfo; break;
			case 3:							/* PROC_TTY_ONLY */
				ok = (p->p_flag & P_CONTROLT) != 0 && pg != NULL && pg->pg_session != NULL && pg->pg_session->s_ttyp != NULL &&
				    (uint32_t)darwin_from_dev(tty_udev(pg->pg_session->s_ttyp)) == typeinfo;
				break;
			case 4: ok = p->p_ucred != NULL && p->p_ucred->cr_uid == (uid_t)typeinfo; break;
			case 5: ok = p->p_ucred != NULL && p->p_ucred->cr_ruid == (uid_t)typeinfo; break;
			case 6: ok = p->p_pptr != NULL && p->p_pptr->p_pid == (pid_t)typeinfo; break;
			}
		}
		if (ok)
			pids[n++] = p->p_pid;
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);
	error = copyout(pids, ubuf, (size_t)n * sizeof(int));
	if (error == 0)
		td->td_retval[0] = n * sizeof(int);
	free(pids, M_DARWIN);
	return (error);
}

/* ---- files ---- */

static int
fd_type(struct file *fp)
{
	switch (fp->f_type) {
	case DTYPE_VNODE: case DTYPE_FIFO: case DTYPE_DEV: return (FDTYPE_VNODE);
	case DTYPE_SOCKET: return (FDTYPE_SOCKET);
	case DTYPE_SHM: return (FDTYPE_PSHM);
	case DTYPE_SEM: return (FDTYPE_PSEM);
	case DTYPE_KQUEUE: return (FDTYPE_KQUEUE);
	case DTYPE_PIPE: return (FDTYPE_PIPE);
	default: return (-1);
	}
}

struct fdlist { struct darwin_proc_fdinfo *e; int n, cap; };

static int
fdlist_one(struct proc *p __unused, int fd, struct file *fp, void *arg)
{
	struct fdlist *l = arg;
	int t = fd_type(fp);

	if (t < 0)
		return (0);
	if (l->n < l->cap) {
		l->e[l->n].proc_fd = fd;
		l->e[l->n].proc_fdtype = (uint32_t)t;
	}
	l->n++;
	return (0);
}

static void
fill_fileinfo(struct proc *p, int fd, struct file *fp, struct darwin_proc_fileinfo *fi)
{
	struct filedesc *fdp = p->p_fd;		/* the process is held: its table stays */

	memset(fi, 0, sizeof(*fi));
	fi->fi_openflags = fp->f_flag & (FREAD | FWRITE | FNONBLOCK | FAPPEND | FASYNC | FFSYNC);
	if (fdp != NULL) {
		FILEDESC_SLOCK(fdp);
		if (fd < fdp->fd_files->fdt_nfiles && (fdp->fd_files->fdt_ofiles[fd].fde_flags & UF_EXCLOSE) != 0)
			fi->fi_status |= 2;		/* PROC_FP_CLEXEC */
		FILEDESC_SUNLOCK(fdp);
	}
	if (refcount_load(&fp->f_count) > 2)		/* the table's and ours */
		fi->fi_status |= 1;			/* PROC_FP_SHARED */
	if (fp->f_type == DTYPE_VNODE)
		fi->fi_offset = foffset_get(fp);
	fi->fi_type = fd_type(fp);
}

static void
fill_vstat(const struct stat *sb, struct darwin_vinfo_stat *v)
{
	memset(v, 0, sizeof(*v));
	v->vst_dev = (uint32_t)darwin_from_dev(sb->st_dev);
	v->vst_mode = sb->st_mode;
	v->vst_nlink = (uint16_t)MIN(sb->st_nlink, 0xffff);
	v->vst_ino = darwin_file_id(sb);
	v->vst_uid = sb->st_uid; v->vst_gid = sb->st_gid;
	v->vst_atime = sb->st_atim.tv_sec; v->vst_atimensec = sb->st_atim.tv_nsec;
	v->vst_mtime = sb->st_mtim.tv_sec; v->vst_mtimensec = sb->st_mtim.tv_nsec;
	v->vst_ctime = sb->st_ctim.tv_sec; v->vst_ctimensec = sb->st_ctim.tv_nsec;
	v->vst_birthtime = sb->st_birthtim.tv_sec; v->vst_birthtimensec = sb->st_birthtim.tv_nsec;
	v->vst_size = sb->st_size;
	v->vst_blocks = sb->st_blocks;
	v->vst_blksize = (int32_t)sb->st_blksize;
	v->vst_flags = sb->st_flags;
	v->vst_gen = (uint32_t)sb->st_gen;
	v->vst_rdev = S_ISCHR(sb->st_mode) || S_ISBLK(sb->st_mode) ? (uint32_t)darwin_from_dev(sb->st_rdev) : 0;
}

/* vnode_info and, when PATH is not NULL, the path; vp is referenced */
static void
fill_vnode(struct thread *td, struct vnode *vp, struct darwin_vnode_info *vi, char *path)
{
	struct stat sb;
	char *full = NULL, *freepath = NULL;

	memset(vi, 0, sizeof(*vi));
	vn_lock(vp, LK_SHARED | LK_RETRY);
	vi->vi_type = vp->v_type;
	if (VOP_STAT(vp, &sb, td->td_ucred, NOCRED) == 0) {
		fill_vstat(&sb, &vi->vi_stat);
		vi->vi_fsid.val[0] = (int32_t)vi->vi_stat.vst_dev;
	}
	VOP_UNLOCK(vp);
	if (path != NULL) {
		memset(path, 0, MAXPATHLEN);
		if (vn_fullpath(vp, &full, &freepath) == 0)
			strlcpy(path, full, MAXPATHLEN);
		free(freepath, M_TEMP);
	}
}

static void
fill_sockbuf(struct sockbuf *sb, struct darwin_sockbuf_info *s)
{
	s->sbi_cc = sb->sb_ccc;
	s->sbi_hiwat = sb->sb_hiwat;
	s->sbi_mbcnt = sb->sb_mbcnt;
	s->sbi_mbmax = sb->sb_mbmax;
	s->sbi_lowat = (uint32_t)sb->sb_lowat;
}

static void
fill_unaddr(struct socket *so, bool peer, char *out)
{
	struct sockaddr *sa = NULL;
	int error;

	error = peer ? so->so_proto->pr_peeraddr(so, &sa) : so->so_proto->pr_sockaddr(so, &sa);
	if (error == 0 && sa != NULL)
		memcpy(out, sa, MIN(sa->sa_len, DARWIN_SOCK_MAXADDRLEN));
	free(sa, M_SONAME);
}

static void
fill_socket(struct file *fp, struct darwin_socket_info *s)
{
	struct socket *so = fp->f_data;
	int family = so->so_proto->pr_domain->dom_family;

	memset(s, 0, sizeof(*s));
	s->soi_so = opaque(so);
	s->soi_pcb = opaque(so->so_pcb);
	s->soi_type = so->so_type;
	s->soi_protocol = so->so_proto->pr_protocol;
	s->soi_family = family == AF_INET6 ? 30 : family;
	s->soi_options = (short)(so->so_options & 0x7ff);	/* SO_DEBUG .. SO_TIMESTAMP are the same bits */
	s->soi_linger = so->so_linger;
	s->soi_timeo = so->so_timeo;
	s->soi_error = so->so_error;
	s->soi_state = (short)(so->so_state & (SS_ISCONNECTED | SS_ISCONNECTING | SS_ISDISCONNECTING | SS_NBIO | SS_ASYNC | SS_ISDISCONNECTED));
	SOCK_LOCK(so);
	if (SOLISTENING(so)) {			/* a listener has no buffers of its own */
		s->soi_qlen = (short)so->sol_qlen;
		s->soi_incqlen = (short)so->sol_incqlen;
		s->soi_qlimit = (short)so->sol_qlimit;
		s->soi_rcv.sbi_hiwat = so->sol_sbrcv_hiwat;
		s->soi_snd.sbi_hiwat = so->sol_sbsnd_hiwat;
	} else {
		if (so->so_rcv.sb_state & SBS_CANTRCVMORE) s->soi_state |= 0x20;
		if (so->so_snd.sb_state & SBS_CANTSENDMORE) s->soi_state |= 0x10;
		s->soi_oobmark = so->so_oobmark;
		fill_sockbuf(&so->so_rcv, &s->soi_rcv);
		fill_sockbuf(&so->so_snd, &s->soi_snd);
	}
	SOCK_UNLOCK(so);
	/* soi_stat: what fstat of a socket says */
	s->soi_stat.vst_mode = S_IFSOCK | 0666;
	s->soi_stat.vst_size = s->soi_rcv.sbi_cc;
	s->soi_stat.vst_blksize = (int32_t)s->soi_snd.sbi_hiwat;

	if (family == AF_INET || family == AF_INET6) {
		struct inpcb *inp = sotoinpcb(so);
		struct darwin_in_sockinfo *in = &s->soi_proto.pri_in;

		s->soi_kind = so->so_proto->pr_protocol == IPPROTO_TCP ? 2 /* SOCKINFO_TCP */ : 1 /* SOCKINFO_IN */;
		if (inp == NULL)
			return;
		INP_RLOCK(inp);
		in->insi_fport = inp->inp_fport;
		in->insi_lport = inp->inp_lport;
		in->insi_gencnt = inp->inp_gencnt;
		in->insi_flags = (uint32_t)inp->inp_flags;
		in->insi_flow = inp->inp_flow;
		in->insi_vflag = inp->inp_vflag & (INP_IPV4 | INP_IPV6);
		in->insi_ip_ttl = inp->inp_ip_ttl;
		if (family == AF_INET6) {
			memcpy(&in->insi_faddr.ina_6, &inp->in6p_faddr, sizeof(struct in6_addr));
			memcpy(&in->insi_laddr.ina_6, &inp->in6p_laddr, sizeof(struct in6_addr));
			in->insi_v6.in6_cksum = inp->in6p_cksum;
		} else {
			in->insi_faddr.ina_46.i46a_addr4 = inp->inp_faddr;
			in->insi_laddr.ina_46.i46a_addr4 = inp->inp_laddr;
			in->insi_v4.in4_tos = inp->inp_ip_tos;
		}
		if (s->soi_kind == 2 && (inp->inp_flags & INP_DROPPED) == 0 && intotcpcb(inp) != NULL) {
			struct tcpcb *tp = intotcpcb(inp);

			s->soi_proto.pri_tcp.tcpsi_state = tp->t_state;		/* TCPS_* are the TSI_S_* */
			s->soi_proto.pri_tcp.tcpsi_mss = (int)tp->t_maxseg;
			s->soi_proto.pri_tcp.tcpsi_tp = opaque(tp);
		}
		INP_RUNLOCK(inp);
	} else if (family == AF_UNIX) {
		struct darwin_un_sockinfo *un = &s->soi_proto.pri_un;

		s->soi_kind = 3;			/* SOCKINFO_UN */
		fill_unaddr(so, false, un->unsi_addr.ua_dummy);
		if (so->so_state & SS_ISCONNECTED)
			fill_unaddr(so, true, un->unsi_caddr.ua_dummy);
	}
}

static void
fill_pipe(struct file *fp, struct darwin_pipe_info *pi)
{
	struct pipe *pp = fp->f_data;

	memset(pi, 0, sizeof(*pi));
	pi->pipe_stat.vst_mode = S_IFIFO | 0600;
	pi->pipe_stat.vst_size = pp->pipe_buffer.cnt;
	pi->pipe_stat.vst_blksize = (int32_t)pp->pipe_buffer.size;
	pi->pipe_handle = opaque(pp);
	pi->pipe_peerhandle = opaque(pp->pipe_peer);
}

/* PROC_INFO_CALL_PIDFDINFO: one descriptor; p is held */
static int
pid_fdinfo(struct thread *td, struct proc *p, int flavor, int fd, char *ubuf, int bufsize)
{
	static const int size[] = { 0, sizeof(struct darwin_vnode_fdinfo), sizeof(struct darwin_vnode_fdinfowithpath), sizeof(struct darwin_socket_fdinfo),
	    sizeof(struct darwin_psem_fdinfo), sizeof(struct darwin_pshm_fdinfo), sizeof(struct darwin_pipe_fdinfo), sizeof(struct darwin_kqueue_fdinfo) };
	static const int want[] = { 0, FDTYPE_VNODE, FDTYPE_VNODE, FDTYPE_SOCKET, FDTYPE_PSEM, FDTYPE_PSHM, FDTYPE_PIPE, FDTYPE_KQUEUE };
	struct file *fp;
	struct darwin_proc_fileinfo fi;
	char *buf;
	int error;

	if (flavor < 1 || flavor > 7)
		return (EINVAL);
	if (bufsize < size[flavor])
		return (ENOMEM);
	if (fget_remote(td, p, fd, &fp) != 0)
		return (EBADF);
	if (fd_type(fp) != want[flavor]) {
		fdrop(fp, td);
		/* XNU: fp_get_ftype answers what the caller asked for is not there */
		return (want[flavor] == FDTYPE_SOCKET ? ENOTSOCK : EBADF);
	}
	fill_fileinfo(p, fd, fp, &fi);
	buf = malloc((size_t)size[flavor], M_DARWIN, M_WAITOK | M_ZERO);
	memcpy(buf, &fi, sizeof(fi));
	switch (flavor) {
	case 1:
		fill_vnode(td, fp->f_vnode, &((struct darwin_vnode_fdinfo *)buf)->pvi, NULL);
		break;
	case 2: {
		struct darwin_vnode_fdinfowithpath *v = (void *)buf;

		fill_vnode(td, fp->f_vnode, &v->pvip.vip_vi, v->pvip.vip_path);
		break;
	}
	case 3:
		fill_socket(fp, &((struct darwin_socket_fdinfo *)buf)->psi);
		break;
	case 4: {
		struct darwin_psem_info *s = &((struct darwin_psem_fdinfo *)buf)->pseminfo;
		struct ksem *ks = fp->f_data;

		s->psem_stat.vst_mode = ks->ks_mode;
		s->psem_stat.vst_uid = ks->ks_uid; s->psem_stat.vst_gid = ks->ks_gid;
		if (ks->ks_path != NULL)
			strlcpy(s->psem_name, ks->ks_path, sizeof(s->psem_name));
		break;
	}
	case 5: {
		struct darwin_pshm_info *s = &((struct darwin_pshm_fdinfo *)buf)->pshminfo;
		struct shmfd *shm = fp->f_data;

		s->pshm_stat.vst_mode = shm->shm_mode;
		s->pshm_stat.vst_uid = shm->shm_uid; s->pshm_stat.vst_gid = shm->shm_gid;
		s->pshm_stat.vst_size = shm->shm_size;
		if (shm->shm_path != NULL)
			strlcpy(s->pshm_name, shm->shm_path, sizeof(s->pshm_name));
		break;
	}
	case 6:
		fill_pipe(fp, &((struct darwin_pipe_fdinfo *)buf)->pipeinfo);
		break;
	case 7: {
		struct darwin_kqueue_info *k = &((struct darwin_kqueue_fdinfo *)buf)->kqueueinfo;
		struct kqueue *kq = fp->f_data;

		k->kq_stat.vst_mode = S_IFIFO;
		k->kq_stat.vst_size = kq->kq_count;
		k->kq_state = (uint32_t)kq->kq_state & 3;	/* KQ_SEL, KQ_SLEEP */
		k->kq_state |= 0x10;				/* PROC_KQUEUE_64 */
		break;
	}
	}
	fdrop(fp, td);
	error = copyout(buf, ubuf, (size_t)size[flavor]);
	if (error == 0)
		td->td_retval[0] = size[flavor];
	free(buf, M_DARWIN);
	return (error);
}

/* ---- memory regions ---- */

/* the region at ADDR, or the next one (the first with a file behind it when WANT_VNODE): its information and the vnode (referenced) */
static int
find_region(struct proc *p, uint64_t addr, bool want_vnode, struct darwin_proc_regioninfo *ri, struct vnode **vpp)
{
	struct vmspace *vms;
	struct vm_map_entry *e;
	vm_map_t map;
	uint64_t lo, hi;
	bool image;
	int error = EINVAL;

	*vpp = NULL;
	image = darwin_exec_image_range(p, &lo, &hi);
	if ((vms = vmspace_acquire_ref(p)) == NULL)
		return (EINVAL);
	map = &vms->vm_map;
	vm_map_lock_read(map);
	if (addr >= vm_map_max(map))
		goto out;
	if (!vm_map_lookup_entry(map, (vm_offset_t)addr, &e))
		e = vm_map_entry_succ(e);
	for (; e != &map->header; e = vm_map_entry_succ(e)) {
		vm_object_t chain[32], o;
		struct vnode *vp = NULL;
		int i, depth = 0, resident = 0;
		bool super, shared = (e->inheritance == VM_INHERIT_SHARE), anon = false;
		uint64_t swapped = 0;

		if (e->eflags & MAP_ENTRY_IS_SUB_MAP)
			continue;
		for (o = e->object.vm_object; o != NULL && depth < nitems(chain); o = o->backing_object) {
			VM_OBJECT_RLOCK(o);
			chain[depth++] = o;
		}
		if (depth > 0) {
			anon = (chain[0]->flags & OBJ_ANON) != 0;
			for (i = 0; i < depth && vp == NULL; i++)
				vp = vm_object_vnode(chain[i]);
			if (vp != NULL)
				vref(vp);
			if (anon && (chain[0]->flags & OBJ_SWAP) != 0)
				swapped = swap_pager_swapped_pages(chain[0]);
		}
		if (vp == NULL && image && e->start >= lo && e->start < hi && (vp = p->p_textvp) != NULL)
			vref(vp);
		if (want_vnode && vp == NULL) {
			for (i = depth - 1; i >= 0; i--)
				VM_OBJECT_RUNLOCK(chain[i]);
			continue;
		}
		if (depth > 0)
			kern_proc_vmmap_resident(map, e, &resident, &super);
		memset(ri, 0, sizeof(*ri));
		ri->pri_protection = e->protection & VM_PROT_ALL;
		ri->pri_max_protection = e->max_protection & VM_PROT_ALL;
		ri->pri_inheritance = e->inheritance;
		ri->pri_offset = e->offset;
		ri->pri_user_wired_count = e->wired_count;
		ri->pri_pages_resident = (uint32_t)resident;
		ri->pri_pages_swapped_out = (uint32_t)swapped;
		ri->pri_address = e->start;
		ri->pri_size = e->end - e->start;
		if (depth == 0)
			ri->pri_share_mode = SM_EMPTY;
		else {
			ri->pri_ref_count = (uint32_t)chain[0]->ref_count;
			ri->pri_shadow_depth = (uint32_t)depth - 1;
			ri->pri_obj_id = (uint32_t)opaque(chain[depth - 1]);
			if (!anon && (e->eflags & MAP_ENTRY_COW) == 0)
				shared = true;			/* a shared mapping of a file */
			ri->pri_share_mode = (e->eflags & MAP_ENTRY_COW) != 0 ? SM_COW : shared ? SM_SHARED : SM_PRIVATE;
		}
		if (shared)
			ri->pri_flags |= 2;			/* PROC_REGION_SHARED */
		if (ri->pri_share_mode == SM_PRIVATE || (ri->pri_share_mode == SM_COW && anon))
			ri->pri_private_pages_resident = ri->pri_pages_resident;
		else
			ri->pri_shared_pages_resident = ri->pri_pages_resident;
		for (i = depth - 1; i >= 0; i--)
			VM_OBJECT_RUNLOCK(chain[i]);
		*vpp = vp;
		error = 0;
		break;
	}
out:
	vm_map_unlock_read(map);
	vmspace_free(vms);
	return (error);
}

static int
pid_region(struct thread *td, struct proc *p, int flavor, uint64_t addr, char *ubuf)
{
	struct darwin_proc_regionwithpathinfo *r;
	struct vnode *vp;
	size_t len;
	int error;

	r = malloc(sizeof(*r), M_DARWIN, M_WAITOK | M_ZERO);
	error = find_region(p, addr, flavor == PI_REGIONPATH_INFO2, &r->prp_prinfo, &vp);
	if (error == 0 && flavor == PI_REGIONPATH) {		/* struct proc_regionpath: address, length, path; only of a file */
		struct darwin_proc_regionpath *rp = malloc(sizeof(*rp), M_DARWIN, M_WAITOK | M_ZERO);
		struct darwin_vnode_info vi;

		if (vp == NULL)
			error = EINVAL;
		else {
			rp->prpo_addr = r->prp_prinfo.pri_address;
			rp->prpo_regionlength = r->prp_prinfo.pri_size;
			fill_vnode(td, vp, &vi, rp->prpo_path);
			if ((error = copyout(rp, ubuf, sizeof(*rp))) == 0)
				td->td_retval[0] = sizeof(*rp);
		}
		free(rp, M_DARWIN);
	} else if (error == 0) {
		if (flavor != PI_REGION && vp != NULL)
			fill_vnode(td, vp, &r->prp_vip.vip_vi, r->prp_vip.vip_path);
		len = flavor == PI_REGION ? sizeof(r->prp_prinfo) : sizeof(*r);
		if ((error = copyout(r, ubuf, len)) == 0)
			td->td_retval[0] = len;
	}
	if (vp != NULL)
		vrele(vp);
	free(r, M_DARWIN);
	return (error);
}

/* ---- threads ---- */

static void
fill_threadinfo(const struct darwin_thstat *t, struct darwin_proc_threadinfo *ti)
{
	memset(ti, 0, sizeof(*ti));
	ti->pth_user_time = t->user_ns;
	ti->pth_system_time = t->system_ns;
	ti->pth_cpu_usage = t->cpu_usage;
	ti->pth_policy = 1;
	ti->pth_run_state = t->run_state;
	ti->pth_curpri = t->priority;
	ti->pth_priority = t->priority;
	ti->pth_maxpriority = DARWIN_MAXPRI_USER;
	memcpy(ti->pth_name, t->name, sizeof(ti->pth_name));
}

static int
pid_thread(struct thread *td, struct proc *p, int flavor, uint64_t arg, char *ubuf, int bufsize)
{
	struct darwin_proc_threadwithpathinfo *tp;
	struct darwin_thstat *th;
	int i, n, error = 0;
	size_t len;

	th = darwin_thread_stats(p, &n);
	if (flavor == PI_LISTTHREADS || flavor == PI_LISTTHREADIDS) {	/* thread handles (what pthread_self is in that process), or thread ids */
		uint64_t *ids = malloc((size_t)MAX(n, 1) * 8, M_DARWIN, M_WAITOK);
		int m = MIN(n, bufsize / 8);

		for (i = 0; i < n; i++)
			ids[i] = flavor == PI_LISTTHREADS && th[i].handle != 0 ? th[i].handle : th[i].tid;
		if ((error = copyout(ids, ubuf, (size_t)m * 8)) == 0)
			td->td_retval[0] = m * 8;
		free(ids, M_DARWIN);
		free(th, M_DARWIN);
		return (error);
	}
	for (i = 0; i < n; i++)
		if ((flavor == PI_THREADID64 ? th[i].tid : th[i].handle != 0 ? th[i].handle : th[i].tid) == arg)
			break;
	if (i == n) {
		free(th, M_DARWIN);
		return (ESRCH);
	}
	tp = malloc(sizeof(*tp), M_DARWIN, M_WAITOK | M_ZERO);
	fill_threadinfo(&th[i], &tp->pt);		/* (no thread here has a current directory of its own: the path stays empty) */
	len = flavor == PI_THREADPATH ? sizeof(*tp) : sizeof(tp->pt);
	if ((error = copyout(tp, ubuf, len)) == 0)
		td->td_retval[0] = len;
	free(tp, M_DARWIN);
	free(th, M_DARWIN);
	return (error);
}

/* ---- current directory ---- */

static int
pid_vnodepath(struct thread *td, struct proc *p, char *ubuf)
{
	struct darwin_proc_vnodepathinfo *v;
	struct pwd *pwd;
	struct vnode *cdir, *rdir;
	int error;

	v = malloc(sizeof(*v), M_DARWIN, M_WAITOK | M_ZERO);
	pwd = pwd_hold_proc(p);
	cdir = pwd->pwd_cdir;
	rdir = pwd->pwd_rdir;
	if (cdir != NULL)
		fill_vnode(td, cdir, &v->pvi_cdir.vip_vi, v->pvi_cdir.vip_path);
	if (rdir != NULL && rdir != rootvnode)		/* a root directory of its own (chroot) only */
		fill_vnode(td, rdir, &v->pvi_rdir.vip_vi, v->pvi_rdir.vip_path);
	pwd_drop(pwd);
	if ((error = copyout(v, ubuf, sizeof(*v))) == 0)
		td->td_retval[0] = sizeof(*v);
	free(v, M_DARWIN);
	return (error);
}

static int
pid_path(struct thread *td, int pid, char *ubuf, int bufsize)
{
	char *path = malloc(MAXPATHLEN, M_DARWIN, M_WAITOK | M_ZERO);
	size_t plen = MAXPATHLEN;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, pid }, error;

	if (kernel_sysctl(td, mib, 4, path, &plen, NULL, 0, &plen, 0) != 0 || path[0] == 0)
		error = ESRCH;
	else if (bufsize <= (int)strlen(path))
		error = ENOMEM;
	else if ((error = copyout(path, ubuf, strlen(path) + 1)) == 0)
		td->td_retval[0] = strlen(path);
	free(path, M_DARWIN);
	return (error);
}

/* ---- the calls ---- */

/* the size that the buffer must have (XNU proc_pidinfo); -1: no such flavor */
static int
pidinfo_size(int flavor)
{
	switch (flavor) {
	case PI_LISTFDS: return (sizeof(struct darwin_proc_fdinfo));
	case PI_TASKALL: return (sizeof(struct darwin_proc_taskallinfo));
	case PI_BSD: return (sizeof(struct darwin_proc_bsdinfo));
	case PI_TASK: return (sizeof(struct darwin_proc_taskinfo));
	case PI_THREAD: case PI_THREADID64: return (sizeof(struct darwin_proc_threadinfo));
	case PI_LISTTHREADS: case PI_LISTTHREADIDS: return (8);
	case PI_REGION: return (sizeof(struct darwin_proc_regioninfo));
	case PI_REGIONPATH_INFO: case PI_REGIONPATH_INFO2: return (sizeof(struct darwin_proc_regionwithpathinfo));
	case PI_REGIONPATH: return (sizeof(struct darwin_proc_regionpath));
	case PI_VNODEPATH: return (sizeof(struct darwin_proc_vnodepathinfo));
	case PI_THREADPATH: return (sizeof(struct darwin_proc_threadwithpathinfo));
	case PI_PATH: return (MAXPATHLEN);
	case PI_SHORTBSD: return (sizeof(struct darwin_proc_bsdshortinfo));
	case PI_UNIQID: return (sizeof(struct uniqid));
	case PI_BSD_UNIQID: return (sizeof(struct darwin_proc_bsdinfo) + sizeof(struct uniqid));
	case PI_ARCH: return (sizeof(struct darwin_proc_archinfo));
	default: return (-1);
	}
}

/* XNU: only the process's own user and root, except for what ps and friends show of any process */
static int
may_ask(struct thread *td, struct proc *p, int callnum, int flavor)
{
	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (p_cansee(td, p) != 0)
		return (ESRCH);
	if (callnum == CALL_PIDINFO && (flavor == PI_SHORTBSD || flavor == PI_UNIQID || flavor == PI_PATH))
		return (0);
	if (td->td_ucred->cr_uid != 0 && p->p_ucred->cr_uid != td->td_ucred->cr_uid)
		return (EPERM);
	return (0);
}

static int
pid_call(struct thread *td, int callnum, int pid, int flavor, uint64_t arg, char *ubuf, int bufsize)
{
	struct proc *p;
	int error = 0, need = 0;

	if (callnum == CALL_PIDINFO) {
		if ((need = pidinfo_size(flavor)) < 0)
			return (EINVAL);
		/* a NULL buffer asks how large the list may get */
		if (!(ubuf == NULL && (flavor == PI_LISTFDS || flavor == PI_LISTTHREADS)) && bufsize < need && flavor != PI_PATH)
			return (ENOMEM);
	}
	if (callnum == CALL_PIDRUSAGE && (flavor < 0 || flavor > 6))
		return (EINVAL);
	if ((p = pfind(pid)) == NULL)
		return (ESRCH);
	if ((error = may_ask(td, p, callnum, flavor)) != 0) {
		PROC_UNLOCK(p);
		return (error);
	}
	/* a dead process has its BSD information only, and only when asked for (arg) */
	if (p->p_state != PRS_NORMAL || (p->p_flag & P_WEXIT) != 0) {
		struct darwin_proc_bsdinfo b;
		struct darwin_proc_bsdshortinfo sh;

		error = ESRCH;
		if (callnum == CALL_PIDINFO && arg != 0 && flavor == PI_BSD) {
			fill_bsdinfo(p, &b);
			PROC_UNLOCK(p);
			if ((error = copyout(&b, ubuf, sizeof(b))) == 0)
				td->td_retval[0] = sizeof(b);
		} else if (callnum == CALL_PIDINFO && arg != 0 && flavor == PI_SHORTBSD) {
			fill_shortinfo(p, &sh);
			PROC_UNLOCK(p);
			if ((error = copyout(&sh, ubuf, sizeof(sh))) == 0)
				td->td_retval[0] = sizeof(sh);
		} else
			PROC_UNLOCK(p);
		return (error);
	}
	_PHOLD(p);
	PROC_UNLOCK(p);

	if (callnum == CALL_PIDFDINFO) {
		error = pid_fdinfo(td, p, flavor, (int)arg, ubuf, bufsize);
	} else if (callnum == CALL_PIDRUSAGE) {
		static const size_t len[] = { 96, 144, 160, 232, 296, 304, 464 };	/* rusage_info_v0 .. v6: each begins with the one before */
		struct darwin_rusage_info r;
		struct darwin_taskstat ts;
		struct darwin_vmstat vm;
		struct timeval start;
		struct rusage cru;

		memset(&r, 0, sizeof(r));
		darwin_exe_uuid(p, r.ri_uuid);
		darwin_task_stats(p, &ts);
		darwin_vm_stats(p, &vm);
		memset(&cru, 0, sizeof(cru));
		PROC_LOCK(p);
		start_time(p, &start, &r.ri_proc_start_abstime);
		if (p->p_stats != NULL)
			cru = p->p_stats->p_cru;
		PROC_UNLOCK(p);
		r.ri_user_time = ts.user_ns; r.ri_system_time = ts.system_ns;
		r.ri_pageins = ts.pageins;
		r.ri_resident_size = vm.resident;
		r.ri_phys_footprint = vm.internal + vm.compressed;
		r.ri_lifetime_max_phys_footprint = r.ri_interval_max_phys_footprint = r.ri_phys_footprint;
		r.ri_child_user_time = ts.child_user_ns; r.ri_child_system_time = ts.child_system_ns;
		r.ri_child_pageins = (uint64_t)cru.ru_majflt;
		if ((error = copyout(&r, ubuf, len[flavor])) == 0)
			td->td_retval[0] = 0;
	} else
		switch (flavor) {
		case PI_LISTFDS: {
			struct fdlist l = { NULL, 0, 0 };

			if (ubuf == NULL) {
				(void)fget_remote_foreach(td, p, fdlist_one, &l);
				td->td_retval[0] = (l.n + 20) * sizeof(struct darwin_proc_fdinfo);
				break;
			}
			l.cap = MIN(bufsize / (int)sizeof(struct darwin_proc_fdinfo), maxfilesperproc);
			l.e = malloc((size_t)l.cap * sizeof(*l.e), M_DARWIN, M_WAITOK);
			(void)fget_remote_foreach(td, p, fdlist_one, &l);
			l.n = MIN(l.n, l.cap);
			if ((error = copyout(l.e, ubuf, (size_t)l.n * sizeof(*l.e))) == 0)
				td->td_retval[0] = l.n * sizeof(*l.e);
			free(l.e, M_DARWIN);
			break;
		}
		case PI_BSD: case PI_SHORTBSD: case PI_TASKALL: case PI_TASK: case PI_UNIQID: case PI_BSD_UNIQID: case PI_ARCH: {
			union {
				struct darwin_proc_bsdinfo bsd;
				struct darwin_proc_bsdshortinfo sh;
				struct darwin_proc_taskinfo task;
				struct darwin_proc_taskallinfo all;
				struct darwin_proc_archinfo arch;
				struct uniqid uid;
				struct { struct darwin_proc_bsdinfo bsd; struct uniqid uid; } bu;
			} *u = malloc(sizeof(*u), M_DARWIN, M_WAITOK | M_ZERO);

			if (flavor == PI_BSD || flavor == PI_TASKALL || flavor == PI_BSD_UNIQID) {
				PROC_LOCK(p);
				fill_bsdinfo(p, &u->bsd);
				PROC_UNLOCK(p);
			}
			if (flavor == PI_SHORTBSD) {
				PROC_LOCK(p);
				fill_shortinfo(p, &u->sh);
				PROC_UNLOCK(p);
			} else if (flavor == PI_TASK)
				fill_taskinfo(p, &u->task);
			else if (flavor == PI_TASKALL)
				fill_taskinfo(p, &u->all.ptinfo);
			else if (flavor == PI_UNIQID)
				fill_uniqid(td, p, &u->uid);
			else if (flavor == PI_BSD_UNIQID)
				fill_uniqid(td, p, &u->bu.uid);
			else if (flavor == PI_ARCH) {
#if defined(__amd64__)
				u->arch.p_cputype = 0x01000007;
				u->arch.p_cpusubtype = darwin_cpuinfo()->cpuid_cpu_subtype;
#else
				u->arch.p_cputype = 0x0100000c;
#endif
			}
			if ((error = copyout(u, ubuf, (size_t)need)) == 0)
				td->td_retval[0] = need;
			free(u, M_DARWIN);
			break;
		}
		case PI_LISTTHREADS:
			if (ubuf == NULL) {
				PROC_LOCK(p);
				td->td_retval[0] = (p->p_numthreads + 10) * 8;
				PROC_UNLOCK(p);
				break;
			}
			/* FALLTHROUGH */
		case PI_LISTTHREADIDS: case PI_THREAD: case PI_THREADID64: case PI_THREADPATH:
			error = pid_thread(td, p, flavor, arg, ubuf, bufsize);
			break;
		case PI_REGION: case PI_REGIONPATH_INFO: case PI_REGIONPATH_INFO2: case PI_REGIONPATH:
			error = pid_region(td, p, flavor, arg, ubuf);
			break;
		case PI_VNODEPATH:
			error = pid_vnodepath(td, p, ubuf);
			break;
		case PI_PATH:
			error = pid_path(td, pid, ubuf, bufsize);
			break;
		}
	PRELE(p);
	return (error);
}

static int
darwin_proc_info(struct thread *td, struct darwin_args *uap)
{
	int callnum = (int)uap->a[0], pid = (int)uap->a[1], flavor = (int)uap->a[2];
	uint64_t arg = (uint64_t)uap->a[3];
	char *ubuf = (char *)uap->a[4];
	int bufsize = (int)uap->a[5];

	switch (callnum) {
	case CALL_LISTPIDS:				/* (type, typeinfo) */
		return (list_pids(td, (uint32_t)pid, (uint32_t)flavor, ubuf, bufsize));
	case CALL_PIDINFO: case CALL_PIDFDINFO: case CALL_PIDRUSAGE:
		return (pid_call(td, callnum, pid, flavor, arg, ubuf, MAX(bufsize, 0)));
	case CALL_DIRTYCONTROL:				/* (flavor: track 1, set 2, get 3, clear 4): libproc's proc_track_dirty and friends.  There is no jetsam to tell, so the state is not
							 * kept and "get" answers 0; libxpc's xpc_track_activity() aborts the daemon (accountsd) unless track answers success */
		if (flavor < 1 || flavor > 4)
			return (EINVAL);
		if (pid != td->td_proc->p_pid && td->td_ucred->cr_uid != 0)
			return (EPERM);
		td->td_retval[0] = 0;
		return (0);
	case CALL_SET_DYLD_IMAGES:			/* (buffer, size): the caller's own process only */
		if (pid != td->td_proc->p_pid)
			return (EINVAL);
		td->td_retval[0] = 0;
		return (darwin_set_dyld_info(td->td_proc, (uint64_t)uap->a[4], (uint64_t)(uint32_t)uap->a[5]));
	case CALL_SETCONTROL:
		if (flavor == 2) {		/* PROC_SELFSET_THREADNAME (buffer, size): pthread_setname_np. At most 63 bytes (XNU); FreeBSD keeps MAXCOMLEN of them */
			char tn[64];
			size_t n = (size_t)uap->a[5];
			int error;

			if (pid != td->td_proc->p_pid)
				return (EINVAL);
			if (n > sizeof(tn) - 1)
				return (ENAMETOOLONG);
			if (n != 0 && (error = copyin(ubuf, tn, n)) != 0)
				return (error);
			tn[n] = '\0';
			strlcpy(td->td_name, tn, sizeof(td->td_name));
			td->td_retval[0] = 0;
			return (0);
		}
		return (ENOTSUP);
	default:
		return (ENOTSUP);		/* kernmsgbuf, fileports, coalitions, dynamic kqueues ... are not here */
	}
}

/* proc_info_extended_id(callnum, pid, flavor, flags, arg, buffer, buffersize, uniqueid): proc_info with the flags and the unique id of the process that is meant (libproc checks it: a pid that was reused); the id is not checked here */
static int
darwin_proc_info_ext(struct thread *td, struct darwin_args *uap)
{
	struct darwin_args u2 = *uap;

	u2.a[3] = uap->a[4]; u2.a[4] = uap->a[5]; u2.a[5] = uap->a[6];
	return (darwin_proc_info(td, &u2));
}

void
darwin_procinfo_syscalls_init(void)
{
	arc4random_buf(&opaque_cookie, sizeof(opaque_cookie));
	darwin_sysent[336] = (struct sysent){ .sy_narg = 6, .sy_call = (sy_call_t *)darwin_proc_info, .sy_auevent = AUE_PROCINFO, .sy_thrcnt = SY_THR_STATIC };
	darwin_syscallnames[336] = "proc_info";
	darwin_sysent[545] = (struct sysent){ .sy_narg = 8, .sy_call = (sy_call_t *)darwin_proc_info_ext, .sy_auevent = AUE_PROCINFO, .sy_thrcnt = SY_THR_STATIC };
	darwin_syscallnames[545] = "proc_info_extended_id";
}
