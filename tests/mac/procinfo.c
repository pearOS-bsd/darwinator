/*
 * libproc (proc_info): processes, open files, current directory, threads, memory regions, resource usage: what macOS 26.7.2 answers.  The same binary runs on a Mac and on darwinator.
 *   cc -O1 -o procinfo tests/mac/procinfo.c && ./procinfo
 */
#include <sys/types.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (errno %d)\n", errno); } } while (0)

static volatile int stop;
static void *spin(void *a) { pthread_setname_np("spinner"); while (!stop) {} return 0; }
static void *sleeper(void *a) { pthread_setname_np("sleeper"); while (!stop) sleep(1); return 0; }

static int
has(const int *p, int n, int v)
{
	for (int i = 0; i < n; i++)
		if (p[i] == v)
			return 1;
	return 0;
}

static void
lists(pid_t child)
{
	static int pids[8192];
	int n;

	n = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
	CHECK(n > (int)sizeof(int), "size asked: %d", n);
	n = proc_listpids(PROC_ALL_PIDS, 0, pids, sizeof(pids)) / (int)sizeof(int);
	CHECK(has(pids, n, getpid()) && has(pids, n, child) && has(pids, n, 1), "all: %d", n);
	n = proc_listpids(PROC_PPID_ONLY, getpid(), pids, sizeof(pids)) / (int)sizeof(int);
	CHECK(n == 1 && pids[0] == child, "children: %d", n);
	n = proc_listpids(PROC_PGRP_ONLY, getpgrp(), pids, sizeof(pids)) / (int)sizeof(int);
	CHECK(has(pids, n, getpid()) && has(pids, n, child) && !has(pids, n, 1), "group: %d", n);
	n = proc_listpids(PROC_UID_ONLY, getuid(), pids, sizeof(pids)) / (int)sizeof(int);
	CHECK(has(pids, n, getpid()) && (getuid() == 0 || !has(pids, n, 1)), "uid: %d", n);
	n = proc_listpids(PROC_RUID_ONLY, getuid(), pids, sizeof(pids)) / (int)sizeof(int);
	CHECK(has(pids, n, getpid()) && (getuid() == 0 || !has(pids, n, 1)), "ruid: %d", n);
	n = proc_listallpids(pids, sizeof(pids));
	CHECK(has(pids, n, getpid()), "listallpids: %d", n);
	n = proc_listchildpids(getpid(), pids, sizeof(pids));
	CHECK(n == 1 && pids[0] == child, "listchildpids: %d", n);
}

static void
bsd(pid_t child)
{
	struct proc_bsdinfo b;
	struct proc_bsdshortinfo sh;
	struct proc_taskallinfo all;
	char path[PROC_PIDPATHINFO_MAXSIZE], name[64];
	int n;

	n = proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &b, sizeof(b));
	CHECK(n == 136 && b.pbi_pid == (uint32_t)getpid() && b.pbi_ppid == (uint32_t)getppid() && b.pbi_uid == getuid() && b.pbi_ruid == getuid() && b.pbi_pgid == (uint32_t)getpgrp(), "bsdinfo %d", n);
	CHECK(b.pbi_status == 2 && strcmp(b.pbi_comm, "procinfo") == 0 && strcmp(b.pbi_name, "procinfo") == 0, "bsdinfo status %u comm %s name %s", b.pbi_status, b.pbi_comm, b.pbi_name);
	CHECK((b.pbi_flags & (PROC_FLAG_LP64 | PROC_FLAG_SYSTEM)) == PROC_FLAG_LP64 && b.pbi_nfiles >= 3 && b.pbi_start_tvsec > 1000000000, "bsdinfo flags %#x nfiles %u", b.pbi_flags, b.pbi_nfiles);
	n = proc_pidinfo(child, PROC_PIDT_SHORTBSDINFO, 0, &sh, sizeof(sh));
	CHECK(n == 64 && sh.pbsi_pid == (uint32_t)child && sh.pbsi_ppid == (uint32_t)getpid() && sh.pbsi_uid == getuid(), "short %d", n);
	n = proc_pidinfo(getpid(), PROC_PIDTASKALLINFO, 0, &all, sizeof(all));
	CHECK(n == 232 && all.pbsd.pbi_pid == (uint32_t)getpid(), "taskall %d", n);
	CHECK(all.ptinfo.pti_virtual_size > all.ptinfo.pti_resident_size && all.ptinfo.pti_resident_size > 100000, "taskall sizes %llu %llu", all.ptinfo.pti_virtual_size, all.ptinfo.pti_resident_size);
	CHECK(all.ptinfo.pti_threadnum == 3 && all.ptinfo.pti_numrunning >= 1 && all.ptinfo.pti_policy == 1 && all.ptinfo.pti_priority > 0, "taskall threads %d running %d policy %d prio %d",
	    all.ptinfo.pti_threadnum, all.ptinfo.pti_numrunning, all.ptinfo.pti_policy, all.ptinfo.pti_priority);
	CHECK(all.ptinfo.pti_total_user > 100000000ULL && all.ptinfo.pti_threads_user > 100000000ULL, "taskall times %llu %llu", all.ptinfo.pti_total_user, all.ptinfo.pti_threads_user);
	CHECK(all.ptinfo.pti_faults > 0 && all.ptinfo.pti_csw > 0, "taskall faults %d csw %d", all.ptinfo.pti_faults, all.ptinfo.pti_csw);
	CHECK(proc_pidpath(getpid(), path, sizeof(path)) > 0 && strstr(path, "/procinfo"), "pidpath %s", path);
	CHECK(proc_name(getpid(), name, sizeof(name)) == 8 && strcmp(name, "procinfo") == 0, "proc_name %s", name);
	errno = 0;
	n = proc_pidinfo(99999, PROC_PIDTBSDINFO, 0, &b, sizeof(b));
	CHECK(n == 0 && errno == ESRCH, "no process: %d", n);
	errno = 0;
	n = proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &b, 100);
	CHECK(n == 0 && errno == ENOMEM, "short buffer: %d", n);
	errno = 0;
	n = proc_pidinfo(getpid(), 99, 0, &b, sizeof(b));
	CHECK(n == 0 && errno == EINVAL, "no flavor: %d", n);
	if (getuid() != 0) {
		errno = 0;
		n = proc_pidinfo(1, PROC_PIDTBSDINFO, 0, &b, sizeof(b));
		CHECK(n == 0 && errno == EPERM, "other user's process: %d", n);
		n = proc_pidinfo(1, PROC_PIDT_SHORTBSDINFO, 0, &sh, sizeof(sh));
		CHECK(n == 64 && sh.pbsi_pid == 1, "other user's short info: %d", n);
		CHECK(proc_pidpath(1, path, sizeof(path)) > 0 && (strstr(path, "launchd") || strcmp(path, "/sbin/init") == 0 /* a FreeBSD test machine */), "other user's path: %s", path);
	}
}

static void
threads(void)
{
	uint64_t ids[32], tid;
	struct proc_threadinfo ti;
	struct proc_threadwithpathinfo tp;
	int n, i, spinner = -1, sleeping = 0, self = 0;
	pthread_t s = pthread_self();

	n = proc_pidinfo(getpid(), PROC_PIDLISTTHREADS, 0, ids, sizeof(ids)) / (int)sizeof(ids[0]);
	CHECK(n == 3, "threads: %d", n);
	for (i = 0; i < n; i++) {
		int r = proc_pidinfo(getpid(), PROC_PIDTHREADINFO, ids[i], &ti, sizeof(ti));

		CHECK(r == (int)sizeof(ti) && ti.pth_policy == 1 && ti.pth_maxpriority >= ti.pth_priority && ti.pth_priority > 0, "threadinfo %d: %d policy %d", i, r, ti.pth_policy);
		if (strcmp(ti.pth_name, "spinner") == 0) {
			spinner = i;
			CHECK(ti.pth_run_state == 1 && ti.pth_user_time > 100000000ULL && ti.pth_cpu_usage > 100, "spinner: state %d time %llu cpu %d", ti.pth_run_state, ti.pth_user_time, ti.pth_cpu_usage);
		} else if (strcmp(ti.pth_name, "sleeper") == 0) {
			sleeping = 1;
			CHECK(ti.pth_run_state == 3, "sleeper state %d", ti.pth_run_state);
		} else
			self = ti.pth_run_state == 1;
	}
	CHECK(spinner >= 0 && sleeping && self, "threads by name: %d %d %d", spinner, sleeping, self);
	errno = 0;
	CHECK(proc_pidinfo(getpid(), PROC_PIDTHREADINFO, 1, &ti, sizeof(ti)) == 0 && errno == ESRCH, "no such thread");
	pthread_threadid_np(s, &tid);
	n = proc_pidinfo(getpid(), 15 /* PROC_PIDTHREADID64INFO */, tid, &ti, sizeof(ti));
	CHECK(n == (int)sizeof(ti) && ti.pth_run_state == 1, "by thread id: %d", n);
	n = proc_pidinfo(getpid(), PROC_PIDTHREADPATHINFO, ids[0], &tp, sizeof(tp));
	CHECK(n == (int)sizeof(tp) && tp.pt.pth_policy == 1 && tp.pvip.vip_path[0] == 0, "thread path: %d '%s'", n, tp.pvip.vip_path);
}

static void
cwd(const char *dir)
{
	struct proc_vnodepathinfo v;
	struct stat sb;
	int n = proc_pidinfo(getpid(), PROC_PIDVNODEPATHINFO, 0, &v, sizeof(v));

	stat(".", &sb);
	CHECK(n == (int)sizeof(v) && strcmp(v.pvi_cdir.vip_path, dir) == 0, "cwd: %d '%s' (%s)", n, v.pvi_cdir.vip_path, dir);
	CHECK(v.pvi_cdir.vip_vi.vi_type == 2 /* VDIR */ && v.pvi_cdir.vip_vi.vi_stat.vst_ino == sb.st_ino && v.pvi_cdir.vip_vi.vi_stat.vst_dev == (uint32_t)sb.st_dev && S_ISDIR(v.pvi_cdir.vip_vi.vi_stat.vst_mode),
	    "cwd vnode: type %d ino %llu/%llu dev %#x/%#x", v.pvi_cdir.vip_vi.vi_type, v.pvi_cdir.vip_vi.vi_stat.vst_ino, sb.st_ino, v.pvi_cdir.vip_vi.vi_stat.vst_dev, sb.st_dev);
	CHECK(v.pvi_rdir.vip_path[0] == 0, "root directory: '%s'", v.pvi_rdir.vip_path);
}

static int
fdtype(const struct proc_fdinfo *f, int n, int fd)
{
	for (int i = 0; i < n; i++)
		if (f[i].proc_fd == fd)
			return (int)f[i].proc_fdtype;
	return -1;
}

static void
files(const char *dir)
{
	char file[1100], upath[108];
	struct proc_fdinfo f[256];
	struct vnode_fdinfowithpath vp;
	struct vnode_fdinfo vn;
	struct socket_fdinfo so;
	struct pipe_fdinfo pi;
	struct kqueue_fdinfo kq;
	struct psem_fdinfo se;
	struct pshm_fdinfo sh;
	struct sockaddr_in a, ca;
	struct sockaddr_un un;
	struct stat sb;
	socklen_t len;
	sem_t *sem;
	int fd, l, c, acc, u, us, p[2], q, shm, n, r, on = 1;

	snprintf(file, sizeof(file), "%s/file", dir);
	fd = open(file, O_RDWR | O_CREAT | O_APPEND, 0644);
	write(fd, "0123456789", 10);
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	l = socket(AF_INET, SOCK_STREAM, 0);
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	memset(&a, 0, sizeof(a)); a.sin_len = sizeof(a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bind(l, (void *)&a, sizeof(a)); listen(l, 5);
	len = sizeof(a); getsockname(l, (void *)&a, &len);
	c = socket(AF_INET, SOCK_STREAM, 0);
	connect(c, (void *)&a, sizeof(a));
	acc = accept(l, 0, 0);
	write(c, "abc", 3);
	len = sizeof(ca); getsockname(c, (void *)&ca, &len);
	u = socket(AF_INET, SOCK_DGRAM, 0);
	snprintf(upath, sizeof(upath), "/tmp/procinfo.%d", getpid());
	unlink(upath);
	us = socket(AF_UNIX, SOCK_STREAM, 0);
	memset(&un, 0, sizeof(un)); un.sun_family = AF_UNIX; strlcpy(un.sun_path, upath, sizeof(un.sun_path)); un.sun_len = SUN_LEN(&un);
	bind(us, (void *)&un, SUN_LEN(&un)); listen(us, 2);
	pipe(p);
	write(p[1], "xy", 2);
	q = kqueue();
	sem_unlink("/procinfo.sem");
	sem = sem_open("/procinfo.sem", O_CREAT, 0600, 1);
	shm_unlink("/procinfo.shm");
	shm = shm_open("/procinfo.shm", O_CREAT | O_RDWR, 0600);
	ftruncate(shm, 8192);

	n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
	CHECK(n >= 12 * (int)sizeof(f[0]), "fd list size: %d", n);
	n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, f, sizeof(f)) / (int)sizeof(f[0]);
	CHECK(fdtype(f, n, fd) == PROX_FDTYPE_VNODE && fdtype(f, n, l) == PROX_FDTYPE_SOCKET && fdtype(f, n, p[0]) == PROX_FDTYPE_PIPE && fdtype(f, n, q) == PROX_FDTYPE_KQUEUE && fdtype(f, n, us) == PROX_FDTYPE_SOCKET,
	    "fd types: %d", n);
	CHECK(fdtype(f, n, shm) == PROX_FDTYPE_PSHM, "shm type %d", fdtype(f, n, shm));

	r = proc_pidfdinfo(getpid(), fd, PROC_PIDFDVNODEPATHINFO, &vp, sizeof(vp));
	stat(file, &sb);
	CHECK(r == (int)sizeof(vp) && strstr(vp.pvip.vip_path, "/file") && strncmp(vp.pvip.vip_path, dir, strlen(dir)) == 0, "file path: %d '%s'", r, vp.pvip.vip_path);
	CHECK((vp.pfi.fi_openflags & 0xffff) == (3 /* FREAD | FWRITE */ | O_APPEND) && vp.pfi.fi_offset == 10 && vp.pfi.fi_type == PROX_FDTYPE_VNODE && vp.pfi.fi_status == PROC_FP_CLEXEC, "file info: flags %#x offset %lld type %d status %#x",
	    vp.pfi.fi_openflags, vp.pfi.fi_offset, vp.pfi.fi_type, vp.pfi.fi_status);
	CHECK(vp.pvip.vip_vi.vi_type == 1 /* VREG */ && vp.pvip.vip_vi.vi_stat.vst_size == 10 && vp.pvip.vip_vi.vi_stat.vst_ino == sb.st_ino && vp.pvip.vip_vi.vi_stat.vst_uid == getuid(), "file vnode");
	r = proc_pidfdinfo(getpid(), fd, PROC_PIDFDVNODEINFO, &vn, sizeof(vn));
	CHECK(r == (int)sizeof(vn) && vn.pvi.vi_stat.vst_ino == sb.st_ino, "vnode info %d", r);
	errno = 0;
	CHECK(proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &so, sizeof(so)) == 0 && errno == ENOTSOCK, "file is no socket");
	errno = 0;
	CHECK(proc_pidfdinfo(getpid(), 200, PROC_PIDFDVNODEINFO, &vn, sizeof(vn)) == 0 && errno == EBADF, "closed descriptor");
	errno = 0;
	CHECK(proc_pidfdinfo(getpid(), p[0], PROC_PIDFDVNODEINFO, &vn, sizeof(vn)) == 0 && errno == EBADF, "pipe is no vnode");

	r = proc_pidfdinfo(getpid(), l, PROC_PIDFDSOCKETINFO, &so, sizeof(so));
	CHECK(r == (int)sizeof(so) && so.psi.soi_family == AF_INET && so.psi.soi_type == SOCK_STREAM && so.psi.soi_protocol == IPPROTO_TCP && so.psi.soi_kind == SOCKINFO_TCP, "listener: %d kind %d", r, so.psi.soi_kind);
	CHECK(so.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN && so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport == a.sin_port && so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport == 0 &&
	    so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag == INI_IPV4 && so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr == a.sin_addr.s_addr, "listener state %d port %d/%d vflag %d",
	    so.psi.soi_proto.pri_tcp.tcpsi_state, so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport, a.sin_port, so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag);
	CHECK(so.psi.soi_qlimit == 5 && (so.psi.soi_options & SO_ACCEPTCONN), "listener qlimit %d options %#x", so.psi.soi_qlimit, so.psi.soi_options);
	r = proc_pidfdinfo(getpid(), c, PROC_PIDFDSOCKETINFO, &so, sizeof(so));
	CHECK(so.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_ESTABLISHED && so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport == ca.sin_port && so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport == a.sin_port &&
	    so.psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4.s_addr == a.sin_addr.s_addr && (so.psi.soi_state & SOI_S_ISCONNECTED) && so.psi.soi_proto.pri_tcp.tcpsi_mss > 0, "client state %d %#x mss %d",
	    so.psi.soi_proto.pri_tcp.tcpsi_state, so.psi.soi_state, so.psi.soi_proto.pri_tcp.tcpsi_mss);
	usleep(50000);
	r = proc_pidfdinfo(getpid(), acc, PROC_PIDFDSOCKETINFO, &so, sizeof(so));
	CHECK(so.psi.soi_rcv.sbi_cc == 3 && so.psi.soi_rcv.sbi_hiwat > 0 && so.psi.soi_snd.sbi_hiwat > 0, "queued bytes %u", so.psi.soi_rcv.sbi_cc);
	r = proc_pidfdinfo(getpid(), u, PROC_PIDFDSOCKETINFO, &so, sizeof(so));
	CHECK(r == (int)sizeof(so) && so.psi.soi_kind == SOCKINFO_IN && so.psi.soi_protocol == IPPROTO_UDP && so.psi.soi_type == SOCK_DGRAM && so.psi.soi_proto.pri_in.insi_lport == 0, "udp kind %d", so.psi.soi_kind);
	r = proc_pidfdinfo(getpid(), us, PROC_PIDFDSOCKETINFO, &so, sizeof(so));
	CHECK(r == (int)sizeof(so) && so.psi.soi_kind == SOCKINFO_UN && so.psi.soi_family == AF_UNIX && strcmp(so.psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path, upath) == 0, "unix: kind %d path '%s'",
	    so.psi.soi_kind, so.psi.soi_proto.pri_un.unsi_addr.ua_sun.sun_path);

	r = proc_pidfdinfo(getpid(), p[0], PROC_PIDFDPIPEINFO, &pi, sizeof(pi));
	CHECK(r == (int)sizeof(pi) && pi.pipeinfo.pipe_handle != 0 && pi.pipeinfo.pipe_peerhandle != 0 && pi.pipeinfo.pipe_handle != pi.pipeinfo.pipe_peerhandle && pi.pipeinfo.pipe_stat.vst_size == 2 && (pi.pipeinfo.pipe_stat.vst_mode & S_IFMT) == S_IFIFO,
	    "pipe: %d size %lld mode %o", r, pi.pipeinfo.pipe_stat.vst_size, pi.pipeinfo.pipe_stat.vst_mode);
	r = proc_pidfdinfo(getpid(), q, PROC_PIDFDKQUEUEINFO, &kq, sizeof(kq));
	CHECK(r == (int)sizeof(kq) && kq.pfi.fi_type == PROX_FDTYPE_KQUEUE && (kq.kqueueinfo.kq_stat.vst_mode & S_IFMT) == S_IFIFO, "kqueue: %d", r);
	if (fdtype(f, n, (int)(intptr_t)0) >= -1) {
		int sfd = -1;

		for (int i = 0; i < n; i++)
			if (f[i].proc_fdtype == PROX_FDTYPE_PSEM)
				sfd = f[i].proc_fd;
		if (sfd >= 0) {
			r = proc_pidfdinfo(getpid(), sfd, PROC_PIDFDPSEMINFO, &se, sizeof(se));
			printf("info psem fd: %d '%s'\n", r, se.pseminfo.psem_name);
		} else
			printf("info sem_open has no descriptor\n");
	}
	r = proc_pidfdinfo(getpid(), shm, PROC_PIDFDPSHMINFO, &sh, sizeof(sh));
	CHECK(r == (int)sizeof(sh) && strcmp(sh.pshminfo.pshm_name, "/procinfo.shm") == 0 && sh.pshminfo.pshm_stat.vst_size >= 8192, "shm: %d '%s' %lld", r, sh.pshminfo.pshm_name, sh.pshminfo.pshm_stat.vst_size);

	/* proc_listpidspath is what "is this file in use" asks */
	int pids[64];
	n = proc_listpidspath(PROC_ALL_PIDS, 0, file, 0, pids, sizeof(pids)) / (int)sizeof(int);
	CHECK(has(pids, n, getpid()), "who has the file open: %d", n);

	close(fd); close(l); close(c); close(acc); close(u); close(us); close(p[0]); close(p[1]); close(q); close(shm);
	sem_close(sem); sem_unlink("/procinfo.sem"); shm_unlink("/procinfo.shm"); unlink(upath); unlink(file);
}

static void
regions(const char *dir)
{
	struct proc_regioninfo ri;
	struct proc_regionwithpathinfo rp;
	char path[MAXPATHLEN], file[1100], *m, *fm;
	size_t sz = 4 << 20;
	int fd, n;

	m = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	memset(m, 1, sz);
	n = proc_pidinfo(getpid(), PROC_PIDREGIONINFO, (uint64_t)m, &ri, sizeof(ri));
	CHECK(n == (int)sizeof(ri) && ri.pri_address <= (uint64_t)m && ri.pri_address + ri.pri_size >= (uint64_t)m + sz && ri.pri_protection == 3 && ri.pri_max_protection == 7, "region: %d %#llx+%#llx prot %u/%u",
	    n, ri.pri_address, ri.pri_size, ri.pri_protection, ri.pri_max_protection);
	CHECK(ri.pri_pages_resident >= sz / getpagesize() && ri.pri_private_pages_resident >= sz / getpagesize() && (ri.pri_share_mode == SM_PRIVATE || ri.pri_share_mode == SM_COW), "region pages %u private %u mode %u",
	    ri.pri_pages_resident, ri.pri_private_pages_resident, ri.pri_share_mode);
	mprotect(m, sz, PROT_READ);
	n = proc_pidinfo(getpid(), PROC_PIDREGIONINFO, (uint64_t)m, &ri, sizeof(ri));
	CHECK(ri.pri_protection == 1, "after mprotect: %u", ri.pri_protection);
	/* an address in a hole answers the next region */
	munmap(m + getpagesize(), getpagesize());
	n = proc_pidinfo(getpid(), PROC_PIDREGIONINFO, (uint64_t)m + getpagesize(), &ri, sizeof(ri));
	CHECK(n == (int)sizeof(ri) && ri.pri_address == (uint64_t)m + 2 * getpagesize(), "in a hole: %#llx %#llx", ri.pri_address, (uint64_t)m);
	errno = 0;
	n = proc_pidinfo(getpid(), PROC_PIDREGIONINFO, 0x7ffffffff000ULL + 0x100000000ULL, &ri, sizeof(ri));
	CHECK(n == 0 && errno == EINVAL, "past the end: %d", n);

	snprintf(file, sizeof(file), "%s/map", dir);
	fd = open(file, O_RDWR | O_CREAT, 0644);
	ftruncate(fd, 65536);
	fm = mmap(0, 65536, PROT_READ, MAP_SHARED, fd, 0);
	n = proc_regionfilename(getpid(), (uint64_t)fm, path, sizeof(path));
	CHECK(n > 0 && strncmp(path, dir, strlen(dir)) == 0 && strstr(path, "/map"), "region file name: %d '%.*s'", n, n, path);
	n = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, (uint64_t)fm, &rp, sizeof(rp));
	CHECK(n == (int)sizeof(rp) && rp.prp_prinfo.pri_address == (uint64_t)fm && rp.prp_prinfo.pri_size == 65536 && rp.prp_prinfo.pri_protection == 1 && rp.prp_vip.vip_vi.vi_stat.vst_size == 65536, "file region: %d %#llx %#llx",
	    n, rp.prp_prinfo.pri_address, rp.prp_prinfo.pri_size);
	n = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, (uint64_t)&regions, &rp, sizeof(rp));
	CHECK(n == (int)sizeof(rp) && (rp.prp_prinfo.pri_protection & 5) == 5 && strstr(rp.prp_vip.vip_path, "/procinfo"), "text region: prot %u '%s'", rp.prp_prinfo.pri_protection, rp.prp_vip.vip_path);
	unlink(file);
}

static void
rusage(void)
{
	struct rusage_info_v6 r, r2;
	struct rusage_info_v0 r0;
	size_t sz = 64 << 20;
	char *m;
	int e;

	memset(&r, 0, sizeof(r));
	e = proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&r);
	CHECK(e == 0 && r.ri_user_time > 100000000ULL && r.ri_resident_size > 100000 && r.ri_phys_footprint > 100000 && r.ri_proc_start_abstime > 0 && r.ri_uuid[0] + r.ri_uuid[1] + r.ri_uuid[2] != 0, "rusage v6: %d user %llu rss %llu foot %llu",
	    e, r.ri_user_time, r.ri_resident_size, r.ri_phys_footprint);
	CHECK(r.ri_lifetime_max_phys_footprint >= r.ri_phys_footprint, "peak footprint %llu", r.ri_lifetime_max_phys_footprint);
	m = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	memset(m, 2, sz);
	proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&r2);
	CHECK(r2.ri_phys_footprint >= r.ri_phys_footprint + sz - (1 << 20) && r2.ri_phys_footprint < r.ri_phys_footprint + sz + (8 << 20), "footprint grows by what is written: %llu -> %llu", r.ri_phys_footprint, r2.ri_phys_footprint);
	CHECK(r2.ri_resident_size >= r.ri_resident_size + sz - (1 << 20), "resident %llu -> %llu", r.ri_resident_size, r2.ri_resident_size);
	munmap(m, sz);
	e = proc_pid_rusage(getpid(), RUSAGE_INFO_V0, (rusage_info_t *)&r0);
	CHECK(e == 0 && r0.ri_phys_footprint < r2.ri_phys_footprint - sz / 2, "v0 after unmap: %llu", r0.ri_phys_footprint);
	errno = 0;
	CHECK(proc_pid_rusage(99999, RUSAGE_INFO_V0, (rusage_info_t *)&r0) == -1 && errno == ESRCH, "rusage of no process");
	errno = 0;
	CHECK(proc_pid_rusage(getpid(), 99, (rusage_info_t *)&r0) == -1 && errno == EINVAL, "no rusage flavor");
}

int
main(void)
{
	char tmpl[] = "/private/tmp/procinfo.XXXXXX", dir[1024];
	pthread_t a, b;
	pid_t child;
	volatile unsigned long x = 0;

	if (mkdtemp(tmpl) == 0 || chdir(tmpl) != 0 || getcwd(dir, sizeof(dir)) == 0) { perror("tmp"); return 1; }
	if ((child = fork()) == 0) { sleep(60); _exit(0); }
	pthread_create(&a, 0, spin, 0);
	pthread_create(&b, 0, sleeper, 0);
	for (unsigned long i = 0; i < 400000000UL; i++) x += i;	/* some CPU time of this thread too */
	usleep(300000);

	lists(child);
	bsd(child);
	threads();
	cwd(dir);
	files(dir);
	regions(dir);
	rusage();

	stop = 1;
	kill(child, SIGKILL); waitpid(child, 0, 0);
	chdir("/"); rmdir(dir);
	printf("procinfo: %d failure(s)\n", fails);
	return (fails != 0);
}
