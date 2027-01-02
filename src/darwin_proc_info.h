/*
 * Copyright (c) 2005-2021 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 *
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 */

/*
 * Modified for pearOS: the structures of XNU's bsd/sys/proc_info.h and struct rusage_info_v6 of bsd/sys/resource.h (pristine copies: upstream/xnu-procinfo/), with
 * the names prefixed darwin_ and fixed types, for the FreeBSD kernel.
 */

#ifndef _DARWIN_PROC_INFO_H_
#define _DARWIN_PROC_INFO_H_

#include <netinet/in.h>

#define	DARWIN_MAXCOMLEN	16
#define	MAXTHREADNAMESIZE	64
#define	TSI_T_NTIMERS		4
#define	DARWIN_SOCK_MAXADDRLEN	255

struct darwin_fsid { int32_t val[2]; };
struct darwin_sockaddr_un { uint8_t sun_len, sun_family; char sun_path[104]; };

struct darwin_proc_bsdinfo {
	uint32_t                pbi_flags;              /* 64bit; emulated etc */
	uint32_t                pbi_status;
	uint32_t                pbi_xstatus;
	uint32_t                pbi_pid;
	uint32_t                pbi_ppid;
	uint32_t                   pbi_uid;
	uint32_t                   pbi_gid;
	uint32_t                   pbi_ruid;
	uint32_t                   pbi_rgid;
	uint32_t                   pbi_svuid;
	uint32_t                   pbi_svgid;
	uint32_t                rfu_1;                  /* reserved */
	char                    pbi_comm[DARWIN_MAXCOMLEN];
	char                    pbi_name[2 * DARWIN_MAXCOMLEN];  /* empty if no name is registered */
	uint32_t                pbi_nfiles;
	uint32_t                pbi_pgid;
	uint32_t                pbi_pjobc;
	uint32_t                e_tdev;                 /* controlling tty dev */
	uint32_t                e_tpgid;                /* tty process group id */
	int32_t                 pbi_nice;
	uint64_t                pbi_start_tvsec;
	uint64_t                pbi_start_tvusec;
};

struct darwin_proc_bsdshortinfo {
	uint32_t                pbsi_pid;               /* process id */
	uint32_t                pbsi_ppid;              /* process parent id */
	uint32_t                pbsi_pgid;              /* process perp id */
	uint32_t                pbsi_status;            /* p_stat value, SZOMB, SRUN, etc */
	char                    pbsi_comm[DARWIN_MAXCOMLEN];   /* upto 16 characters of process name */
	uint32_t                pbsi_flags;              /* 64bit; emulated etc */
	uint32_t                   pbsi_uid;               /* current uid on process */
	uint32_t                   pbsi_gid;               /* current gid on process */
	uint32_t                   pbsi_ruid;              /* current ruid on process */
	uint32_t                   pbsi_rgid;              /* current tgid on process */
	uint32_t                   pbsi_svuid;             /* current svuid on process */
	uint32_t                   pbsi_svgid;             /* current svgid on process */
	uint32_t                pbsi_rfu;               /* reserved for future use*/
};

struct darwin_proc_taskinfo {
	uint64_t                pti_virtual_size;       /* virtual memory size (bytes) */
	uint64_t                pti_resident_size;      /* resident memory size (bytes) */
	uint64_t                pti_total_user;         /* total time */
	uint64_t                pti_total_system;
	uint64_t                pti_threads_user;       /* existing threads only */
	uint64_t                pti_threads_system;
	int32_t                 pti_policy;             /* default policy for new threads */
	int32_t                 pti_faults;             /* number of page faults */
	int32_t                 pti_pageins;            /* number of actual pageins */
	int32_t                 pti_cow_faults;         /* number of copy-on-write faults */
	int32_t                 pti_messages_sent;      /* number of messages sent */
	int32_t                 pti_messages_received;  /* number of messages received */
	int32_t                 pti_syscalls_mach;      /* number of mach system calls */
	int32_t                 pti_syscalls_unix;      /* number of unix system calls */
	int32_t                 pti_csw;                /* number of context switches */
	int32_t                 pti_threadnum;          /* number of threads in the task */
	int32_t                 pti_numrunning;         /* number of running threads */
	int32_t                 pti_priority;           /* task priority*/
};

struct darwin_proc_taskallinfo {
	struct darwin_proc_bsdinfo     pbsd;
	struct darwin_proc_taskinfo    ptinfo;
};

struct darwin_proc_threadinfo {
	uint64_t                pth_user_time;          /* user run time */
	uint64_t                pth_system_time;        /* system run time */
	int32_t                 pth_cpu_usage;          /* scaled cpu usage percentage */
	int32_t                 pth_policy;             /* scheduling policy in effect */
	int32_t                 pth_run_state;          /* run state (see below) */
	int32_t                 pth_flags;              /* various flags (see below) */
	int32_t                 pth_sleep_time;         /* number of seconds that thread */
	int32_t                 pth_curpri;             /* cur priority*/
	int32_t                 pth_priority;           /*  priority*/
	int32_t                 pth_maxpriority;        /* max priority*/
	char                    pth_name[MAXTHREADNAMESIZE];    /* thread name, if any */
};

struct darwin_proc_regioninfo {
	uint32_t                pri_protection;
	uint32_t                pri_max_protection;
	uint32_t                pri_inheritance;
	uint32_t                pri_flags;              /* shared, external pager, is submap */
	uint64_t                pri_offset;
	uint32_t                pri_behavior;
	uint32_t                pri_user_wired_count;
	uint32_t                pri_user_tag;
	uint32_t                pri_pages_resident;
	uint32_t                pri_pages_shared_now_private;
	uint32_t                pri_pages_swapped_out;
	uint32_t                pri_pages_dirtied;
	uint32_t                pri_ref_count;
	uint32_t                pri_shadow_depth;
	uint32_t                pri_share_mode;
	uint32_t                pri_private_pages_resident;
	uint32_t                pri_shared_pages_resident;
	uint32_t                pri_obj_id;
	uint32_t                pri_depth;
	uint64_t                pri_address;
	uint64_t                pri_size;
};

struct darwin_proc_fileinfo {
	uint32_t                fi_openflags;
	uint32_t                fi_status;
	int64_t                   fi_offset;
	int32_t                 fi_type;
	uint32_t                fi_guardflags;
};

struct darwin_vinfo_stat {
	uint32_t        vst_dev;        /* [XSI] ID of device containing file */
	uint16_t        vst_mode;       /* [XSI] Mode of file (see below) */
	uint16_t        vst_nlink;      /* [XSI] Number of hard links */
	uint64_t        vst_ino;        /* [XSI] File serial number */
	uint32_t           vst_uid;        /* [XSI] User ID of the file */
	uint32_t           vst_gid;        /* [XSI] Group ID of the file */
	int64_t         vst_atime;      /* [XSI] Time of last access */
	int64_t         vst_atimensec;  /* nsec of last access */
	int64_t         vst_mtime;      /* [XSI] Last data modification time */
	int64_t         vst_mtimensec;  /* last data modification nsec */
	int64_t         vst_ctime;      /* [XSI] Time of last status change */
	int64_t         vst_ctimensec;  /* nsec of last status change */
	int64_t         vst_birthtime;  /*  File creation time(birth)  */
	int64_t         vst_birthtimensec;      /* nsec of File creation time */
	int64_t           vst_size;       /* [XSI] file size, in bytes */
	int64_t         vst_blocks;     /* [XSI] blocks allocated for file */
	int32_t         vst_blksize;    /* [XSI] optimal blocksize for I/O */
	uint32_t        vst_flags;      /* user defined flags for file */
	uint32_t        vst_gen;        /* file generation number */
	uint32_t        vst_rdev;       /* [XSI] Device ID */
	int64_t         vst_qspare[2];  /* RESERVED: DO NOT USE! */
};

struct darwin_vnode_info {
	struct darwin_vinfo_stat       vi_stat;
	int                     vi_type;
	int                     vi_pad;
	struct darwin_fsid                  vi_fsid;
};

struct darwin_vnode_info_path {
	struct darwin_vnode_info       vip_vi;
	char                    vip_path[MAXPATHLEN];   /* tail end of it  */
};

struct darwin_vnode_fdinfo {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_vnode_info       pvi;
};

struct darwin_vnode_fdinfowithpath {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_vnode_info_path  pvip;
};

struct darwin_proc_regionwithpathinfo {
	struct darwin_proc_regioninfo  prp_prinfo;
	struct darwin_vnode_info_path  prp_vip;
};

struct darwin_proc_regionpath {
	uint64_t prpo_addr;
	uint64_t prpo_regionlength;
	char prpo_path[MAXPATHLEN];
};

struct darwin_proc_vnodepathinfo {
	struct darwin_vnode_info_path  pvi_cdir;
	struct darwin_vnode_info_path  pvi_rdir;
};

struct darwin_proc_threadwithpathinfo {
	struct darwin_proc_threadinfo  pt;
	struct darwin_vnode_info_path  pvip;
};

struct darwin_proc_archinfo {
	int32_t              p_cputype;
	int32_t           p_cpusubtype;
};

struct darwin_in4in6_addr {
	uint32_t               i46a_pad32[3];
	struct in_addr          i46a_addr4;
};

struct darwin_in_sockinfo {
	int                                     insi_fport;             /* foreign port */
	int                                     insi_lport;             /* local port */
	uint64_t                                insi_gencnt;            /* generation count of this instance */
	uint32_t                                insi_flags;             /* generic IP/datagram flags */
	uint32_t                                insi_flow;

	uint8_t                                 insi_vflag;             /* ini_IPV4 or ini_IPV6 */
	uint8_t                                 insi_ip_ttl;            /* time to live proto */
	uint32_t                                rfu_1;                  /* reserved */
	/* protocol dependent part */
	union {
		struct darwin_in4in6_addr      ina_46;
		struct in6_addr         ina_6;
	}                                       insi_faddr;             /* foreign host table entry */
	union {
		struct darwin_in4in6_addr      ina_46;
		struct in6_addr         ina_6;
	}                                       insi_laddr;             /* local host table entry */
	struct {
		uint8_t                  in4_tos;                        /* type of service */
	}                                       insi_v4;
	struct {
		uint8_t                 in6_hlim;
		int                     in6_cksum;
		uint16_t                 in6_ifindex;
		short                   in6_hops;
	}                                       insi_v6;
};

struct darwin_tcp_sockinfo {
	struct darwin_in_sockinfo              tcpsi_ini;
	int                             tcpsi_state;
	int                             tcpsi_timer[TSI_T_NTIMERS];
	int                             tcpsi_mss;
	uint32_t                        tcpsi_flags;
	uint32_t                        rfu_1;          /* reserved */
	uint64_t                        tcpsi_tp;       /* opaque handle of TCP protocol control block */
};

struct darwin_un_sockinfo {
	uint64_t                                unsi_conn_so;   /* opaque handle of connected socket */
	uint64_t                                unsi_conn_pcb;  /* opaque handle of connected protocol control block */
	union {
		struct darwin_sockaddr_un	ua_sun;
		char                    ua_dummy[DARWIN_SOCK_MAXADDRLEN];
	}                                       unsi_addr;      /* bound address */
	union {
		struct darwin_sockaddr_un	ua_sun;
		char                    ua_dummy[DARWIN_SOCK_MAXADDRLEN];
	}                                       unsi_caddr;     /* address of socket connected to */
};

struct darwin_sockbuf_info {
	uint32_t                sbi_cc;
	uint32_t                sbi_hiwat;                      /* SO_RCVBUF, SO_SNDBUF */
	uint32_t                sbi_mbcnt;
	uint32_t                sbi_mbmax;
	uint32_t                sbi_lowat;
	short                   sbi_flags;
	short                   sbi_timeo;
};

struct darwin_socket_info {
	struct darwin_vinfo_stat                       soi_stat;
	uint64_t                                soi_so;         /* opaque handle of socket */
	uint64_t                                soi_pcb;        /* opaque handle of protocol control block */
	int                                     soi_type;
	int                                     soi_protocol;
	int                                     soi_family;
	short                                   soi_options;
	short                                   soi_linger;
	short                                   soi_state;
	short                                   soi_qlen;
	short                                   soi_incqlen;
	short                                   soi_qlimit;
	short                                   soi_timeo;
	uint16_t                                 soi_error;
	uint32_t                                soi_oobmark;
	struct darwin_sockbuf_info                     soi_rcv;
	struct darwin_sockbuf_info                     soi_snd;
	int                                     soi_kind;
	uint32_t                                rfu_1;          /* reserved */
	union {
		struct darwin_in_sockinfo      pri_in;                 /* SOCKINFO_IN */
		struct darwin_tcp_sockinfo     pri_tcp;                /* SOCKINFO_TCP */
		struct darwin_un_sockinfo      pri_un;                 /* SOCKINFO_UN */
		char			pri_largest[528];	/* ndrv, kernel event, kernel control, vsock: not served */
	}                                       soi_proto;
};

struct darwin_socket_fdinfo {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_socket_info      psi;
};

struct darwin_psem_info {
	struct darwin_vinfo_stat       psem_stat;
	char                    psem_name[MAXPATHLEN];
};

struct darwin_psem_fdinfo {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_psem_info        pseminfo;
};

struct darwin_pshm_info  {
	struct darwin_vinfo_stat       pshm_stat;
	uint64_t                pshm_mappaddr;
	char                    pshm_name[MAXPATHLEN];
};

struct darwin_pshm_fdinfo {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_pshm_info        pshminfo;
};

struct darwin_pipe_info {
	struct darwin_vinfo_stat       pipe_stat;
	uint64_t                pipe_handle;
	uint64_t                pipe_peerhandle;
	int                     pipe_status;
	int                     rfu_1;  /* reserved */
};

struct darwin_pipe_fdinfo {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_pipe_info        pipeinfo;
};

struct darwin_kqueue_info {
	struct darwin_vinfo_stat       kq_stat;
	uint32_t                kq_state;
	uint32_t                rfu_1;  /* reserved */
};

struct darwin_kqueue_fdinfo {
	struct darwin_proc_fileinfo    pfi;
	struct darwin_kqueue_info      kqueueinfo;
};

struct darwin_proc_fdinfo {
	int32_t                 proc_fd;
	uint32_t                proc_fdtype;
};

struct darwin_rusage_info {
	uint8_t  ri_uuid[16];
	uint64_t ri_user_time;
	uint64_t ri_system_time;
	uint64_t ri_pkg_idle_wkups;
	uint64_t ri_interrupt_wkups;
	uint64_t ri_pageins;
	uint64_t ri_wired_size;
	uint64_t ri_resident_size;
	uint64_t ri_phys_footprint;
	uint64_t ri_proc_start_abstime;
	uint64_t ri_proc_exit_abstime;
	uint64_t ri_child_user_time;
	uint64_t ri_child_system_time;
	uint64_t ri_child_pkg_idle_wkups;
	uint64_t ri_child_interrupt_wkups;
	uint64_t ri_child_pageins;
	uint64_t ri_child_elapsed_abstime;
	uint64_t ri_diskio_bytesread;
	uint64_t ri_diskio_byteswritten;
	uint64_t ri_cpu_time_qos_default;
	uint64_t ri_cpu_time_qos_maintenance;
	uint64_t ri_cpu_time_qos_background;
	uint64_t ri_cpu_time_qos_utility;
	uint64_t ri_cpu_time_qos_legacy;
	uint64_t ri_cpu_time_qos_user_initiated;
	uint64_t ri_cpu_time_qos_user_interactive;
	uint64_t ri_billed_system_time;
	uint64_t ri_serviced_system_time;
	uint64_t ri_logical_writes;
	uint64_t ri_lifetime_max_phys_footprint;
	uint64_t ri_instructions;
	uint64_t ri_cycles;
	uint64_t ri_billed_energy;
	uint64_t ri_serviced_energy;
	uint64_t ri_interval_max_phys_footprint;
	uint64_t ri_runnable_time;
	uint64_t ri_flags;
	uint64_t ri_user_ptime;
	uint64_t ri_system_ptime;
	uint64_t ri_pinstructions;
	uint64_t ri_pcycles;
	uint64_t ri_energy_nj;
	uint64_t ri_penergy_nj;
	uint64_t ri_secure_time_in_system;
	uint64_t ri_secure_ptime_in_system;
	uint64_t ri_neural_footprint;
	uint64_t ri_lifetime_max_neural_footprint;
	uint64_t ri_interval_max_neural_footprint;
	uint64_t ri_reserved[9];
};

_Static_assert(sizeof(struct darwin_proc_bsdinfo) == 136, "proc_bsdinfo");
_Static_assert(sizeof(struct darwin_proc_bsdshortinfo) == 64, "proc_bsdshortinfo");
_Static_assert(sizeof(struct darwin_proc_taskinfo) == 96, "proc_taskinfo");
_Static_assert(sizeof(struct darwin_proc_taskallinfo) == 232, "proc_taskallinfo");
_Static_assert(sizeof(struct darwin_proc_threadinfo) == 112, "proc_threadinfo");
_Static_assert(sizeof(struct darwin_proc_regioninfo) == 96, "proc_regioninfo");
_Static_assert(sizeof(struct darwin_vinfo_stat) == 136, "vinfo_stat");
_Static_assert(sizeof(struct darwin_vnode_info) == 152, "vnode_info");
_Static_assert(sizeof(struct darwin_vnode_info_path) == 1176, "vnode_info_path");
_Static_assert(sizeof(struct darwin_proc_vnodepathinfo) == 2352, "proc_vnodepathinfo");
_Static_assert(sizeof(struct darwin_proc_regionwithpathinfo) == 1272, "proc_regionwithpathinfo");
_Static_assert(sizeof(struct darwin_proc_threadwithpathinfo) == 1288, "proc_threadwithpathinfo");
_Static_assert(sizeof(struct darwin_socket_info) == 768, "socket_info");
_Static_assert(sizeof(struct darwin_socket_fdinfo) == 792, "socket_fdinfo");
_Static_assert(sizeof(struct darwin_vnode_fdinfo) == 176, "vnode_fdinfo");
_Static_assert(sizeof(struct darwin_vnode_fdinfowithpath) == 1200, "vnode_fdinfowithpath");
_Static_assert(sizeof(struct darwin_pipe_fdinfo) == 184, "pipe_fdinfo");
_Static_assert(sizeof(struct darwin_kqueue_fdinfo) == 168, "kqueue_fdinfo");
_Static_assert(sizeof(struct darwin_psem_fdinfo) == 1184, "psem_fdinfo");
_Static_assert(sizeof(struct darwin_pshm_fdinfo) == 1192, "pshm_fdinfo");
_Static_assert(sizeof(struct darwin_rusage_info) == 464, "rusage_info");

#endif
