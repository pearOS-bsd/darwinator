/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * sysctl and sysctlbyname of Darwin: the names of a Mac that programs ask for (kern.*, hw.*, machdep.*, vm.*), with XNU's numbers where a
 * program can hardcode them (sys/sysctl.h), XNU's types and sizes, and XNU's behaviour with a short buffer.  net.* is net_xnu_route.c,
 * vfs.nspace.* nspace.c, kern.sysv.ipcs.* syscalls_sysvipc.c, KERN_PROC and KERN_PROCARGS2 syscalls_proc.c.  user.* is libc's (no name in
 * the kernel of a Mac either).  The values and sizes were read on macOS 26.7.2 (tests/c/sysctlfcntl.c runs on both).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/file.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/md5.h>
#include <sys/proc.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/smp.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/filedesc.h>
#include <sys/vmmeter.h>
#include <sys/vnode.h>
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/swap_pager.h>
#ifdef __amd64__
#include <machine/clock.h>
#endif

#include "darwinator.h"
#include "darwin_abi.h"
#include "darwin_cpuid.h"
#include "net_xnu.h"

#if defined(__amd64__)
#define	DARWIN_MACHINE	"x86_64"
#else
#define	DARWIN_MACHINE	"arm64"
#endif

/* The release this kernel says it is, as macOS 26.7.2 answers (uname, sysctl kern.os*): Darwin and build numbers, the macOS version of
 * /System/Library/CoreServices/SystemVersion.plist (iso/build.sh writes the same numbers).  Change them together. */
#define	DARWIN_OSRELEASE	"25.6.0"
#define	DARWIN_OSVERSION	"25G332"
#define	DARWIN_OSPRODUCTVERSION	"26.7.2"
#define	DARWIN_IOSSUPPORTVERSION "26.7"
#define	DARWIN_MODEL		"pearOS"

/* security.mac.sandbox.sentinel: the per-boot name part that libsystem_sandbox's _amkrtemp() puts in temporary file names ("<path>.sb-1892896f-XXXXXX", observed on macOS 26.7.2:
 * ".sb-" and eight hex digits).  XNU's Sandbox policy makes it at boot; here darwinator makes it when it is loaded.  Without it _amkrtemp() fails with ENOENT and every
 * atomic file write that uses it fails, e.g. the file keychain code of Security.framework (AtomicTempFile::create). */
char darwin_sandbox_sentinel[16] = ".sb-00000000";

/* kern.bootsessionuuid: one random UUID per boot, in capitals (macOS 26.7.2); here one per load of darwinator */
char darwin_bootsession_uuid[37] = "00000000-0000-0000-0000-000000000000";

/*
 * How a value answers (XNU's handlers differ, and programs see it):
 *   S_STR, S_INT, S_RAW   copied as it is (SYSCTL_OUT): a buffer that is too small is ENOMEM and nothing is copied
 *   S_NUM                 a 64 bit number through sysctl_io_number: with room for an int it is an int, or ERANGE if it does not fit
 */
enum { S_STR, S_INT, S_RAW, S_NUM };

enum {
	V_STR, V_HOSTNAME, V_BOOTTIME, V_ZERO_TIMEVAL, V_CLOCKRATE, V_UUID, V_BOOTARGS, V_CONST, V_ARGMAX, V_MAXPROC, V_MAXFILES,
	V_MAXFILESPERPROC, V_MAXPROCPERUID, V_MAXVNODES, V_SINGLEUSER, V_USRSTACK, V_MEMLEVEL, V_MEMPRESSURE, V_OSVARIANT, V_VMM,
	V_NCPU, V_NCORES, V_PACKAGES, V_MEMSIZE, V_PHYSMEM, V_USERMEM, V_PAGESIZE, V_LOADAVG, V_SWAPUSAGE, V_FREEPAGES,
	V_FREETARGET, V_TSCFREQ,
#ifdef __amd64__
	V_CPU_OPTIONAL, V_VBMI, V_CPUTYPE, V_CPUSUBTYPE, V_CPUFAMILY, V_L1I, V_L1D, V_L2, V_L3, V_L2SHARE, V_L3SHARE, V_CACHECONFIG, V_CACHESIZE,
	V_CPU_STR, V_CPU_U32, V_CPU_U64, V_CPU_XSAVE, V_CPU_THREADS, V_CPU_CORES,
#else
	V_CPUTYPE, V_CPUSUBTYPE,
#endif
};

static const struct darwin_sysctl {
	const char	*name;		/* NULL: only a number (a masked OID of XNU) */
	int		mib0, mib1;	/* XNU's number, or -1: { DARWIN_CTL_NAMED, place in the table } */
	int		how, value;
	const char	*str;
	uint64_t	arg;		/* V_CONST: the number; V_CPU_*: the offset in struct darwin_cpuinfo */
} darwin_sysctls[] = {
#define	STR(n, a, b, s)		{ n, a, b, S_STR, V_STR, s, 0 }
#define	CONSTI(n, a, b, c)	{ n, a, b, S_INT, V_CONST, NULL, c }
#define	CONSTQ(n, a, b, c)	{ n, a, b, S_NUM, V_CONST, NULL, c }
#define	INTV(n, a, b, v)	{ n, a, b, S_INT, v, NULL, 0 }
#define	NUMV(n, a, b, v)	{ n, a, b, S_NUM, v, NULL, 0 }
#define	RAWV(n, a, b, v)	{ n, a, b, S_RAW, v, NULL, 0 }
	STR("kern.ostype", 1, 1, "Darwin"),
	STR("kern.osrelease", 1, 2, DARWIN_OSRELEASE),
	CONSTI("kern.osrevision", 1, 3, 199506),
	STR("kern.version", 1, 4, "Darwin Kernel Version " DARWIN_OSRELEASE ": darwinator on FreeBSD"),
	INTV("kern.maxvnodes", 1, 5, V_MAXVNODES),
	INTV("kern.maxproc", 1, 6, V_MAXPROC),
	INTV("kern.maxfiles", 1, 7, V_MAXFILES),
	INTV("kern.argmax", 1, 8, V_ARGMAX),
	CONSTI("kern.securelevel", 1, 9, 0),
	RAWV("kern.hostname", 1, 10, V_HOSTNAME),
	CONSTI("kern.hostid", 1, 11, 0),
	RAWV("kern.clockrate", 1, 12, V_CLOCKRATE),
	CONSTI("kern.posix1version", 1, 17, 200112),
	CONSTI("kern.ngroups", 1, 18, 16),
	CONSTI("kern.job_control", 1, 19, 1),
	CONSTI("kern.saved_ids", 1, 20, 1),
	RAWV("kern.boottime", 1, 21, V_BOOTTIME),
	STR("kern.nisdomainname", 1, 22, ""),
	INTV("kern.maxfilesperproc", 1, 29, V_MAXFILESPERPROC),
	INTV("kern.maxprocperuid", 1, 30, V_MAXPROCPERUID),
	INTV("kern.usrstack", 1, 35, V_USRSTACK),
	CONSTI("kern.netboot", 1, 40, 0),
	NUMV("kern.usrstack64", 1, 59, V_USRSTACK),
	STR("kern.osversion", 1, 65, DARWIN_OSVERSION),
	CONSTI("kern.safeboot", 1, 66, 0),
	INTV("kern.singleuser", -1, -1, V_SINGLEUSER),
	STR("kern.bootsessionuuid", -1, -1, darwin_bootsession_uuid),
	RAWV("kern.uuid", -1, -1, V_UUID),
	RAWV("kern.kernelcacheuuid", -1, -1, V_UUID),
	RAWV("kern.bootargs", -1, -1, V_BOOTARGS),
	STR("kern.osproductversion", -1, -1, DARWIN_OSPRODUCTVERSION),	/* the macOS release whose frameworks the owner's cache disk carries (SystemVersion.plist of iso/build.sh): Launch Services compares an application's minimum version with it */
	STR("kern.osproductversioncompat", -1, -1, ""),
	STR("kern.osreleasetype", -1, -1, "User"),
	STR("kern.iossupportversion", -1, -1, DARWIN_IOSSUPPORTVERSION),
	CONSTI("kern.secure_kernel", -1, -1, 0),
	CONSTI("kern.hv_support", -1, -1, 0),		/* no Hypervisor.framework */
	INTV("kern.hv_vmm_present", -1, -1, V_VMM),
	CONSTI("kern.stack_size", -1, -1, 16384),
	CONSTI("kern.willshutdown", -1, -1, 0),
	RAWV("kern.sleeptime", -1, -1, V_ZERO_TIMEVAL),
	RAWV("kern.waketime", -1, -1, V_ZERO_TIMEVAL),
	INTV("kern.memorystatus_level", -1, -1, V_MEMLEVEL),
	INTV("kern.memorystatus_vm_pressure_level", -1, -1, V_MEMPRESSURE),
	NUMV("kern.osvariant_status", -1, -1, V_OSVARIANT),
	STR("security.mac.sandbox.sentinel", -1, -1, darwin_sandbox_sentinel),
	CONSTI("sysctl.proc_native", -1, -1, 1),

	RAWV("vm.loadavg", 2, 2, V_LOADAVG),
	RAWV("vm.swapusage", 2, 5, V_SWAPUSAGE),
	INTV("vm.pagesize", -1, -1, V_PAGESIZE),
	CONSTI("vm.memory_pressure", -1, -1, 0),
	INTV("vm.page_free_count", -1, -1, V_FREEPAGES),
	INTV("vm.vm_page_free_target", -1, -1, V_FREETARGET),
	CONSTI("vm.page_free_wanted", -1, -1, 0),
	CONSTI("vm.page_speculative_count", -1, -1, 0),	/* FreeBSD has no speculative, purgeable or reusable pages */
	CONSTQ("vm.page_purgeable_count", -1, -1, 0),
	CONSTI("vm.page_reusable_count", -1, -1, 0),

	STR("hw.machine", 6, 1, DARWIN_MACHINE),
	STR("hw.model", 6, 2, DARWIN_MODEL),
	INTV("hw.ncpu", 6, 3, V_NCPU),
	CONSTI("hw.byteorder", 6, 4, 1234),
	INTV("hw.physmem", 6, 5, V_PHYSMEM),
	INTV("hw.usermem", 6, 6, V_USERMEM),
	INTV(NULL, 6, 7, V_PAGESIZE),			/* the compat numbers of hw answer an int ... */
	CONSTI("hw.epoch", 6, 10, 0),
	CONSTI("hw.vectorunit", 6, 13, 1),
	NUMV("hw.memsize", 6, 24, V_MEMSIZE),
	INTV("hw.activecpu", 6, 25, V_NCPU),
	STR("hw.target", 6, 26, ""),
	STR("hw.product", 6, 27, DARWIN_MODEL),
	NUMV("hw.pagesize", -1, -1, V_PAGESIZE),	/* ... their names answer 64 bits */
	NUMV("hw.pagesize32", -1, -1, V_PAGESIZE),
	NUMV("hw.memsize_usable", -1, -1, V_MEMSIZE),
	CONSTQ("hw.tbfrequency", -1, -1, 1000000000),
	CONSTI(NULL, 6, 23, 1000000000),
	INTV("hw.logicalcpu", -1, -1, V_NCPU),
	INTV("hw.logicalcpu_max", -1, -1, V_NCPU),
	INTV("hw.physicalcpu", -1, -1, V_NCORES),
	INTV("hw.physicalcpu_max", -1, -1, V_NCORES),
	CONSTI("hw.cpu64bit_capable", -1, -1, 1),
	INTV("hw.cputype", -1, -1, V_CPUTYPE),
	INTV("hw.cpusubtype", -1, -1, V_CPUSUBTYPE),
	CONSTI("hw.nperflevels", -1, -1, 1),
	STR("hw.perflevel0.name", -1, -1, "Standard"),
	INTV("hw.perflevel0.physicalcpu", -1, -1, V_NCORES),
	INTV("hw.perflevel0.physicalcpu_max", -1, -1, V_NCORES),
	INTV("hw.perflevel0.logicalcpu", -1, -1, V_NCPU),
	INTV("hw.perflevel0.logicalcpu_max", -1, -1, V_NCPU),
	INTV("hw.packages", -1, -1, V_PACKAGES),
	STR("hw.targettype", -1, -1, "Mac"),
	STR("hw.jetsam_properties_product_type", -1, -1, "Mac"),
	CONSTI("hw.engineering_sample", -1, -1, 0),
	CONSTI("hw.serialdebugmode", -1, -1, 0),
	CONSTI("hw.features.allows_security_research", -1, -1, 0),
#ifdef __amd64__
	/* from CPUID, see darwin_cpu_optional(); an Intel Mac has no hw.optional.arm64 */
#define	CPU_OPTIONAL(n)		{ "hw.optional." n, -1, -1, S_INT, V_CPU_OPTIONAL, n, 0 }
	CPU_OPTIONAL("floatingpoint"), CPU_OPTIONAL("x86_64"), CPU_OPTIONAL("mmx"), CPU_OPTIONAL("sse"), CPU_OPTIONAL("sse2"), CPU_OPTIONAL("sse3"),
	CPU_OPTIONAL("supplementalsse3"), CPU_OPTIONAL("sse4_1"), CPU_OPTIONAL("sse4_2"), CPU_OPTIONAL("aes"), CPU_OPTIONAL("rdrand"), CPU_OPTIONAL("avx1_0"),
	CPU_OPTIONAL("f16c"), CPU_OPTIONAL("fma"), CPU_OPTIONAL("enfstrg"), CPU_OPTIONAL("bmi1"), CPU_OPTIONAL("bmi2"), CPU_OPTIONAL("adx"), CPU_OPTIONAL("hle"),
	CPU_OPTIONAL("rtm"), CPU_OPTIONAL("mpx"), CPU_OPTIONAL("sgx"), CPU_OPTIONAL("avx2_0"), CPU_OPTIONAL("avx512f"), CPU_OPTIONAL("avx512cd"),
	CPU_OPTIONAL("avx512dq"), CPU_OPTIONAL("avx512ifma"), CPU_OPTIONAL("avx512bw"), CPU_OPTIONAL("avx512vl"),
	INTV("hw.optional.avx512vbmi", -1, -1, V_VBMI),
	INTV("hw.cpufamily", -1, -1, V_CPUFAMILY),
	CONSTI("hw.cpusubfamily", -1, -1, 0),
	/* the frequency of the time stamp counter; the front side bus of an Intel Mac is a 100 MHz clock */
	{ "hw.cpufrequency", -1, -1, S_RAW, V_TSCFREQ, NULL, 8 }, { "hw.cpufrequency_min", -1, -1, S_RAW, V_TSCFREQ, NULL, 8 },
	{ "hw.cpufrequency_max", -1, -1, S_RAW, V_TSCFREQ, NULL, 8 }, { NULL, 6, 15, S_RAW, V_TSCFREQ, NULL, 4 },
	{ "hw.busfrequency", -1, -1, S_RAW, V_CONST, NULL, 100000000 }, { "hw.busfrequency_min", -1, -1, S_RAW, V_CONST, NULL, 100000000 },
	{ "hw.busfrequency_max", -1, -1, S_RAW, V_CONST, NULL, 100000000 }, CONSTI(NULL, 6, 14, 100000000),
	{ "hw.cachelinesize", -1, -1, S_RAW, V_CONST, NULL, 64 }, CONSTI(NULL, 6, 16, 64),
	RAWV("hw.l1icachesize", -1, -1, V_L1I), INTV(NULL, 6, 17, V_L1I),
	RAWV("hw.l1dcachesize", -1, -1, V_L1D), INTV(NULL, 6, 18, V_L1D),
	CONSTI("hw.l2settings", 6, 19, 1), RAWV("hw.l2cachesize", -1, -1, V_L2), INTV(NULL, 6, 20, V_L2),
	CONSTI("hw.l3settings", 6, 21, 1), RAWV("hw.l3cachesize", -1, -1, V_L3), INTV(NULL, 6, 22, V_L3),
	RAWV("hw.cacheconfig", -1, -1, V_CACHECONFIG),
	RAWV("hw.cachesize", -1, -1, V_CACHESIZE),
	INTV("hw.perflevel0.l1icachesize", -1, -1, V_L1I),
	INTV("hw.perflevel0.l1dcachesize", -1, -1, V_L1D),
	INTV("hw.perflevel0.l2cachesize", -1, -1, V_L2),
	INTV("hw.perflevel0.l3cachesize", -1, -1, V_L3),
	INTV("hw.perflevel0.cpusperl2", -1, -1, V_L2SHARE),
	INTV("hw.perflevel0.cpusperl3", -1, -1, V_L3SHARE),

#define	CPUF(f)			offsetof(struct darwin_cpuinfo, f)
#define	CPU32(n, f)		{ "machdep.cpu." n, -1, -1, S_RAW, V_CPU_U32, NULL, CPUF(f) }
#define	CPU64(n, f)		{ "machdep.cpu." n, -1, -1, S_RAW, V_CPU_U64, NULL, CPUF(f) }
#define	CPUS(n, f)		{ "machdep.cpu." n, -1, -1, S_RAW, V_CPU_STR, NULL, CPUF(f) }
	CPU32("address_bits.physical", cpuid_address_bits_physical), CPU32("address_bits.virtual", cpuid_address_bits_virtual),
	CPU32("tsc_ccc.numerator", tsc_ccc_numerator), CPU32("tsc_ccc.denominator", tsc_ccc_denominator),
	CPU32("mwait.linesize_min", mwait[0]), CPU32("mwait.linesize_max", mwait[1]), CPU32("mwait.extensions", mwait[2]), CPU32("mwait.sub_Cstates", mwait[3]),
	CPU32("thermal.sensor", thermal[0]), CPU32("thermal.dynamic_acceleration", thermal[1]), CPU32("thermal.invariant_APIC_timer", thermal[2]),
	CPU32("thermal.thresholds", thermal[3]), CPU32("thermal.ACNT_MCNT", thermal[4]), CPU32("thermal.core_power_limits", thermal[5]),
	CPU32("thermal.fine_grain_clock_mod", thermal[6]), CPU32("thermal.package_thermal_intr", thermal[7]),
	CPU32("thermal.hardware_feedback", thermal[8]), CPU32("thermal.energy_policy", thermal[9]),
	{ "machdep.cpu.xsave.extended_state", -1, -1, S_RAW, V_CPU_XSAVE, NULL, CPUF(xsave[0]) },
	{ "machdep.cpu.xsave.extended_state1", -1, -1, S_RAW, V_CPU_XSAVE, NULL, CPUF(xsave[1]) },
	CPU32("arch_perf.version", arch_perf[0]), CPU32("arch_perf.number", arch_perf[1]), CPU32("arch_perf.width", arch_perf[2]),
	CPU32("arch_perf.events_number", arch_perf[3]), CPU32("arch_perf.events", arch_perf[4]), CPU32("arch_perf.fixed_number", arch_perf[5]),
	CPU32("arch_perf.fixed_width", arch_perf[6]),
	CPU32("cache.linesize", cpuid_cache_linesize), CPU32("cache.L2_associativity", cpuid_cache_L2_associativity), CPU32("cache.size", cpuid_cache_size),
	CPU32("max_basic", cpuid_max_basic), CPU32("max_ext", cpuid_max_ext), CPUS("vendor", cpuid_vendor), CPUS("brand_string", cpuid_brand_string),
	CPU32("family", cpuid_family), CPU32("model", cpuid_model), CPU32("extmodel", cpuid_extmodel), CPU32("extfamily", cpuid_extfamily),
	CPU32("stepping", cpuid_stepping), CPU64("feature_bits", cpuid_features), CPU64("leaf7_feature_bits", cpuid_leaf7_features),
	CPU32("leaf7_feature_bits_edx", cpuid_leaf7_extfeatures), CPU64("extfeature_bits", cpuid_extfeatures), CPU32("signature", cpuid_signature),
	CPU32("brand", cpuid_brand), CPUS("features", features), CPUS("leaf7_features", leaf7_features), CPUS("extfeatures", extfeatures),
	CPU32("logical_per_package", cpuid_logical_per_package), CPU32("cores_per_package", cpuid_cores_per_package),
	CPU32("microcode_version", cpuid_microcode_version), CPU32("processor_flag", cpuid_processor_flag),
	CPU32("core_count", core_count), CPU32("thread_count", thread_count),
	NUMV("machdep.tsc.frequency", -1, -1, V_TSCFREQ),
#else
	CONSTI("hw.optional.arm64", -1, -1, 1),
#endif
};

#define	DARWIN_VALUE_MAX	512

/* the value of an entry: its bytes in buf (a string may be longer: *datap) and their number */
static int
darwin_sysctl_get(struct thread *td, const struct darwin_sysctl *e, void *buf, const void **datap, size_t *sizep)
{
	union { int32_t i; uint32_t u; uint64_t q; } *v = buf;
	struct { int64_t sec; int32_t usec; int32_t pad; } *tv = buf;		/* Darwin's struct timeval */
	uint64_t n = 0, mem = ptoa((uint64_t)physmem);
	int error;
#ifdef __amd64__
	const struct darwin_cpuinfo *cpu = darwin_cpuinfo();
#endif

	*datap = buf;
	memset(buf, 0, DARWIN_VALUE_MAX);
	switch (e->value) {
	case V_STR:
		*datap = e->str;
		*sizep = strlen(e->str) + 1;
		return (0);
	case V_HOSTNAME: {
		int mib[2] = { CTL_KERN, KERN_HOSTNAME };
		size_t len = MAXHOSTNAMELEN;

		error = kernel_sysctl(td, mib, 2, buf, &len, NULL, 0, &len, 0);
		*sizep = strlen(buf) + 1;
		return (error);
	}
	case V_BOOTTIME: {
		struct timeval bt;

		getboottime(&bt);
		tv->sec = bt.tv_sec;
		tv->usec = bt.tv_usec;
	}
		/* FALLTHROUGH */
	case V_ZERO_TIMEVAL:
		*sizep = sizeof(*tv);
		return (0);
	case V_CLOCKRATE: {		/* struct clockinfo: hz, tick, tickadj, stathz, profhz (XNU's clock is 100 Hz) */
		static const int32_t clockinfo[5] = { 100, 10000, 0, 100, 100 };

		*datap = clockinfo;
		*sizep = sizeof(clockinfo);
		return (0);
	}
	case V_UUID: {			/* the UUID of this kernel build: from FreeBSD's version string, which has the build's date */
		MD5_CTX ctx;
		uint8_t d[16];

		MD5Init(&ctx);
		MD5Update(&ctx, version, strlen(version));
		MD5Final(d, &ctx);
		d[6] = (d[6] & 0x0f) | 0x30;
		d[8] = (d[8] & 0x3f) | 0x80;
		snprintf(buf, DARWIN_VALUE_MAX, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		    d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]);
		*sizep = 37;
		return (0);
	}
	case V_BOOTARGS: {		/* the boot-args of the firmware's variables: the loader's variable of that name */
		char *env = kern_getenv("boot-args");

		if (env != NULL) {
			strlcpy(buf, env, DARWIN_VALUE_MAX);
			freeenv(env);
		}
		*sizep = strlen(buf) + 1;
		return (0);
	}
	case V_LOADAVG: {		/* struct loadavg { fixpt_t ldavg[3]; long fscale; }: the same layout and scale */
		struct loadavg *l = buf;

		*l = averunnable;
		*sizep = sizeof(*l);
		return (0);
	}
	case V_SWAPUSAGE: {		/* struct xsw_usage: total, available, used, page size, encrypted */
		struct { uint64_t total, avail, used; uint32_t pagesize, encrypted; } *x = buf;
		int total, used;

		swap_pager_status(&total, &used);
		x->total = ptoa((uint64_t)total);
		x->used = ptoa((uint64_t)used);
		x->avail = x->total - x->used;
		x->pagesize = PAGE_SIZE;
		*sizep = sizeof(*x);
		return (0);
	}
	case V_CONST:	n = e->arg; break;
	case V_ARGMAX:	n = 1048576; break;
	case V_MAXPROC:	n = maxproc; break;
	case V_MAXFILES: n = maxfiles; break;
	case V_MAXFILESPERPROC: n = maxfilesperproc; break;
	case V_MAXPROCPERUID: n = maxprocperuid; break;
	case V_MAXVNODES: n = desiredvnodes; break;
	case V_SINGLEUSER: n = (boothowto & RB_SINGLE) != 0; break;
	case V_USRSTACK: n = td->td_proc->p_vmspace->vm_stacktop; break;
	case V_MEMLEVEL: n = darwin_memorystatus_level(); break;
	case V_MEMPRESSURE: n = darwin_memorystatus_pressure(); break;
	/* What Apple's launchd (os_variant_init_4launchd) leaves here on a release system, in the layout of Libc's libdarwin (variant.c): two bits a check,
	 * "no" (2) for internal content, debugger, diagnostics profile, factory, ephemeral storage, BaseSystem and darwinOS, "yes" (3) for full logging;
	 * boot mode "none" (1) in bits 48-51.  Only pid 1 can work out full logging: without this word os_variant_copy_description() crashes. */
	case V_OSVARIANT: n = 0x70010000F388828AULL; break;
	case V_VMM:	n = vm_guest != VM_GUEST_NO; break;
	case V_NCPU:	n = mp_ncpus; break;
	case V_NCORES:	n = mp_ncores > 0 ? mp_ncores : mp_ncpus; break;
	case V_MEMSIZE:	n = mem; break;
	case V_PHYSMEM:	n = MIN(mem, 0x80000000ULL); break;	/* XNU stops at 2 GB */
	case V_USERMEM:	n = mem - ptoa((uint64_t)vm_wire_count()); break;
	case V_PAGESIZE: n = PAGE_SIZE; break;
	case V_FREEPAGES: n = vm_free_count(); break;
	case V_FREETARGET: n = vm_cnt.v_free_target; break;
#ifdef __amd64__
	case V_TSCFREQ:
		n = tsc_freq;
		break;
	case V_PACKAGES: n = MAX(mp_ncpus / MAX(cpu->thread_count, 1), 1); break;
	case V_CPU_OPTIONAL: n = darwin_cpu_optional(e->str); break;
	case V_VBMI:	n = darwin_cpu_optional("avx512f") == 1 && (cpu->cpuid_leaf7_features & (1ULL << 33)) != 0; break;
	case V_CPUTYPE:	n = 7; break;		/* CPU_TYPE_X86, as host_info says */
	case V_CPUSUBTYPE: n = cpu->cpuid_cpu_subtype; break;
	case V_CPUFAMILY: n = cpu->cpuid_cpufamily; break;
	case V_L1I:	n = cpu->l1i; break;
	case V_L1D:	n = cpu->l1d; break;
	case V_L2:	n = cpu->l2; break;
	case V_L3:
		if (cpu->l3 == 0)
			return (EINVAL);
		n = cpu->l3;
		break;
	case V_L2SHARE:	n = cpu->l2_sharing; break;
	case V_L3SHARE:
		if (cpu->l3 == 0)
			return (EINVAL);
		n = cpu->l3_sharing;
		break;
	case V_CACHECONFIG:
	case V_CACHESIZE: {		/* ten 64 bit words: [0] the processors or the memory, then L1, L2, L3 */
		uint64_t *w = buf;

		if (e->value == V_CACHECONFIG) {
			w[0] = mp_ncpus; w[1] = cpu->l1_sharing; w[2] = cpu->l2_sharing; w[3] = cpu->l3_sharing;
		} else {
			w[0] = mem; w[1] = cpu->l1d; w[2] = cpu->l2; w[3] = cpu->l3;
		}
		*sizep = 10 * sizeof(*w);
		return (0);
	}
	case V_CPU_STR:
		*datap = (const char *)cpu + e->arg;
		*sizep = strlen(*datap) + 1;
		return (0);
	case V_CPU_U32:
	case V_CPU_U64:
	case V_CPU_XSAVE:
		*datap = (const char *)cpu + e->arg;
		*sizep = e->value == V_CPU_U32 ? 4 : e->value == V_CPU_U64 ? 8 : 16;
		return (0);
#else
	case V_PACKAGES: n = 1; break;
	case V_TSCFREQ:	n = 0; break;
	case V_CPUTYPE:	n = 0x0100000c; break;	/* CPU_TYPE_ARM64 */
	case V_CPUSUBTYPE: n = 0; break;
#endif
	default:
		return (ENOENT);
	}
	v->q = n;
	/* S_RAW: arg is the size of a constant or of the frequency (8 if none is said); the cache sizes are 64 bit */
	if (e->how == S_INT)
		*sizep = 4;
	else if (e->how == S_RAW && e->value == V_CONST && e->arg == 0)
		*sizep = 4;
	else if (e->how == S_RAW && e->value == V_TSCFREQ)
		*sizep = e->arg;
	else
		*sizep = 8;
	return (0);
}

static int
darwin_sysctl_value(struct thread *td, const struct darwin_sysctl *e, void *uold, void *uoldlenp)
{
	char buf[DARWIN_VALUE_MAX] __aligned(8);
	const void *data;
	size_t size, have = 0, zero = 0;
	int error;

	error = darwin_sysctl_get(td, e, buf, &data, &size);
	if (error != 0 || uoldlenp == NULL)
		return (error);
	if ((error = copyin(uoldlenp, &have, sizeof(have))) != 0)
		return (error);
	if (uold != NULL) {
		if (e->how == S_NUM && have == sizeof(int)) {	/* XNU's sysctl_io_number: a caller with an int */
			int64_t big = *(const int64_t *)data;

			if (big != (int)big)
				return (ERANGE);
			size = sizeof(int);
		}
		if (have < size) {
			(void)copyout(&zero, uoldlenp, sizeof(zero));
			return (ENOMEM);
		}
		if ((error = copyout(data, uold, size)) != 0)
			return (error);
	}
	return (copyout(&size, uoldlenp, sizeof(size)));
}

#define	DARWIN_CTL_NAMED	110	/* a first level that neither system uses: the entries of the table that have no number of their own */
#define	DARWIN_CTL_NSPACE	112	/* vfs.nspace.* (111 is net.*, net_xnu.h) */
#define	DARWIN_CTL_SYSVIPC	113	/* kern.sysv.ipcs.* */

static int
darwin_sysctl_find(const char *name)
{
	u_int i;

	for (i = 0; i < nitems(darwin_sysctls); i++)
		if (darwin_sysctls[i].name != NULL && strcmp(darwin_sysctls[i].name, name) == 0)
			return (i);
	return (-1);
}

static int
darwin_sysctl_oid(struct darwin_args *uap, int first, int second)
{
	int oid[2] = { first, second }, error;
	size_t room;

	if ((error = copyin((void *)uap->a[3], &room, sizeof(room))) != 0)
		return (error);
	if (room < sizeof(oid))
		return (ENOMEM);
	room = sizeof(oid);
	if ((error = copyout(oid, (void *)uap->a[2], sizeof(oid))) != 0)
		return (error);
	return (copyout(&room, (void *)uap->a[3], sizeof(room)));
}

/*
 * { 0, 1, oid... } the name and { 0, 4, oid... } the kind and format of an entry of the table: sysctl(8) asks both before it prints a value.
 * The kind is CTLTYPE_* in the low four bits; the format is XNU's.
 */
static int
darwin_sysctl_info(struct thread *td, struct darwin_args *uap, int what, const int *mib, u_int namelen)
{
	char buf[DARWIN_VALUE_MAX] __aligned(8);
	struct { uint32_t kind; char fmt[32]; } f;
	const struct darwin_sysctl *e = NULL;
	const char *fmt, *data;
	const void *vp;
	size_t size, room, len;
	uint32_t type;
	u_int i;
	int error;

	if (namelen != 2)
		return (ENOENT);
	if (mib[0] == DARWIN_CTL_NAMED && mib[1] >= 0 && (u_int)mib[1] < nitems(darwin_sysctls))
		e = &darwin_sysctls[mib[1]];
	else
		for (i = 0; i < nitems(darwin_sysctls) && e == NULL; i++)
			if (darwin_sysctls[i].mib0 == mib[0] && darwin_sysctls[i].mib1 == mib[1] && darwin_sysctls[i].name != NULL)
				e = &darwin_sysctls[i];
	if (e == NULL || e->name == NULL)
		return (ENOENT);
	if (what == 1) {
		data = e->name;
		len = strlen(e->name) + 1;
	} else {
		error = darwin_sysctl_get(td, e, buf, &vp, &size);
		if (error != 0)
			return (error);
		switch (e->value) {
		case V_STR: case V_HOSTNAME: case V_UUID: case V_BOOTARGS:
			type = CTLTYPE_STRING; fmt = "A"; break;
		case V_LOADAVG:		type = CTLTYPE_OPAQUE; fmt = "S,loadavg"; break;
		case V_SWAPUSAGE:	type = CTLTYPE_OPAQUE; fmt = "S,xsw_usage"; break;
		case V_BOOTTIME: case V_ZERO_TIMEVAL: type = CTLTYPE_OPAQUE; fmt = "S,timeval"; break;
		case V_CLOCKRATE:	type = CTLTYPE_OPAQUE; fmt = "S,clockinfo"; break;
		default:
			type = size == 4 ? CTLTYPE_INT : size == 8 ? CTLTYPE_S64 : CTLTYPE_OPAQUE;
			fmt = size == 4 ? "I" : "Q";
#ifdef __amd64__
			if (e->value == V_CPU_STR) {
				type = CTLTYPE_STRING; fmt = "A";
			} else if (e->value == V_CPU_U64 || e->value == V_CPU_XSAVE) {
				type = e->value == V_CPU_U64 ? CTLTYPE_S64 : CTLTYPE_INT; fmt = "IU";
			}
#endif
		}
		memset(&f, 0, sizeof(f));
		f.kind = CTLFLAG_RD | 0x00800000 /* CTLFLAG_LOCKED */ | type;
		strlcpy(f.fmt, fmt, sizeof(f.fmt));
		data = (const char *)&f;
		len = sizeof(f.kind) + strlen(f.fmt) + 1;
	}
	if (uap->a[3] == 0)
		return (0);
	if ((error = copyin((void *)uap->a[3], &room, sizeof(room))) != 0)
		return (error);
	if (uap->a[2] != 0) {
		if (room < len)
			return (ENOMEM);
		if ((error = copyout(data, (void *)uap->a[2], len)) != 0)
			return (error);
	}
	return (copyout(&len, (void *)uap->a[3], sizeof(len)));
}

static int
darwin_sysctl_name2oid(struct thread *td, struct darwin_args *uap)
{
	char name[128];
	size_t len = (size_t)uap->a[5], room;
	int i, error;

	if (len == 0 || len >= sizeof(name))
		return (ENOENT);
	if ((error = copyin((void *)uap->a[4], name, len)) != 0)
		return (error);
	name[len] = '\0';
	if (darwin_nspace_sysctl_index(name) >= 0)	/* vfs.nspace.* (nspace.c): numbers of their own */
		return (darwin_sysctl_oid(uap, DARWIN_CTL_NSPACE, darwin_nspace_sysctl_index(name)));
	if (darwin_sysvipc_index(name) >= 0)		/* kern.sysv.ipcs.* (syscalls_sysvipc.c) */
		return (darwin_sysctl_oid(uap, DARWIN_CTL_SYSVIPC, darwin_sysvipc_index(name)));
	i = darwin_sysctl_find(name);
	if (i < 0) {		/* net.*: the routing sysctls have numbers of XNU, the rest of the tree is FreeBSD's (net_xnu_route.c) */
		int noid[CTL_MAXNAME];
		u_int noidlen = 0;

		if (strncmp(name, "net.", 4) != 0)
			return (ENOENT);
		if ((error = nxnu_sysctl_name2oid(td, name, noid, &noidlen)) != 0)
			return (error);
		if ((error = copyin((void *)uap->a[3], &room, sizeof(room))) != 0)
			return (error);
		if (room < noidlen * sizeof(int))
			return (ENOMEM);
		room = noidlen * sizeof(int);
		if ((error = copyout(noid, (void *)uap->a[2], room)) != 0)
			return (error);
		return (copyout(&room, (void *)uap->a[3], sizeof(room)));
	}
	if (darwin_sysctls[i].mib0 >= 0)
		return (darwin_sysctl_oid(uap, darwin_sysctls[i].mib0, darwin_sysctls[i].mib1));
	return (darwin_sysctl_oid(uap, DARWIN_CTL_NAMED, i));
}

int
darwin_sysctl(struct thread *td, struct darwin_args *uap)
{
	int mib[CTL_MAXNAME], error;
	u_int namelen = (u_int)uap->a[1], i;

	if (namelen < 2 || namelen > CTL_MAXNAME)
		return (ENOENT);
	for (i = 0; i < nitems(mib); i++)
		mib[i] = -1;
	error = copyin((void *)uap->a[0], mib, namelen * sizeof(int));
	if (error != 0)
		return (error);
	if (mib[0] == 1 && mib[1] == 14)		/* CTL_KERN, KERN_PROC */
		return (darwin_sysctl_proc(td, mib, namelen, (void *)uap->a[2], (void *)uap->a[3], uap->a[4] != 0 && uap->a[5] != 0));
	if (mib[0] == 1 && mib[1] == 49 && namelen == 3)	/* KERN_PROCARGS2 */
		return (darwin_sysctl_procargs2(td, mib[2], (void *)uap->a[2], (void *)uap->a[3]));
	/* name to number (sysctlnametomib: what the sysctlbyname of libc does first).  The name arrives as the "new" value, so this comes before the check for writes: with the order the other way
	 * round every sysctlbyname of a Mac program failed with EPERM (tests/c/sysctlname.c).  A name without a number of its own gets { DARWIN_CTL_NAMED, its place in the table }. */
	if (mib[0] == 0 && mib[1] == 3 && namelen == 2)
		return (darwin_sysctl_name2oid(td, uap));
	if (mib[0] == 0 && (mib[1] == 1 || mib[1] == 4) && namelen > 2)
		return (darwin_sysctl_info(td, uap, mib[1], mib + 2, namelen - 2));
	if (mib[0] == CTL_NET || mib[0] == NXNU_CTL_NET_NAMED)	/* net.*: net_xnu_route.c */
		return (nxnu_net_sysctl(td, mib, namelen, (void *)uap->a[2], (void *)uap->a[3], (void *)uap->a[4], (size_t)uap->a[5]));
	if (mib[0] == CTL_KERN && mib[1] == KERN_HOSTNAME && namelen == 2 && uap->a[4] != 0 && uap->a[5] != 0) {
		/* sethostname(3): the one value of the table that is written (configd's set-hostname.c); the kernel checks the privilege */
		char hostname[MAXHOSTNAMELEN];
		int hmib[2] = { CTL_KERN, KERN_HOSTNAME };

		if (uap->a[5] >= sizeof(hostname))
			return (EINVAL);
		if ((error = copyin((void *)uap->a[4], hostname, uap->a[5])) != 0)
			return (error);
		return (kernel_sysctl(td, hmib, 2, NULL, NULL, hostname, uap->a[5], NULL, 0));
	}
	if (mib[0] == DARWIN_CTL_NSPACE && namelen == 2)
		return (darwin_nspace_sysctl(td, mib[1], (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (mib[0] == DARWIN_CTL_SYSVIPC && namelen == 2)	/* the "new" value is the command, not a write */
		return (darwin_sysvipc_sysctl(td, mib[1], (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (uap->a[4] != 0 && uap->a[5] != 0)
		return (EPERM);			/* read-only */
	if (mib[0] == DARWIN_CTL_NAMED && namelen == 2 && mib[1] >= 0 && (u_int)mib[1] < nitems(darwin_sysctls))
		return (darwin_sysctl_value(td, &darwin_sysctls[mib[1]], (void *)uap->a[2], (void *)uap->a[3]));
	for (i = 0; i < nitems(darwin_sysctls); i++)
		if (darwin_sysctls[i].mib0 == mib[0] && darwin_sysctls[i].mib1 == mib[1] && namelen == 2)
			return (darwin_sysctl_value(td, &darwin_sysctls[i], (void *)uap->a[2], (void *)uap->a[3]));
	return (ENOENT);
}

int
darwin_sysctlbyname(struct thread *td, struct darwin_args *uap)
{
	char name[128];
	size_t len = (size_t)uap->a[1];
	int error, i;

	if (len == 0 || len >= sizeof(name))
		return (ENOENT);
	error = copyin((void *)uap->a[0], name, len);
	if (error != 0)
		return (error);
	name[len] = '\0';
	if (strncmp(name, "net.", 4) == 0) {	/* the routing sysctls and the tree of FreeBSD (net_xnu_route.c) */
		bool handled;

		error = nxnu_sysctlbyname(td, name, (void *)uap->a[2], (void *)uap->a[3], (void *)uap->a[4], (size_t)uap->a[5], &handled);
		if (handled)
			return (error);
	}
	if (darwin_sysvipc_index(name) >= 0)
		return (darwin_sysvipc_sysctl(td, darwin_sysvipc_index(name), (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (darwin_nspace_sysctl_index(name) >= 0)
		return (darwin_nspace_sysctl(td, darwin_nspace_sysctl_index(name), (void *)uap->a[2], (size_t *)uap->a[3], (const void *)uap->a[4], (size_t)uap->a[5]));
	if (uap->a[4] != 0 && uap->a[5] != 0) {
		if (strncmp(name, "kern.wq_", 8) == 0)	/* the limits of the workqueue (libdispatch sets kern.wq_limit_cooperative_threads at its start): accepted, there is no workqueue to limit */
			return (0);
		return (EPERM);
	}
	i = darwin_sysctl_find(name);
	if (i < 0)
		return (ENOENT);
	return (darwin_sysctl_value(td, &darwin_sysctls[i], (void *)uap->a[2], (void *)uap->a[3]));
}
