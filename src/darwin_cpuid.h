/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * What the sysctls hw.* and machdep.cpu.* say about the processor (the fields of XNU's i386_cpu_info_t that are published, filled in
 * darwin_cpuid.c; amd64 only).
 */
#ifndef DARWIN_CPUID_H
#define DARWIN_CPUID_H

struct darwin_cpuinfo {
	uint32_t	cpuid_max_basic, cpuid_max_ext;
	char		cpuid_vendor[16];
	char		cpuid_brand_string[48];
	uint32_t	cpuid_signature, cpuid_stepping, cpuid_model, cpuid_family, cpuid_extmodel, cpuid_extfamily, cpuid_brand;
	uint64_t	cpuid_features, cpuid_extfeatures, cpuid_leaf7_features;
	uint32_t	cpuid_leaf7_extfeatures, cpuid_logical_per_package, cpuid_cores_per_package, cpuid_microcode_version;
	uint32_t	cpuid_processor_flag, cpuid_address_bits_physical, cpuid_address_bits_virtual;
	uint32_t	cpuid_cache_linesize, cpuid_cache_L2_associativity, cpuid_cache_size;
	uint32_t	core_count, thread_count;		/* of one package */
	uint32_t	mwait[4];				/* linesize_min, linesize_max, extensions, sub_Cstates */
	uint32_t	thermal[10];				/* sensor, dynamic_acceleration, invariant_APIC_timer, thresholds, ACNT_MCNT, core_power_limits,
								 * fine_grain_clock_mod, package_thermal_intr, hardware_feedback, energy_policy */
	uint32_t	arch_perf[7];				/* version, number, width, events_number, events, fixed_number, fixed_width */
	uint32_t	xsave[2][4];				/* CPUID 0xd, subleaves 0 and 1 */
	uint32_t	tsc_ccc_numerator, tsc_ccc_denominator;
	uint32_t	cpuid_cpufamily, cpuid_cpu_subtype;
	/* CPUID leaf 4: bytes and the number of logical processors that share each cache; 0: no such cache */
	uint64_t	l1i, l1d, l2, l3;
	uint32_t	l1_sharing, l2_sharing, l3_sharing;
	char		features[512], extfeatures[512], leaf7_features[512];
};

#ifdef __amd64__
const struct darwin_cpuinfo *darwin_cpuinfo(void);
#endif

#endif
