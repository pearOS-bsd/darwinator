/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The thread state flavors of thread_get_state / thread_set_state as XNU serves them (xnu-12377.121.6
 * osfmk/i386/pcb.c machine_thread_get_state / set_state, osfmk/i386/fpu.c): which counts are accepted, what is
 * refused, the layouts of osfmk/mach/i386/_structs.h.  The thread is the calling one or is held (mach_suspend.c).
 */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <sys/reg.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>

#include <machine/cpu.h>
#include <machine/frame.h>
#include <machine/pcb.h>
#include <machine/reg.h>
#if defined(__amd64__)
#include <machine/cpufunc.h>
#include <machine/fpu.h>
#include <machine/md_var.h>
#include <machine/psl.h>
#include <machine/specialreg.h>
#include <machine/trap.h>
#include <x86/x86_var.h>
#elif defined(__aarch64__)
#include <machine/armreg.h>
#include <machine/vfp.h>
#endif

#include "mach_state.h"

#define	KR_SUCCESS		0
#define	KR_INVALID_ARGUMENT	4
#define	KR_FAILURE		5

static MALLOC_DEFINE(M_DSTATE, "darwinstate", "darwinator thread state");

void
darwin_state_buf_free(void *buf)
{
	free(buf, M_DSTATE);
}

#if defined(__amd64__)
enum {
	LIST = 0, LIST_NEW = 128, LIST_10_9, LIST_10_13, LIST_10_15,
	THREAD64 = 4, FLOAT64 = 5, EXC64 = 6, THREAD = 7, FLOAT = 8, EXC = 9, DEBUG64 = 11, DEBUG = 12,
	AVX64 = 17, AVX = 18, AVX512_64 = 20, AVX512 = 21, PAGEIN = 22
};

#define	THREAD64_COUNT		42
#define	THREAD_COUNT		44
#define	FLOAT64_COUNT		131
#define	FLOAT_COUNT		133
#define	EXC64_COUNT		4
#define	EXC_COUNT		6
#define	DEBUG64_COUNT		16
#define	DEBUG_COUNT		18
#define	AVX64_COUNT		211
#define	AVX_COUNT		213
#define	AVX512_64_COUNT		611
#define	AVX512_COUNT		613

/* in the x86_float_state64_t / x86_avx_state64_t / x86_avx512_state64_t images */
#define	ST_FXSAVE		8			/* two reserved words, then the FXSAVE area */
#define	ST_YMMH			588			/* after it: a reserved int and the 64 bytes of the XSAVE header */
#define	ST_OPMASK		844
#define	ST_ZMMH			908
#define	ST_HI16			1420

#define	FXSAVE_LEN		512
#define	XSTATE_BV		512			/* offset of xstate_bv in the XSAVE area */
#define	X_AVX			0x04ULL
#define	X_OPMASK		0x20ULL
#define	X_ZMM_HI256		0x40ULL
#define	X_HI16_ZMM		0x80ULL
#define	X_AVX512		(X_OPMASK | X_ZMM_HI256 | X_HI16_ZMM)

static bool
has_avx(void)
{
	return (use_xsave && (xsave_mask & X_AVX) != 0);
}

static bool
has_avx512(void)
{
	return (use_xsave && (xsave_mask & X_AVX512) == X_AVX512);
}

/* the place of an XSAVE component in the (not compacted) area */
static u_int
xoff(u_int component)
{
	u_int r[4];

	cpuid_count(0xd, component, r);
	return (r[1]);
}

void *
darwin_state_buf_alloc(void)
{
	return (malloc(MAX(cpu_max_ext_state_size, sizeof(struct savefpu)), M_DSTATE, M_WAITOK | M_ZERO));
}

static void
thread_regs(const struct trapframe *tf, uint32_t *out)
{
	uint64_t v[21] = { tf->tf_rax, tf->tf_rbx, tf->tf_rcx, tf->tf_rdx, tf->tf_rdi, tf->tf_rsi, tf->tf_rbp, tf->tf_rsp,
	    tf->tf_r8, tf->tf_r9, tf->tf_r10, tf->tf_r11, tf->tf_r12, tf->tf_r13, tf->tf_r14, tf->tf_r15, tf->tf_rip,
	    tf->tf_rflags, tf->tf_cs, 0, 0 };

	memcpy(out, v, sizeof(v));
}

static int
set_thread_regs(struct thread *td, const uint32_t *in)
{
	struct trapframe *tf = td->td_frame;
	uint64_t v[21];

	memcpy(v, in, sizeof(v));
	if (v[7] >= VM_MAXUSER_ADDRESS || v[16] >= VM_MAXUSER_ADDRESS)	/* XNU: the stack and the program counter are canonical user addresses */
		return (KR_INVALID_ARGUMENT);
	tf->tf_rax = v[0]; tf->tf_rbx = v[1]; tf->tf_rcx = v[2]; tf->tf_rdx = v[3]; tf->tf_rdi = v[4]; tf->tf_rsi = v[5];
	tf->tf_rbp = v[6]; tf->tf_rsp = v[7]; tf->tf_r8 = v[8]; tf->tf_r9 = v[9]; tf->tf_r10 = v[10]; tf->tf_r11 = v[11];
	tf->tf_r12 = v[12]; tf->tf_r13 = v[13]; tf->tf_r14 = v[14]; tf->tf_r15 = v[15]; tf->tf_rip = v[16];
	tf->tf_rflags = (tf->tf_rflags & ~(register_t)PSL_USERCHANGE) | (v[17] & PSL_USERCHANGE);	/* cs, fs, gs stay */
	set_pcb_flags(td->td_pcb, PCB_FULL_IRET);	/* every register comes back, rcx and r11 too */
	if (td == curthread)
		td->td_retval[1] = v[3];		/* the return of this call does not take rdx back */
	return (KR_SUCCESS);
}

/* The FPU state of td as an XSAVE (or FXSAVE) image in buf. */
static void
fpu_read(struct thread *td, uint8_t *buf)
{
	(void)fpugetregs(td);
	memcpy(buf, get_pcb_user_save_td(td), use_xsave ? cpu_max_ext_state_size : sizeof(struct savefpu));
}

static int
fpu_write(struct thread *td, uint8_t *buf)
{
	return (fpusetregs(td, (struct savefpu *)(void *)buf, use_xsave ? (char *)buf + FXSAVE_LEN : NULL,
	    use_xsave ? cpu_max_ext_state_size - sizeof(struct savefpu) : 0) == 0 ? KR_SUCCESS : KR_FAILURE);
}

static void
fpu_get(struct thread *td, uint8_t *out, u_int len, uint8_t *buf)
{
	bzero(out, len);
	fpu_read(td, buf);
	memcpy(out + ST_FXSAVE, buf, FXSAVE_LEN);
	if (len > ST_YMMH)
		memcpy(out + ST_YMMH, buf + xoff(2), 256);
	if (len > ST_OPMASK) {
		memcpy(out + ST_OPMASK, buf + xoff(5), 64);
		memcpy(out + ST_ZMMH, buf + xoff(6), 512);
		memcpy(out + ST_HI16, buf + xoff(7), 1024);
	}
}

static int
fpu_set(struct thread *td, const uint8_t *in, u_int len, uint8_t *buf)
{
	uint64_t bv = 0;

	fpu_read(td, buf);
	memcpy(buf, in + ST_FXSAVE, 416);			/* the x87 and SSE registers; the rest of the area is the hardware's */
	((struct savefpu *)(void *)buf)->sv_env.en_mxcsr &= cpu_mxcsr_mask;	/* a reserved bit faults the restore */
	if (use_xsave) {
		memcpy(&bv, buf + XSTATE_BV, sizeof(bv));
		bv |= xsave_mask & 3;
	}
	if (len > ST_YMMH) {
		memcpy(buf + xoff(2), in + ST_YMMH, 256);
		bv |= X_AVX;
	}
	if (len > ST_OPMASK) {
		memcpy(buf + xoff(5), in + ST_OPMASK, 64);
		memcpy(buf + xoff(6), in + ST_ZMMH, 512);
		memcpy(buf + xoff(7), in + ST_HI16, 1024);
		bv |= X_AVX512;
	}
	/* XNU: a float state set on a thread that uses AVX and not AVX-512 leaves the upper halves in their initial state */
	if (len <= ST_YMMH && has_avx()) {
		static const u_int c[] = { 5, 6, 7 }, n[] = { 64, 512, 1024 };
		bool avx512_used = false;
		u_int i, j;

		for (i = 0; has_avx512() && i < 3; i++)
			for (j = 0; j < n[i]; j++)
				if (buf[xoff(c[i]) + j] != 0)
					avx512_used = true;
		if (!avx512_used)
			bv &= ~X_AVX;
	}
	if (use_xsave)
		memcpy(buf + XSTATE_BV, &bv, sizeof(bv));
	return (fpu_write(td, buf));
}

static void
exc_state(struct thread *td, uint32_t *out)
{
	const struct trapframe *tf = td->td_frame;
	uint64_t addr = 0;
	uint32_t trapno, err;

	if (tf->tf_err == 2) {				/* the syscall instruction (FreeBSD keeps its length here) */
		trapno = 133;				/* as macOS answers, with the number of the call as the error code */
		err = td->td_sa.original_code;
	} else {
		trapno = darwin_trapno(tf->tf_trapno);
		err = (uint32_t)tf->tf_err;
		if (tf->tf_trapno == T_PAGEFLT)
			addr = tf->tf_addr;
	}
	out[0] = trapno & 0xffff;			/* trapno, cpu (given as 0) */
	out[1] = err;
	memcpy(out + 2, &addr, sizeof(addr));
}

static void
debug_get(struct thread *td, uint32_t *out)
{
	struct dbreg db;
	uint64_t v[8] = { 0 };
	int i;

	if ((td->td_pcb->pcb_flags & PCB_DBREGS) != 0) {
		(void)fill_dbregs(td, &db);
		if (td == curthread)
			db.dr[6] = rdr6();
		for (i = 0; i < 4; i++)
			v[i] = db.dr[i];
		v[6] = db.dr[6];
		v[7] = db.dr[7];
	}
	memcpy(out, v, sizeof(v));
}

/* XNU debug_state_is_valid64: 0, or KR_INVALID_ARGUMENT */
static int
debug_set(struct thread *td, const uint32_t *in)
{
	struct dbreg db;
	uint64_t v[8];
	uint32_t dr7;
	int i;

	memcpy(v, in, sizeof(v));
	dr7 = (uint32_t)v[7];
	for (i = 0; i < 4; i++) {
		u_int rw = (dr7 >> (16 + i * 4)) & 3, len = (dr7 >> (18 + i * 4)) & 3;

		if (rw == 2 || (rw == 0 && len != 0))
			return (KR_INVALID_ARGUMENT);
		if ((dr7 & (2u << (i * 2))) != 0)			/* global enables */
			return (KR_INVALID_ARGUMENT);
		if ((dr7 & (1u << (i * 2))) != 0 && v[i] >= VM_MAXUSER_ADDRESS - PAGE_SIZE)
			return (KR_INVALID_ARGUMENT);
	}
	dr7 |= 1u << 10;
	dr7 &= ~((1u << 11) | (1u << 12) | (1u << 14) | (1u << 15));
	bzero(&db, sizeof(db));
	for (i = 0; i < 4; i++)
		db.dr[i] = v[i];
	db.dr[6] = (uint32_t)v[6];
	db.dr[7] = dr7;
	critical_enter();
	if (set_dbregs(td, &db) != 0) {
		critical_exit();
		return (KR_INVALID_ARGUMENT);
	}
	if (td == curthread)				/* the processor has them from now, not only after a switch */
		(void)set_dbregs(NULL, &db);
	critical_exit();
	return (KR_SUCCESS);
}

void
darwin_state_newthread(struct thread *newtd)
{
	clear_pcb_flags(newtd->td_pcb, PCB_DBREGS);	/* XNU: a new thread has no debug state */
}

int
darwin_state_get(struct thread *td, uint32_t flavor, uint32_t *state, uint32_t *count, void *buf)
{
	static const uint32_t list[] = { 1, 2, 3 }, lists[] = { THREAD, FLOAT, EXC, DEBUG, AVX, AVX512, PAGEIN };
	uint32_t max = *count, need;

	switch (flavor) {
	case LIST:
		need = 3;
		break;
	case LIST_NEW: case LIST_10_9: case LIST_10_13: case LIST_10_15:
		need = flavor - LIST_NEW + 4;
		break;
	case PAGEIN:
		need = 1;
		break;
	case THREAD64:	need = THREAD64_COUNT; break;
	case THREAD:	need = THREAD_COUNT; break;
	case FLOAT64:	need = FLOAT64_COUNT; break;
	case FLOAT:	need = FLOAT_COUNT; break;
	case EXC64:	need = EXC64_COUNT; break;
	case EXC:	need = EXC_COUNT; break;
	case DEBUG64:	need = DEBUG64_COUNT; break;
	case DEBUG:	need = DEBUG_COUNT; break;
	case AVX64:
		if (max != AVX64_COUNT)
			return (KR_INVALID_ARGUMENT);
		need = AVX64_COUNT;
		break;
	case AVX:	need = AVX_COUNT; break;
	case AVX512_64:
		if (max != AVX512_64_COUNT)
			return (KR_INVALID_ARGUMENT);
		need = AVX512_64_COUNT;
		break;
	case AVX512:	need = AVX512_COUNT; break;
	default:
		return (KR_INVALID_ARGUMENT);
	}
	if (max < need)
		return (KR_INVALID_ARGUMENT);
	if (((flavor == AVX64 || flavor == AVX) && !has_avx()) || ((flavor == AVX512_64 || flavor == AVX512) && !has_avx512()))
		return (KR_FAILURE);
	bzero(state, need * 4);
	switch (flavor) {
	case LIST:
		memcpy(state, list, sizeof(list));
		break;
	case LIST_NEW: case LIST_10_9: case LIST_10_13: case LIST_10_15:
		memcpy(state, lists, need * 4);
		break;
	case PAGEIN:
		break;
	case THREAD64:
		thread_regs(td->td_frame, state);
		break;
	case THREAD:
		state[0] = THREAD64; state[1] = THREAD64_COUNT;
		thread_regs(td->td_frame, state + 2);
		break;
	case FLOAT64: case AVX64: case AVX512_64:
		fpu_get(td, (uint8_t *)state, need * 4, buf);
		break;
	case FLOAT:
		state[0] = FLOAT64; state[1] = FLOAT64_COUNT;
		fpu_get(td, (uint8_t *)(state + 2), FLOAT64_COUNT * 4, buf);
		break;
	case AVX:
		state[0] = AVX64; state[1] = AVX64_COUNT;
		fpu_get(td, (uint8_t *)(state + 2), AVX64_COUNT * 4, buf);
		break;
	case AVX512:
		state[0] = AVX512_64; state[1] = AVX512_64_COUNT;
		fpu_get(td, (uint8_t *)(state + 2), AVX512_64_COUNT * 4, buf);
		break;
	case EXC64:
		exc_state(td, state);
		break;
	case EXC:
		state[0] = EXC64; state[1] = EXC64_COUNT;
		exc_state(td, state + 2);
		break;
	case DEBUG64:
		debug_get(td, state);
		break;
	case DEBUG:
		state[0] = DEBUG64; state[1] = DEBUG64_COUNT;
		debug_get(td, state + 2);
		break;
	}
	*count = need;
	return (KR_SUCCESS);
}

/* state has DARWIN_STATE_MAX words, zero beyond count */
int
darwin_state_set(struct thread *td, uint32_t flavor, const uint32_t *state, uint32_t count, void *buf)
{
	const uint8_t *s = (const uint8_t *)state;

#define	HEADER(f, n)	(state[0] == (f) && state[1] == (n))
	switch (flavor) {
	case THREAD64:
		return (count == THREAD64_COUNT ? set_thread_regs(td, state) : KR_INVALID_ARGUMENT);
	case THREAD:
		if (count != THREAD_COUNT || !HEADER(THREAD64, THREAD64_COUNT))
			return (KR_INVALID_ARGUMENT);
		return (set_thread_regs(td, state + 2));
	case FLOAT64:
		return (count == FLOAT64_COUNT ? fpu_set(td, s, count * 4, buf) : KR_INVALID_ARGUMENT);
	case FLOAT:
		if (count != FLOAT_COUNT || !HEADER(FLOAT64, FLOAT64_COUNT))
			return (KR_INVALID_ARGUMENT);
		return (fpu_set(td, s + 8, FLOAT64_COUNT * 4, buf));
	case AVX64:
		if (count != AVX64_COUNT)
			return (KR_INVALID_ARGUMENT);
		return (has_avx() ? fpu_set(td, s, count * 4, buf) : KR_FAILURE);
	case AVX:
		if (count != AVX_COUNT || !HEADER(AVX64, AVX64_COUNT))
			return (KR_INVALID_ARGUMENT);
		return (has_avx() ? fpu_set(td, s + 8, AVX64_COUNT * 4, buf) : KR_FAILURE);
	case AVX512_64:
		if (count != AVX512_64_COUNT)
			return (KR_INVALID_ARGUMENT);
		return (has_avx512() ? fpu_set(td, s, count * 4, buf) : KR_FAILURE);
	case AVX512:
		if (count != AVX512_COUNT || !HEADER(AVX512_64, AVX512_64_COUNT))
			return (KR_INVALID_ARGUMENT);
		return (has_avx512() ? fpu_set(td, s + 8, AVX512_64_COUNT * 4, buf) : KR_FAILURE);
	case DEBUG64:
		return (debug_set(td, state));		/* XNU does not look at the count here */
	case DEBUG:
		if (count != DEBUG_COUNT || !HEADER(DEBUG64, DEBUG64_COUNT))
			return (KR_INVALID_ARGUMENT);
		return (debug_set(td, state + 2));
	default:
		return (KR_INVALID_ARGUMENT);
	}
#undef HEADER
}

#else	/* !__amd64__ */

void *
darwin_state_buf_alloc(void)
{
	return (NULL);
}

void
darwin_state_newthread(struct thread *newtd __unused)
{
}

int
darwin_state_get(struct thread *td __unused, uint32_t flavor __unused, uint32_t *state __unused,
    uint32_t *count __unused, void *buf __unused)
{
	return (KR_INVALID_ARGUMENT);
}

int
darwin_state_set(struct thread *td __unused, uint32_t flavor __unused, const uint32_t *state __unused,
    uint32_t count __unused, void *buf __unused)
{
	return (KR_INVALID_ARGUMENT);
}
#endif
