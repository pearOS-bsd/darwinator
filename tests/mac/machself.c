/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The routines of mach_port.defs, mach_vm.defs, task.defs and thread_act.defs that a program calls on itself.  Prints every answer (kern_return_t and the
 * values that do not change from run to run), so the output of a Mac and of pearOS can be compared line by line.  cc -O1 -o machself machself.c
 */
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/clock.h>
#include <mach/vm_purgable.h>
#include <stdio.h>
#include <unistd.h>

#define	P(name, kr, ...)	do { kern_return_t k_ = (kr); printf("%-34s %#x", name, k_); if (k_ == KERN_SUCCESS) { printf(" " __VA_ARGS__); } printf("\n"); } while (0)

int
main(void)
{
	mach_port_t me = mach_task_self(), th = mach_thread_self();
	mach_port_name_t r = 0, set = 0, c = 0;
	mach_port_type_t type = 0;
	mach_port_urefs_t refs = 0;
	mach_msg_type_number_t n;
	mach_vm_address_t a = 0;
	vm_size_t pg = vm_page_size;

	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(30);
	P("mach_port_allocate", mach_port_allocate(me, MACH_PORT_RIGHT_RECEIVE, &r), "");
	P("mach_port_insert_right", mach_port_insert_right(me, r, r, MACH_MSG_TYPE_MAKE_SEND), "");
	P("mach_port_type", mach_port_type(me, r, &type), "%#x", type);
	P("mach_port_get_refs", mach_port_get_refs(me, r, MACH_PORT_RIGHT_SEND, &refs), "%u", refs);
	P("mach_port_allocate set", mach_port_allocate(me, MACH_PORT_RIGHT_PORT_SET, &set), "");
	P("mach_port_insert_member", mach_port_insert_member(me, r, set), "");
	{
		mach_port_name_array_t m = NULL;

		n = 0;
		P("mach_port_get_set_status", mach_port_get_set_status(me, set, &m, &n), "%u member(s), ours %d", n, n > 0 && m[0] == r);
	}
	P("mach_port_extract_member", mach_port_extract_member(me, r, set), "");
	P("mach_port_extract_member again", mach_port_extract_member(me, r, set), "");
	P("mach_port_move_member", mach_port_move_member(me, r, set), "");
	P("mach_port_move_member out", mach_port_move_member(me, r, MACH_PORT_NULL), "");
	P("mach_port_rename", mach_port_rename(me, set, set + 0x10000), "");
	{
		struct mach_port_limits lim = { 16 };

		P("mach_port_set_attributes limits", mach_port_set_attributes(me, r, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, MACH_PORT_LIMITS_INFO_COUNT), "");
		n = MACH_PORT_LIMITS_INFO_COUNT; lim.mpl_qlimit = 0;
		P("mach_port_get_attributes limits", mach_port_get_attributes(me, r, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&lim, &n), "qlimit %u", lim.mpl_qlimit);
	}
	{
		mach_port_status_t st = { 0 };

		n = MACH_PORT_RECEIVE_STATUS_COUNT;
		P("mach_port_get_attributes status", mach_port_get_attributes(me, r, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)&st, &n), "msgs %u qlimit %u srights %u", st.mps_msgcount, st.mps_qlimit, st.mps_srights != 0);
	}
	{
		natural_t kt = 0;
		mach_vm_address_t addr = 0;

		P("mach_port_kobject task", mach_port_kobject(me, me, &kt, &addr), "type %u", kt);
	}
	{
		mach_port_options_t o = { .flags = MPO_INSERT_SEND_RIGHT | MPO_CONTEXT_AS_GUARD };

		P("mach_port_construct", mach_port_construct(me, &o, 0x1234, &c), "");
		P("mach_port_destruct", mach_port_destruct(me, c, -1, 0x1234), "");
		P("mach_port_guard", mach_port_guard(me, r, 0x55, 0), "");
		P("mach_port_unguard", mach_port_unguard(me, r, 0x55), "");
	}
	P("mach_port_mod_refs -1", mach_port_mod_refs(me, r, MACH_PORT_RIGHT_SEND, -1), "");
	P("mach_port_deallocate (none left)", mach_port_deallocate(me, r), "");

	P("mach_vm_allocate", mach_vm_allocate(me, &a, 4 * pg, VM_FLAGS_ANYWHERE), "");
	P("mach_vm_protect read", mach_vm_protect(me, a, pg, FALSE, VM_PROT_READ), "");
	P("mach_vm_protect read write", mach_vm_protect(me, a, pg, FALSE, VM_PROT_READ | VM_PROT_WRITE), "");
	P("mach_vm_inherit", mach_vm_inherit(me, a, pg, VM_INHERIT_NONE), "");
	P("mach_vm_behavior_set", mach_vm_behavior_set(me, a, pg, VM_BEHAVIOR_SEQUENTIAL), "");
	P("mach_vm_msync", mach_vm_msync(me, a, pg, VM_SYNC_SYNCHRONOUS), "");
	{
		integer_t disp = 0, ref = 0;

		*(volatile char *)(uintptr_t)a = 1;
		P("mach_vm_page_query touched", mach_vm_page_query(me, a, &disp, &ref), "present %d", (disp & VM_PAGE_QUERY_PAGE_PRESENT) != 0);
	}
	{
		int state = VM_PURGABLE_NONVOLATILE;
		mach_vm_address_t pa = 0;

		P("mach_vm_allocate purgable", mach_vm_allocate(me, &pa, pg, VM_FLAGS_ANYWHERE | VM_FLAGS_PURGABLE), "");
		P("mach_vm_purgable_control get", mach_vm_purgable_control(me, pa, VM_PURGABLE_GET_STATE, &state), "state %d", state);
		state = VM_PURGABLE_VOLATILE;
		P("mach_vm_purgable_control volatile", mach_vm_purgable_control(me, pa, VM_PURGABLE_SET_STATE, &state), "was %d", state);
		state = VM_PURGABLE_NONVOLATILE;
		P("mach_vm_purgable_control back", mach_vm_purgable_control(me, pa, VM_PURGABLE_SET_STATE, &state), "was %d", state);
	}
	P("mach_vm_deallocate", mach_vm_deallocate(me, a, 4 * pg), "");

	{
		struct mach_task_basic_info bi;

		n = MACH_TASK_BASIC_INFO_COUNT;
		P("task_info MACH_TASK_BASIC_INFO", task_info(me, MACH_TASK_BASIC_INFO, (task_info_t)&bi, &n), "count %u", n);
	}
	{
		struct task_category_policy cp = { 0 };
		boolean_t def = FALSE;

		n = TASK_CATEGORY_POLICY_COUNT;
		P("task_policy_get category", task_policy_get(me, TASK_CATEGORY_POLICY, (task_policy_t)&cp, &n, &def), "role %d", cp.role);
	}
	{
		thread_act_array_t t = NULL;

		n = 0;
		P("task_threads", task_threads(me, &t, &n), "%u", n);
	}
	{
		mach_port_t p = 0;

		P("task_get_special_port bootstrap", task_get_special_port(me, TASK_BOOTSTRAP_PORT, &p), "%d", p != 0);
		P("task_get_special_port host", task_get_special_port(me, TASK_HOST_PORT, &p), "%d", p != 0);
		P("task_get_special_port name", task_get_special_port(me, TASK_NAME_PORT, &p), "%d", p != 0);
	}
	{
		struct thread_basic_info tb;
		struct thread_identifier_info id;
		struct thread_extended_info ex;

		n = THREAD_BASIC_INFO_COUNT;
		P("thread_info basic", thread_info(th, THREAD_BASIC_INFO, (thread_info_t)&tb, &n), "run_state %d", tb.run_state);
		n = THREAD_IDENTIFIER_INFO_COUNT;
		P("thread_info identifier", thread_info(th, THREAD_IDENTIFIER_INFO, (thread_info_t)&id, &n), "%d", id.thread_id != 0);
		n = THREAD_EXTENDED_INFO_COUNT;
		P("thread_info extended", thread_info(th, THREAD_EXTENDED_INFO, (thread_info_t)&ex, &n), "priority set %d", ex.pth_curpri > 0);
	}
	{
		thread_extended_policy_data_t ep = { 1 };
		thread_precedence_policy_data_t pp = { 1 };
		thread_affinity_policy_data_t af = { 1 };
		boolean_t def = FALSE;

		P("thread_policy_set extended", thread_policy_set(th, THREAD_EXTENDED_POLICY, (thread_policy_t)&ep, THREAD_EXTENDED_POLICY_COUNT), "");
		P("thread_policy_set precedence", thread_policy_set(th, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&pp, THREAD_PRECEDENCE_POLICY_COUNT), "");
		P("thread_policy_set affinity", thread_policy_set(th, THREAD_AFFINITY_POLICY, (thread_policy_t)&af, THREAD_AFFINITY_POLICY_COUNT), "");
		n = THREAD_PRECEDENCE_POLICY_COUNT; pp.importance = 0;
		P("thread_policy_get precedence", thread_policy_get(th, THREAD_PRECEDENCE_POLICY, (thread_policy_t)&pp, &n, &def), "importance %d", pp.importance);
	}
	P("thread_abort_safely", thread_abort_safely(th), "");
	{
		exception_mask_t masks[16];
		mach_port_t ports[16];
		exception_behavior_t beh[16];
		thread_state_flavor_t fl[16];

		n = 16;
		P("thread_get_exception_ports", thread_get_exception_ports(th, EXC_MASK_BAD_ACCESS, masks, &n, ports, beh, fl), "%u", n);
		n = 16;
		P("host_get_exception_ports", host_get_exception_ports(mach_host_self(), EXC_MASK_BAD_ACCESS, masks, &n, ports, beh, fl), "");
	}
	{
		mach_port_t clk = 0;
		mach_timespec_t ts;
		int res = 0;

		P("host_get_clock_service", host_get_clock_service(mach_host_self(), SYSTEM_CLOCK, &clk), "");
		P("clock_get_time", clock_get_time(clk, &ts), "%d", ts.tv_sec > 0);
		n = 1;
		P("clock_get_attributes res", clock_get_attributes(clk, CLOCK_GET_TIME_RES, (clock_attr_t)&res, &n), "%d", res);
	}
	{
		processor_set_name_t ps = 0;
		host_priority_info_data_t pri;

		P("processor_set_default", processor_set_default(mach_host_self(), &ps), "");
		n = HOST_PRIORITY_INFO_COUNT;
		P("host_info priority", host_info(mach_host_self(), HOST_PRIORITY_INFO, (host_info_t)&pri, &n), "user %d", pri.user_priority);
	}
	{
		mach_port_t corpse = 0;

		P("task_generate_corpse", task_generate_corpse(me, &corpse), "");
	}
	return (0);
}
