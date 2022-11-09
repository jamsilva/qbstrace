// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <packet_types.h>
#include <strace_args.h>

const char LICENSE[] SEC("license") = "Dual BSD/GPL";

#if defined(__TARGET_ARCH_x86)
	#if defined(__KERNEL__) || defined(__VMLINUX_H__)
		#define __PT_PARM6_REG  r9
		#define __PT_SYSCALL_ID orig_ax
	#elif defined(__i386__)
		#define __PT_PARM6_REG  __unsupported__
		#define __PT_SYSCALL_ID orig_eax
	#else
		#define __PT_PARM6_REG  r9
		#define __PT_SYSCALL_ID orig_rax
	#endif
#elif defined(__TARGET_ARCH_s390)
	#define __PT_PARM6_REG  gprs[7]
	#define __PT_SYSCALL_ID orig_gpr2
#elif defined(__TARGET_ARCH_arm)
	#define __PT_PARM6_REG  uregs[5]
	#define __PT_SYSCALL_ID uregs[7]
#elif defined(__TARGET_ARCH_arm64)
	#define __PT_PARM6_REG  regs[5]
	#define __PT_SYSCALL_ID regs[8]
#elif defined(__TARGET_ARCH_mips)
	#define __PT_PARM6_REG  regs[9]
	#define __PT_SYSCALL_ID __unsupported__
#elif defined(__TARGET_ARCH_powerpc)
	#define __PT_PARM6_REG  gpr[8]
	#define __PT_SYSCALL_ID orig_gpr3
#elif defined(__TARGET_ARCH_sparc)
	#define __PT_PARM5_REG  u_regs[UREG_I5]
	#define __PT_SYSCALL_ID u_regs[UREG_G1]
#elif defined(__TARGET_ARCH_riscv)
	#define __PT_PARM6_REG  a5
	#define __PT_SYSCALL_ID orig_a0
#elif defined(__TARGET_ARCH_arc)
	#define __PT_PARM6_REG  scratch.r5
	#define __PT_SYSCALL_ID scratch.r8
#else
	#define __PT_PARM6_REG  __unsupported__
	#define __PT_SYSCALL_ID __unsupported__
#endif

#define PT_REGS_PARM6_CORE(x) BPF_CORE_READ(__PT_REGS_CAST(x), __PT_PARM6_REG)
#define PT_SYSCALL_ID_CORE(x) BPF_CORE_READ(__PT_REGS_CAST(x), __PT_SYSCALL_ID)

// This variable and the two following maps are configured by strace.user.c
const volatile strace_args args;

struct
{
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
} event_buffer SEC(".maps");

struct
{
	__uint(type,        BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key,         uint32_t);
	__type(value,       largest_strace_packet);
} temp_storage SEC(".maps");

static __always_inline void fill_common_packet_data(strace_common_packet* data, strace_packet_tag tag, uint64_t tid_pid, uint64_t syscall_id)
{
	data->tag = tag;
	data->pid = (uint32_t) tid_pid;
	data->tid = (uint32_t) (tid_pid >> 32);
	data->syscall_id = syscall_id;
	data->ktime = bpf_ktime_get_ns();
}

static __always_inline void* packet_prepare(uint64_t size)
{
	int zero = 0;
	void* allocation;

	if (args.has_ringbuf)
		allocation = bpf_ringbuf_reserve(&event_buffer, size, 0);
	else
		allocation = bpf_map_lookup_elem(&temp_storage, &zero);

	if (allocation == NULL)
		bpf_printk("Failure in packet_prepare - packet will be dropped.\n");

	return allocation;
}

static __always_inline void packet_submit(void* ctx, void* data, uint64_t size)
{
	if (args.has_ringbuf)
	{
		bpf_ringbuf_submit(data, 0);
		return;
	}

	long err = bpf_perf_event_output(ctx, &event_buffer, BPF_F_CURRENT_CPU, data, size);

	if (err != 0)
		bpf_printk("Failure in packet_submit - packet will be dropped.\n");
}

SEC("raw_tracepoint/sys_enter")
int BPF_PROG(handle_sys_enter, struct pt_regs* regs, long syscall_id)
{
	uint64_t tid_pid = bpf_get_current_pid_tgid();
	uint32_t pid = (uint32_t) tid_pid;

	if ((args.mode == MODE_TRACE_ONE_PROCESS) && (pid != args.pid))
		return 0;

	if ((args.mode == MODE_TRACE_ALL_BUT_STRACE) && (pid == args.pid))
		return 0;

	sys_enter_packet* data = packet_prepare(sizeof(sys_enter_packet));

	if (data == NULL)
		return 0;

	fill_common_packet_data((void*) data, TAG_SYS_ENTER, tid_pid, syscall_id);
	packet_submit(ctx, data, sizeof(sys_enter_packet));
	return 0;
}

SEC("raw_tracepoint/sys_exit")
int BPF_PROG(handle_sys_exit, struct pt_regs* regs, long retval)
{
	uint64_t tid_pid = bpf_get_current_pid_tgid();
	uint32_t pid = (uint32_t) tid_pid;

	if ((args.mode == MODE_TRACE_ONE_PROCESS) && (pid != args.pid))
		return 0;

	if ((args.mode == MODE_TRACE_ALL_BUT_STRACE) && (pid == args.pid))
		return 0;

	sys_exit_packet* data = packet_prepare(sizeof(sys_exit_packet));

	if (data == NULL)
		return 0;

	fill_common_packet_data((void*) data, TAG_SYS_EXIT, tid_pid, PT_SYSCALL_ID_CORE(regs));
	data->retval = retval;
	packet_submit(ctx, data, sizeof(sys_exit_packet));
	return 0;
}
