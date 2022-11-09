// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

const char LICENSE[] SEC("license") = "Dual BSD/GPL";

bool has_ringbuf = false;

SEC("tracepoint/syscalls/sys_exit_bpf")
int test_features()
{
	has_ringbuf = bpf_core_enum_value_exists(enum bpf_map_type, BPF_MAP_TYPE_RINGBUF);
	return 0;
}
