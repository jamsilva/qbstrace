// SPDX-License-Identifier: BSD-2-Clause
#include <sys/resource.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <packet_types.h>
#include <strace.h>
#include <test_features.h>

void bump_memlock_rlimit()
{
	struct rlimit rlim_new =
	{
		.rlim_cur = RLIM_INFINITY,
		.rlim_max = RLIM_INFINITY
	};

	if (setrlimit(RLIMIT_MEMLOCK, &rlim_new) == 0)
		return;

	fputs("Failed to increase RLIMIT_MEMLOCK limit!\n", stderr);
	exit(1);
}

void handle_sys_enter_packet(sys_enter_packet* data)
{
	printf("TID %" PRIu32 " of PID %" PRIu32 " entered syscall %ld at ktime %" PRIu64 ".\n", data->common.tid, data->common.pid, data->common.syscall_id, data->common.ktime);
}

void handle_sys_exit_packet(sys_exit_packet* data)
{
	printf("TID %" PRIu32 " of PID %" PRIu32 " exited syscall %ld at ktime %" PRIu64 " with value %ld.\n", data->common.tid, data->common.pid, data->common.syscall_id, data->common.ktime, data->retval);
}

void ev_handler(void* ctx, void* data, size_t size)
{
	switch (((strace_common_packet*) data)->tag)
	{
		case TAG_SYS_ENTER: return handle_sys_enter_packet(data);
		case TAG_SYS_EXIT:  return handle_sys_exit_packet(data);
	}
}

void lost_handler(void* ctx, size_t cnt)
{
	fprintf(stderr, "Lost %zd events!\n", cnt);
}

int main(int argc, const char* const* argv)
{
	bump_memlock_rlimit();
	features f;
	test_features(&f);
	strace_args a;
	a.has_ringbuf = f.has_ringbuf;

	if (argc == 1)
	{
		a.mode = MODE_TRACE_ALL_BUT_STRACE;
		a.pid = (uint32_t) getpid();
		fputs("Running in MODE_TRACE_ALL_BUT_STRACE.\n", stderr);
	}
	else
	{
		a.mode = MODE_TRACE_ONE_PROCESS;
		a.pid = (uint32_t) strtoul(argv[1], NULL, 10);
		fputs("Running in MODE_TRACE_ONE_PROCESS.\n", stderr);
	}

	run_bpf_strace(&a, &ev_handler, &lost_handler);
	return 0;
}
