// SPDX-License-Identifier: BSD-2-Clause
#include <asm/unistd_64.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <packet_types.h>
#include <tracer.h>
#include <test_features.h>
#include <util.h>
#include <sys/syscall.h>

void handle_sys_enter_packet(bpf_tracer* tracer, sys_enter_packet* data, size_t size __attribute__((unused)))
{
	printf("TID %" PRIu32 " of PID %" PRIu32 " entered syscall %ld at ktime %" PRIu64 ".\n", data->common.tid, data->common.pid, data->common.syscall_id, data->common.ktime);

	if (data->common.syscall_id == __NR_exit_group)
		exit_bpf_tracer(tracer);
}

void handle_sys_exit_packet(bpf_tracer* tracer __attribute__((unused)), sys_exit_packet* data, size_t size __attribute__((unused)))
{
	printf("TID %" PRIu32 " of PID %" PRIu32 " exited syscall %ld at ktime %" PRIu64 " with value %ld.\n", data->common.tid, data->common.pid, data->common.syscall_id, data->common.ktime, data->retval);
}

void ev_handler(bpf_tracer* tracer, void* data, size_t size)
{
	switch (((common_tracer_packet*) data)->tag)
	{
		case TAG_SYS_ENTER: return handle_sys_enter_packet(tracer, data, size);
		case TAG_SYS_EXIT:  return handle_sys_exit_packet(tracer, data, size);
	}
}

void lost_handler(bpf_tracer* tracer __attribute__((unused)), size_t cnt)
{
	fprintf(stderr, "Lost %zd events!\n", cnt);
}

int main(int argc, char* const* argv)
{
	bool launched_process = false;
	uint32_t pid = 0;

	if (argc > 1)
		pid = (uint32_t) strtoul(argv[1], NULL, 10);

	if (pid == 0)
	{
		launched_process = true;
		pid = launch_stopped_process(argc - 1, argv + 1);

		if (pid == 0)
		{
			fputs("Error running command.\n", stderr);
			exit(1);
		}
	}

	remove_rlimit_memlock();
	features f;
	test_features(&f);
	tracing_args a;
	a.has_ringbuf = f.has_ringbuf;

	if (pid == 0)
	{
		a.mode = TRACING_MODE_ALL_BUT_TRACER;
		a.id = (uint32_t) getpid();
		fputs("Running in TRACING_MODE_ALL_BUT_TRACER.\n", stderr);
	}
	else
	{
		a.mode = TRACING_MODE_ONE_PROCESS;
		a.id = pid;
		fputs("Running in TRACING_MODE_ONE_PROCESS.\n", stderr);
	}

	bpf_tracer* tracer = create_bpf_tracer(&a, &ev_handler, &lost_handler);

	if (launched_process)
		start_running_stopped_process(pid);

	run_bpf_tracer(tracer);
	return 0;
}
