// SPDX-License-Identifier: BSD-2-Clause
#ifndef STRACE_ARGS_H_
#define STRACE_ARGS_H_

#ifdef __bpf__
	#include <vmlinux.h>
#else
	#include <stdbool.h>
#endif

typedef enum strace_mode
{
	MODE_TRACE_ONE_PROCESS,
	MODE_TRACE_ALL_BUT_STRACE
} strace_mode;

typedef struct strace_args
{
	union
	{
		uint32_t bits;

		struct
		{
			uint32_t mode : 1;
			uint32_t has_ringbuf : 1;
		};
	};

	uint32_t pid;
} strace_args;

#endif
