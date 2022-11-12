// SPDX-License-Identifier: BSD-2-Clause
#ifndef TRACING_ARGS_H_
#define TRACING_ARGS_H_

#ifdef __bpf__
	#include <vmlinux.h>
#else
	#include <stdbool.h>
#endif

typedef enum tracing_mode
{
	TRACING_MODE_ONE_PROCESS,
	TRACING_MODE_ALL_BUT_TRACER
} tracing_mode;

typedef struct tracing_args
{
	uint32_t has_ringbuf  : 1;
	uint32_t mode         : 1; // perf trace -a flag support
	uint32_t id;
} tracing_args;

#endif
