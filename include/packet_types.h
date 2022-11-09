// SPDX-License-Identifier: BSD-2-Clause
#ifndef PACKET_TYPES_H_
#define PACKET_TYPES_H_

#ifdef __bpf__
	#include <vmlinux.h>
#else
	#include <stdint.h>
#endif

#define MAX_ARGS     6
#define MAX_STR_ARGS 3

// The kernel doesn't allow more than this; also, this must be a multiple of the page size
#define PERCPU_BUFSIZE (32 * 1024)

typedef enum strace_packet_tag
{
	TAG_SYS_ENTER,
	TAG_SYS_EXIT
} strace_packet_tag;

typedef struct strace_common_packet
{
	union
	{
		uint32_t info_bits;

		struct
		{
			uint32_t tag : 1;
		};
	};

	uint32_t pid;
	uint32_t tid;
	long     syscall_id;
	uint64_t ktime;
} strace_common_packet;

typedef struct sys_enter_packet
{
	strace_common_packet common;
	unsigned long        value_or_buf_index[6];
	char                 buf[0]; // Variable-length buffer for strings, structs, etc.
} sys_enter_packet;

typedef struct sys_exit_packet
{
	strace_common_packet common;
	long                 retval;
} sys_exit_packet;

typedef union largest_strace_packet
{
	char buf[PERCPU_BUFSIZE];
} largest_strace_packet;

#endif
