// SPDX-License-Identifier: BSD-2-Clause
#ifndef STRACE_H_
#define STRACE_H_

#include <stddef.h>
#include <strace_args.h>

typedef void (*event_handler)(void*, void*, size_t);
typedef void (*lost_event_handler)(void*, size_t);

void run_bpf_strace(strace_args* args, event_handler handler, lost_event_handler lost_handler);

#endif
