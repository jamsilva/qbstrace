// SPDX-License-Identifier: BSD-2-Clause
#ifndef TRACER_H_
#define TRACER_H_

#include <stddef.h>
#include <tracing_args.h>

typedef struct bpf_tracer bpf_tracer;

typedef void (*event_handler)(bpf_tracer*, void*, size_t);
typedef void (*lost_event_handler)(bpf_tracer*, size_t);

bpf_tracer* create_bpf_tracer(tracing_args* args, event_handler handler, lost_event_handler lost_handler);
void run_bpf_tracer(bpf_tracer* tracer);
void exit_bpf_tracer(bpf_tracer* tracer);

#endif
