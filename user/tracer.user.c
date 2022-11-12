// SPDX-License-Identifier: BSD-2-Clause
#include <bpf/libbpf.h>
#include <tracer.h>
#include <tracer.skel.h>

typedef struct bpf_tracer
{
	bool                running;
	bool                has_ringbuf;
	struct tracer_bpf*  skel;
	event_handler       handler;
	lost_event_handler  lost_handler;

	union
	{
		struct ring_buffer* ring_buffer;
		struct perf_buffer* perf_buffer;
	};
} bpf_tracer;

static int ring_event_adapter(void* ctx, void* data, size_t size)
{
	bpf_tracer* tracer = (bpf_tracer*) ctx;
	tracer->handler(tracer, data, size);
	return 0;
}

static void perf_event_adapter(void* ctx, int cpu __attribute__((unused)), void* data, __u32 size)
{
	bpf_tracer* tracer = (bpf_tracer*) ctx;
	tracer->handler(tracer, data, size);
}

static void perf_lost_event_adapter(void* ctx, int cpu __attribute__((unused)), __u64 cnt)
{
	bpf_tracer* tracer = (bpf_tracer*) ctx;
	tracer->lost_handler(tracer, cnt);
}

bpf_tracer* create_bpf_tracer(tracing_args* args, event_handler handler, lost_event_handler lost_handler)
{
	bpf_tracer* tracer = malloc(sizeof(bpf_tracer));
	tracer->has_ringbuf = args->has_ringbuf;
	tracer->running = true;

	if (tracer == NULL)
	{
		fputs("Error allocating memory for tracer skeleton context.\n", stderr);
		return NULL;
	}

	tracer->skel = tracer_bpf__open();

	if (tracer->skel == NULL)
	{
		fputs("Error opening tracer skeleton.\n", stderr);
		goto cleanup_after_malloc;
	}

	int err;
	memcpy(&tracer->skel->rodata->args, args, sizeof(*args));

	if (tracer->has_ringbuf)
	{
		err =  bpf_map__set_max_entries(tracer->skel->maps.temp_storage, 0);
		err |= bpf_map__set_autocreate(tracer->skel->maps.temp_storage, false);
		err |= bpf_map__set_type(tracer->skel->maps.event_buffer, BPF_MAP_TYPE_RINGBUF);
		err |= bpf_map__set_max_entries(tracer->skel->maps.event_buffer, 256 * 1024); // 256 KB
	}
	else
	{
		err =  bpf_map__set_max_entries(tracer->skel->maps.temp_storage, 1);
		err |= bpf_map__set_type(tracer->skel->maps.event_buffer, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
		err |= bpf_map__set_key_size(tracer->skel->maps.event_buffer, sizeof(int));
		err |= bpf_map__set_value_size(tracer->skel->maps.event_buffer, sizeof(int));
	}

	if (err != 0)
	{
		fputs("Error preparing tracer maps.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	if (tracer_bpf__load(tracer->skel) != 0)
	{
		fputs("Error loading tracer skeleton.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	if (tracer_bpf__attach(tracer->skel) != 0)
	{
		fputs("Error attaching tracer skeleton.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	tracer->handler = handler;
	tracer->lost_handler = lost_handler;

	if (tracer->has_ringbuf)
	{
		tracer->ring_buffer = ring_buffer__new(bpf_map__fd(tracer->skel->maps.event_buffer), &ring_event_adapter, tracer, NULL);
		err = (tracer->ring_buffer == NULL);
	}
	else
	{
		tracer->perf_buffer = perf_buffer__new(bpf_map__fd(tracer->skel->maps.event_buffer), 8 /* pages, >= 32 KB per CPU */, &perf_event_adapter, &perf_lost_event_adapter, tracer, NULL);
		err = (tracer->perf_buffer == NULL);
	}

	if (err != 0)
	{
		fputs("Error creating tracer event buffer.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	return tracer;

cleanup_after_bpf_open:
	tracer_bpf__destroy(tracer->skel);
cleanup_after_malloc:
	free(tracer);
	return NULL;
}

void run_bpf_tracer(bpf_tracer* tracer)
{
	int err;

	while (tracer->running)
	{
		if (tracer->has_ringbuf)
			err = ring_buffer__poll(tracer->ring_buffer, 100 /* timeout, ms */);
		else
			err = perf_buffer__poll(tracer->perf_buffer, 100 /* timeout, ms */);

		if (err >= 0)
			continue;

		/* Ctrl-C will cause -EINTR, don't print error message in that case. */
		if (err != -EINTR)
			printf("Error polling event buffer: %d\n", err);

		break;
	}

	if (tracer->has_ringbuf)
		ring_buffer__free(tracer->ring_buffer);
	else
		perf_buffer__free(tracer->perf_buffer);

	tracer_bpf__destroy(tracer->skel);
	free(tracer);
}

void exit_bpf_tracer(bpf_tracer* tracer)
{
	tracer->running = false;
}
