// SPDX-License-Identifier: BSD-2-Clause
#include <bpf/libbpf.h>
#include <strace.h>
#include <strace.skel.h>

typedef struct bpf_strace
{
	struct strace_bpf*  skel;
	event_handler       handler;
	lost_event_handler  lost_handler;

	union
	{
		struct ring_buffer* ring_buffer;
		struct perf_buffer* perf_buffer;
	};
} bpf_strace;

static int ring_event_adapter(void* ctx, void* data, size_t size)
{
	(*((bpf_strace**) ctx))->handler(NULL, data, size);
	return 0;
}

static void perf_event_adapter(void* ctx, int cpu, void* data, __u32 size)
{
	(*((bpf_strace**) ctx))->handler(NULL, data, size);
}

static void perf_lost_event_adapter(void* ctx, int cpu, __u64 cnt)
{
	(*((bpf_strace**) ctx))->lost_handler(NULL, cnt);
}

void run_bpf_strace(strace_args* args, event_handler handler, lost_event_handler lost_handler)
{
	bpf_strace* ctx = malloc(sizeof(bpf_strace));

	if (ctx == NULL)
	{
		fputs("Error allocating memory for strace skeleton context.\n", stderr);
		return;
	}

	ctx->skel = strace_bpf__open();

	if (ctx->skel == NULL)
	{
		fputs("Error opening strace skeleton.\n", stderr);
		goto cleanup_after_malloc;
	}

	int err;
	memcpy(&ctx->skel->rodata->args, args, sizeof(*args));

	if (args->has_ringbuf)
	{
		err =  bpf_map__set_max_entries(ctx->skel->maps.temp_storage, 0);
		err |= bpf_map__set_autocreate(ctx->skel->maps.temp_storage, false);
		err |= bpf_map__set_type(ctx->skel->maps.event_buffer, BPF_MAP_TYPE_RINGBUF);
		err |= bpf_map__set_max_entries(ctx->skel->maps.event_buffer, 256 * 1024); // 256 KB
	}
	else
	{
		err =  bpf_map__set_max_entries(ctx->skel->maps.temp_storage, 1);
		err |= bpf_map__set_type(ctx->skel->maps.event_buffer, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
		err |= bpf_map__set_key_size(ctx->skel->maps.event_buffer, sizeof(int));
		err |= bpf_map__set_value_size(ctx->skel->maps.event_buffer, sizeof(int));
	}

	if (err != 0)
	{
		fputs("Error preparing strace maps.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	if (strace_bpf__load(ctx->skel) != 0)
	{
		fputs("Error loading strace skeleton.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	if (strace_bpf__attach(ctx->skel) != 0)
	{
		fputs("Error attaching strace skeleton.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	ctx->handler = handler;
	ctx->lost_handler = lost_handler;

	if (args->has_ringbuf)
	{
		ctx->ring_buffer = ring_buffer__new(bpf_map__fd(ctx->skel->maps.event_buffer), &ring_event_adapter, &ctx, NULL);
		err = (ctx->ring_buffer == NULL);
	}
	else
	{
		ctx->perf_buffer = perf_buffer__new(bpf_map__fd(ctx->skel->maps.event_buffer), 8 /* pages, >= 32 KB per CPU */, &perf_event_adapter, &perf_lost_event_adapter, &ctx, NULL);
		err = (ctx->perf_buffer == NULL);
	}

	if (err != 0)
	{
		fputs("Error creating strace event buffer.\n", stderr);
		goto cleanup_after_bpf_open;
	}

	while (true)
	{
		if (args->has_ringbuf)
			err = ring_buffer__poll(ctx->ring_buffer, 100 /* timeout, ms */);
		else
			err = perf_buffer__poll(ctx->perf_buffer, 100 /* timeout, ms */);

		if (err >= 0)
			continue;

		/* Ctrl-C will cause -EINTR, don't print error message in that case. */
		if (err != -EINTR)
			printf("Error polling event buffer: %d\n", err);

		break;
	}

	if (args->has_ringbuf)
		ring_buffer__free(ctx->ring_buffer);
	else
		perf_buffer__free(ctx->perf_buffer);

cleanup_after_bpf_open:
	strace_bpf__destroy(ctx->skel);
cleanup_after_malloc:
	free(ctx);
}
