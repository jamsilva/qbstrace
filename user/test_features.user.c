// SPDX-License-Identifier: BSD-2-Clause
#include <test_features.h>
#include <test_features.skel.h>

static void default_features(features* f)
{
	f->has_ringbuf = false;
}

void test_features(features* f)
{
	struct test_features_bpf* skel = test_features_bpf__open_and_load();
	default_features(f);

	if (skel == NULL)
	{
		fputs("Error loading feature testing skeleton.\n", stderr);
		return;
	}

	if (test_features_bpf__attach(skel) != 0)
	{
		fputs("Error attaching feature testing skeleton.\n", stderr);
		test_features_bpf__destroy(skel);
		return;
	}

	f->has_ringbuf = skel->bss->has_ringbuf;
	test_features_bpf__destroy(skel);
}
