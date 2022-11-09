// SPDX-License-Identifier: BSD-2-Clause
#ifndef TEST_FEATURES_H_
#define TEST_FEATURES_H_

#include <stdbool.h>

typedef struct features
{
	bool has_ringbuf;
} features;

void test_features(features* f);

#endif
