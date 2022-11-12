// SPDX-License-Identifier: BSD-2-Clause
#ifndef UTIL_H_
#define UTIL_H_

#include <stdint.h>

void     remove_rlimit_memlock(void);
uint32_t launch_stopped_process(int argc, char* const* argv);
void     start_running_stopped_process(uint32_t child);

#endif
