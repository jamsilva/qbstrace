// SPDX-License-Identifier: BSD-2-Clause
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <util.h>

void remove_rlimit_memlock()
{
	struct rlimit r;
	r.rlim_cur = r.rlim_max = RLIM_INFINITY;

	if (setrlimit(RLIMIT_MEMLOCK, &r) == 0)
		return;

	fputs("Failed to set RLIMIT_MEMLOCK value!\n", stderr);
	exit(1);
}

uint32_t launch_stopped_process(int argc __attribute__((unused)), char* const* argv)
{
	pid_t child = fork();

	if (child < 0)
		return 0;

	if (child == 0)
	{
		ptrace(PTRACE_TRACEME, 0, NULL, NULL);

		if (execvp(argv[0], argv) == -1)
			_exit(1);
	}

	int status;
	ptrace(PTRACE_SETOPTIONS, child, PTRACE_O_TRACEEXEC, NULL);
	waitpid(child, &status, 0);

	if (WIFEXITED(status))
		return 0;

	return child;
}

void start_running_stopped_process(uint32_t child)
{
	ptrace(PTRACE_DETACH, child, NULL, NULL);
}
