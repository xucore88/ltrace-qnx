/*
 * QNX/Neutrino backend definitions for ltrace.
 */
#ifndef LTRACE_QNX_OS_H
#define LTRACE_QNX_OS_H

#include <pthread.h>
#include <sys/procfs.h>

#define OS_HAVE_PROCESS_DATA

struct os_process_data {
	int fd;                 /* /proc/<pid>/as control descriptor */
	int owns_fd;            /* non-zero for the leader that opened fd */
	int running;            /* process is currently resumed (leader only) */
	int pending_new;        /* cloned child still needs EVENT_NEW */
	int fork_clean;         /* parent kernel breakpoints temporarily removed */
	int should_reap;        /* ltrace is this process's real parent */
	pthread_t tid;          /* QNX thread ID represented by this task */
	pid_t qpid;             /* real QNX process ID */
	procfs_status status;
	int have_status;
	unsigned long long initial_stack;
	arch_addr_t debug_addr;
	int debug_state;
};

#endif /* LTRACE_QNX_OS_H */
