#ifndef LTRACE_QNX_INTERNAL_H
#define LTRACE_QNX_INTERNAL_H

#include <pthread.h>
#include <sys/types.h>

struct process;

/* Return the shared /proc/<pid>/as control descriptor for PROC.  */
int qnx_get_fd(struct process *proc);

/* Make TID the kernel's current debug thread for subsequent register
 * and single-step operations.  */
int qnx_select_thread(struct process *proc, pthread_t tid);

/* Find the task structure in LEADER's thread group representing TID.  */
struct process *qnx_find_task_by_tid(struct process *leader, pthread_t tid);

/* Map between synthetic task IDs (used for non-leader threads so that
 * ltrace's pid-keyed process list remains unique) and QNX thread IDs.  */
int qnx_binding_lookup(pid_t pid, pid_t *qpid, pthread_t *tid);
pid_t qnx_real_pid(pid_t pid);
pid_t qnx_register_thread(pid_t qpid, pthread_t tid);
void qnx_unregister_thread(pid_t synth);
void qnx_unregister_process(pid_t qpid);

/* Spawn (already-exec'd) child helpers. */
struct process *qnx_open_spawned_child(pid_t child_pid);
void qnx_release_child(pid_t child_pid);

#endif /* LTRACE_QNX_INTERNAL_H */
