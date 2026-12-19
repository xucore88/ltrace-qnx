/*
 * QNX/Neutrino process control and event loop for ltrace.
 *
 * The QNX native debugger interface is implemented by the process manager
 * through devctl() commands on /proc/<pid>/as.  A traced process stops when
 * executing a kernel breakpoint, completing a single-step, receiving a
 * traced signal, faulting, creating/destroying a thread, or terminating.
 *
 * QNX stops all threads of a process when one reaches a point of interest.
 * Each thread is represented by a separate ltrace task (struct process)
 * sharing the leader's address-space descriptor, libraries and breakpoint
 * dictionary, which gives each thread its own register state and callstack.
 */
#include "config.h"

#include <devctl.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/debug.h>
#include <sys/fault.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/states.h>
#include <sys/types.h>
#include <unistd.h>

#include "backend.h"
#include "breakpoint.h"
#include "debug.h"
#include "options.h"
#include "proc.h"
#include "qnx-internal.h"

static Event pending_event;
static int have_pending_event;

/* Defined in handle_event.c.  */
void callstack_pop(struct process *proc);

static struct process *
qnx_process_leader(struct process *proc)
{
	if (proc == NULL)
		return NULL;
	return proc->leader != NULL ? proc->leader : proc;
}

static void
qnx_fill_fault_mask(procfs_run *run)
{
	sigset_t *faults = (sigset_t *)(void *) &run->fault;

	sigemptyset(faults);
	sigaddset(faults, FLTBPT);
	sigaddset(faults, FLTTRACE);
	sigaddset(faults, FLTILL);
	sigaddset(faults, FLTPRIV);
	sigaddset(faults, FLTBOUNDS);
	sigaddset(faults, FLTIOVF);
	sigaddset(faults, FLTIZDIV);
	sigaddset(faults, FLTFPE);
	sigaddset(faults, FLTPAGE);
}

static void
qnx_store_status(struct process *proc, const procfs_status *status)
{
	proc->os.status = *status;
	proc->os.have_status = 1;
}

static void
qnx_resume(struct process *proc, int step, int deliver_signal)
{
	struct process *leader = qnx_process_leader(proc);
	procfs_run run;
	procfs_status *last;
	int fd;
	int rc;

	if (proc == NULL || leader == NULL)
		return;
	fd = qnx_get_fd(proc);
	if (fd < 0)
		return;

	/* Resuming a process already running (for example repeated
	 * continue_process() calls while attaching all tasks) is a no-op. */
	if (!step && deliver_signal == 0 && leader->os.running) {
		debug(DEBUG_PROCESS, "qnx_resume: pid=%d already running",
		      proc->pid);
		return;
	}

	/* Make sure the kernel's current debug thread is a live member of
	 * this process (important for single-step and signal delivery). */
	if (proc->os.tid != 0) {
		if (qnx_select_thread(proc, proc->os.tid) < 0 && step)
			return;
	}

	last = proc->os.have_status ? &proc->os.status : NULL;
	memset(&run, 0, sizeof(run));
	run.flags = _DEBUG_RUN_FAULT | _DEBUG_RUN_TRACE | _DEBUG_RUN_ARM;
	if (step)
		run.flags |= _DEBUG_RUN_STEP;
	else
		run.flags |= _DEBUG_RUN_THREAD | _DEBUG_RUN_CHILD
			| _DEBUG_RUN_EXEC;
	if (proc->os.tid != 0) {
		run.flags |= _DEBUG_RUN_CURTID;
		run.tid = proc->os.tid;
	}
	sigfillset(&run.trace);
	qnx_fill_fault_mask(&run);

	if (deliver_signal != 0) {
		if (last != NULL
		    && (last->why == _DEBUG_WHY_SIGNALLED
			|| last->why == _DEBUG_WHY_FAULTED)
		    && last->info.si_signo == deliver_signal) {
			/* The signal/fault is already pending in the kernel;
			 * let it be delivered without stopping on it again. */
			sigdelset(&run.trace, deliver_signal);
		} else {
			pid_t qpid = proc->os.qpid ? proc->os.qpid : proc->pid;
			pthread_t tid = proc->os.tid;
			SignalKill(ND_LOCAL_NODE, qpid, tid, deliver_signal,
				   0, 0);
			run.flags |= _DEBUG_RUN_CLRFLT | _DEBUG_RUN_CLRSIG;
			sigdelset(&run.trace, deliver_signal);
		}
	} else {
		run.flags |= _DEBUG_RUN_CLRFLT;
		if (last != NULL && last->why == _DEBUG_WHY_SIGNALLED)
			run.flags |= _DEBUG_RUN_CLRSIG;
	}

	rc = devctl(fd, DCMD_PROC_RUN, &run, sizeof(run), NULL);
	if (rc != EOK) {
		debug(DEBUG_PROCESS, "DCMD_PROC_RUN: pid=%d tid=%u step=%d rc=%d (%s)",
		      proc->pid, (unsigned) proc->os.tid, step, rc,
		      strerror(rc));
	} else {
		leader->os.running = 1;
	}
}

void
continue_process(pid_t pid)
{
	struct process *proc = pid2proc(pid);
	debug(DEBUG_PROCESS, "continue_process: pid=%d", pid);
	if (proc != NULL)
		qnx_resume(proc, 0, 0);
}

void
continue_after_signal(pid_t pid, int signum)
{
	struct process *proc = pid2proc(pid);
	debug(DEBUG_PROCESS, "continue_after_signal: pid=%d signum=%d",
	      pid, signum);
	if (proc != NULL)
		qnx_resume(proc, 0, signum);
}

void
continue_after_syscall(struct process *proc, int sysnum, int ret_p)
{
	(void) sysnum;
	(void) ret_p;
	continue_process(proc->pid);
}

void
continue_after_vfork(struct process *proc)
{
	continue_process(proc->pid);
}

void
continue_after_exec(struct process *proc)
{
	continue_process(proc->pid);
}

static void
queue_pending_event(Event *event)
{
	pending_event = *event;
	pending_event.next = NULL;
	have_pending_event = 1;
}

static int
qnx_wait_for_stop(struct process *proc, procfs_status *status)
{
	struct process *leader = qnx_process_leader(proc);
	int fd = qnx_get_fd(proc);
	int i;

	if (fd < 0)
		return -1;
	for (i = 0; i < 100000; ++i) {
		int rc = devctl(fd, DCMD_PROC_STATUS, status,
				sizeof(*status), NULL);
		if (rc != EOK)
			return -1;
		if ((status->flags & _DEBUG_FLAG_ISTOP)
		    || status->why == _DEBUG_WHY_TERMINATED) {
			if (leader != NULL)
				leader->os.running = 0;
			return 0;
		}
		usleep(100);
	}
	return -1;
}

static enum callback_status
qnx_first_other_task_cb(struct process *task, void *data)
{
	struct process *leader = data;
	return CBS_STOP_IF(task != leader);
}

/* Remove every non-leader task of LEADER without touching the leader
 * itself.  Used when the whole process terminates. */
static void
qnx_cleanup_other_tasks(struct process *leader)
{
	struct process *task;

	if (leader == NULL || leader->leader != leader)
		return;
	while ((task = each_task(leader, NULL,
				 qnx_first_other_task_cb, leader)) != NULL)
		remove_process(task);
}

static enum callback_status
qnx_disable_kernel_bp_cb(struct process *proc, struct breakpoint *bp,
			 void *data)
{
	(void) data;
	if (bp->enabled > 0)
		disable_breakpoint(proc, bp);
	return CBS_CONT;
}

static enum callback_status
qnx_enable_kernel_bp_cb(struct process *proc, struct breakpoint *bp,
			void *data)
{
	(void) data;
	if (bp->enabled > 0)
		enable_breakpoint(proc, bp);
	return CBS_CONT;
}

/* QNX software breakpoints patch the parent's text pages.  A fork() child
 * inherits those patched pages but no child breakpoint-table entries, which
 * would leave the child trapping forever at every inherited breakpoint.
 * When the traced program enters the libc fork PLT entry, temporarily remove
 * all parent kernel breakpoints so that the child is created from clean text.
 * The breakpoints are reinstalled when the QNX CHILD event reports the fork. */
static void
qnx_fork_prepare(struct process *leader)
{
	if (leader == NULL || leader->leader != leader || leader->os.fork_clean)
		return;
	if (leader->breakpoints != NULL)
		proc_each_breakpoint(leader, NULL,
				     qnx_disable_kernel_bp_cb, NULL);
	leader->os.fork_clean = 1;
}

static void
qnx_fork_finish(struct process *leader)
{
	if (leader == NULL || leader->leader != leader
	    || !leader->os.fork_clean)
		return;
	if (leader->breakpoints != NULL)
		proc_each_breakpoint(leader, NULL,
				     qnx_enable_kernel_bp_cb, NULL);
	leader->os.fork_clean = 0;
}

void
continue_after_breakpoint(struct process *proc, struct breakpoint *sbp)
{
	procfs_status status;

	debug(DEBUG_PROCESS, "continue_after_breakpoint: pid=%d tid=%u addr=%p",
	      proc->pid, (unsigned) proc->os.tid, sbp->addr);

	/* The kernel reports the execution-breakpoint stop with the PC
	 * already pointing at the breakpoint address.  Keep it there. */
	set_instruction_pointer(proc, sbp->addr);

	if (sbp->enabled == 0) {
		continue_process(proc->pid);
		return;
	}

	/* Temporarily remove the breakpoint, single-step only this thread,
	 * then reinstall it and resume normal execution of all threads.
	 * QNX's _DEBUG_RUN_STEP leaves the other threads stopped. */
	disable_breakpoint(proc, sbp);
	qnx_resume(proc, 1, 0);
	if (qnx_wait_for_stop(proc, &status) < 0) {
		struct process *leader = qnx_process_leader(proc);
		if (leader != NULL)
			leader->os.running = 0;
		enable_breakpoint(proc, sbp);
		continue_process(proc->pid);
		return;
	}
	qnx_store_status(proc, &status);

	if (status.why == _DEBUG_WHY_TERMINATED) {
		struct process *leader = qnx_process_leader(proc);
		Event ev;
		qnx_cleanup_other_tasks(leader);
		memset(&ev, 0, sizeof(ev));
		ev.proc = leader;
		ev.type = EVENT_EXIT;
		ev.e_un.ret_val = status.what;
		queue_pending_event(&ev);
		return;
	}

	if (status.why == _DEBUG_WHY_THREAD) {
		/* A thread event cannot normally happen during a single
		 * instruction, but if it does preserve it by resuming and
		 * letting the next poll handle the new event. */
		enable_breakpoint(proc, sbp);
		qnx_resume(qnx_process_leader(proc), 0, 0);
		return;
	}

	if (!(status.flags & _DEBUG_FLAG_SSTEP)
	    && !(status.why == _DEBUG_WHY_FAULTED
		 && status.what == FLTTRACE)) {
		/* A signal or unexpected fault interrupted the step.
		 * Preserve it as the next event instead of losing it. */
		Event ev;
		memset(&ev, 0, sizeof(ev));
		ev.proc = proc;
		ev.type = EVENT_SIGNAL;
		ev.e_un.signum = status.info.si_signo != 0
			? status.info.si_signo
			: (status.why == _DEBUG_WHY_SIGNALLED ? status.what
							       : SIGTRAP);
		enable_breakpoint(proc, sbp);
		queue_pending_event(&ev);
		return;
	}

	enable_breakpoint(proc, sbp);

	/* If this is the libc fork() entry, clear all parent breakpoint
	 * patches before the kernel clones the address space for the child. */
	const char *bpname = breakpoint_name(sbp);
	if (bpname != NULL
	    && (strcmp(bpname, "fork") == 0 || strcmp(bpname, "vfork") == 0)) {
		qnx_fork_prepare(qnx_process_leader(proc));
	}

	continue_process(proc->pid);
}

void
os_ltrace_exiting(void)
{
	/* Closing the /proc/<pid>/as descriptor removes the kernel
	 * breakpoints and lets the target continue. */
}

int
os_ltrace_exiting_sighandler(void)
{
	return 0;
}

static int
qnx_status_to_event(struct process *proc, const procfs_status *status,
		    Event *event)
{
	memset(event, 0, sizeof(*event));
	event->proc = proc;

	if (status->why == _DEBUG_WHY_TERMINATED) {
		event->type = EVENT_EXIT;
		event->e_un.ret_val = status->what;
		return 1;
	}

	if ((status->flags & _DEBUG_FLAG_ISTOP) == 0)
		return 0;

	if (status->why == _DEBUG_WHY_CHILD) {
		/* fork()/vfork() child.  Spawn events are handled directly in
		 * next_event() because a spawned child already has a new
		 * executable image. */
		event->type = EVENT_CLONE;
		event->e_un.newpid = status->blocked.fork_event.child;
		return 1;
	}

	if (status->why == _DEBUG_WHY_EXEC) {
		event->type = EVENT_EXEC;
		return 1;
	}

	if (status->why == _DEBUG_WHY_SIGNALLED) {
		event->type = EVENT_SIGNAL;
		event->e_un.signum = status->info.si_signo != 0
			? status->info.si_signo : status->what;
		return 1;
	}

	if (status->why == _DEBUG_WHY_FAULTED) {
		if (status->flags & _DEBUG_FLAG_TRACE_EXEC) {
			proc->instruction_pointer =
				(void *)(uintptr_t) status->ip;
			event->type = EVENT_BREAKPOINT;
			event->e_un.brk_addr =
				(void *)(uintptr_t) status->ip;
			return 1;
		}
		if (status->flags & _DEBUG_FLAG_SSTEP) {
			/* Single-step stops are normally consumed
			 * synchronously in continue_after_breakpoint(). */
			qnx_resume(proc, 0, 0);
			return 0;
		}
		event->type = EVENT_SIGNAL;
		event->e_un.signum = status->info.si_signo != 0
			? status->info.si_signo : SIGSEGV;
		return 1;
	}

	/* Unexpected stop reason: resume so the event loop does not spin. */
	debug(DEBUG_PROCESS, "unexpected QNX stop pid=%d tid=%u flags=0x%x why=%u what=%u",
	      proc->pid, (unsigned) proc->os.tid, status->flags,
	      status->why, status->what);
	qnx_resume(proc, 0, 0);
	return 0;
}

/* Create an ltrace task for a newly-created QNX thread. */
static int
qnx_handle_thread_created(struct process *leader, pthread_t tid)
{
	struct process *task;
	pid_t qpid;
	pid_t synth;

	if (leader == NULL || tid == 0)
		return -1;
	if (qnx_find_task_by_tid(leader, tid) != NULL)
		return 0;

	qpid = leader->os.qpid != 0 ? leader->os.qpid : leader->pid;
	synth = qnx_register_thread(qpid, tid);
	if (synth < 0)
		return -1;

	task = malloc(sizeof(*task));
	if (task == NULL
	    || process_clone(task, leader, synth) < 0) {
		free(task);
		qnx_unregister_thread(synth);
		return -1;
	}
	task->parent = leader;
	task->arch_ptr = NULL;
	/* Threads belong to the traced process itself; trace them even
	 * without -f (which controls following child processes). */
	task->state = STATE_ATTACHED;

	debug(DEBUG_PROCESS, "QNX thread created: pid=%d tid=%u task=%d",
	      qpid, (unsigned) tid, synth);
	return 0;
}

static void
qnx_handle_thread_destroyed(struct process *leader, pthread_t tid)
{
	struct process *task;

	if (leader == NULL || tid == 0)
		return;
	task = qnx_find_task_by_tid(leader, tid);
	if (task == NULL) {
		debug(DEBUG_PROCESS, "QNX thread destroyed without task: pid=%d tid=%u",
		      leader->os.qpid, (unsigned) tid);
		return;
	}

	if (task == leader) {
		/* The initial main thread exited while other threads may
		 * still be alive.  Keep the leader as the group container
		 * (libraries, breakpoints, shared fd) until the process
		 * itself terminates. */
		while (task->callstack_depth > 0)
			callstack_pop(task);
		task->os.tid = 0;
		task->os.have_status = 0;
		debug(DEBUG_PROCESS, "QNX leader thread exited: pid=%d tid=%u",
		      leader->os.qpid, (unsigned) tid);
		return;
	}

	debug(DEBUG_PROCESS, "QNX thread destroyed: pid=%d tid=%u task=%d",
	      leader->os.qpid, (unsigned) tid, task->pid);
	remove_process(task);
}

static struct process *
qnx_ensure_task_for_status(struct process *leader,
			   const procfs_status *status)
{
	struct process *task = NULL;

	if (status->tid != 0) {
		task = qnx_find_task_by_tid(leader, status->tid);
		if (task == NULL) {
			/* Normally the THREAD-created event creates the
			 * task first; tolerate a missing notification. */
			qnx_handle_thread_created(leader, status->tid);
			task = qnx_find_task_by_tid(leader, status->tid);
		}
	}
	if (task == NULL)
		task = leader;
	return task;
}

struct qnx_poll_data {
	struct process *leader;
	procfs_status status;
	int found;
};

static enum callback_status
qnx_poll_process(struct process *proc, void *data)
{
	struct qnx_poll_data *pd = data;
	procfs_status status;
	int fd;
	int rc;

	if (pd->found)
		return CBS_STOP;
	/* Poll each QNX process once through its leader task. */
	if (proc->leader != proc)
		return CBS_CONT;
	fd = qnx_get_fd(proc);
	if (fd < 0)
		return CBS_CONT;

	memset(&status, 0, sizeof(status));
	rc = devctl(fd, DCMD_PROC_STATUS, &status,
		    sizeof(status), NULL);
	if (rc != EOK) {
		if (rc == ESRCH || rc == ENOENT) {
			pid_t qpid = proc->os.qpid ? proc->os.qpid : proc->pid;
			/* During an exec transition QNX may briefly report
			 * ESRCH on the old OCB before delivering the EXEC stop.
			 * Only synthesize termination if the process is really
			 * gone. */
			if (kill(qpid, 0) == 0)
				return CBS_CONT;
			memset(&status, 0, sizeof(status));
			status.why = _DEBUG_WHY_TERMINATED;
		} else {
			debug(DEBUG_PROCESS, "DCMD_PROC_STATUS: pid=%d rc=%d (%s)",
			      proc->pid, rc, strerror(rc));
			return CBS_CONT;
		}
	}

	if (status.why == _DEBUG_WHY_TERMINATED
	    || (status.flags & _DEBUG_FLAG_ISTOP)) {
		pd->leader = proc;
		pd->status = status;
		pd->found = 1;
		return CBS_STOP;
	}
	return CBS_CONT;
}

static enum callback_status
first_process(struct process *proc, void *data)
{
	(void) proc;
	(void) data;
	return CBS_STOP;
}

static enum callback_status
qnx_pending_new_cb(struct process *proc, void *data)
{
	(void) data;
	if (proc->leader == proc
	    && proc->state == STATE_BEING_CREATED
	    && proc->os.pending_new)
		return CBS_STOP;
	return CBS_CONT;
}

static void
qnx_handle_spawn_event(struct process *leader, struct process *task,
		       const procfs_status *status)
{
	pid_t child = status->blocked.fork_event.child;
	int follow = options.follow && leader->state != STATE_IGNORED;

	qnx_store_status(task, status);
	if (follow && child > 0) {
		struct process *cproc = qnx_open_spawned_child(child);
		if (cproc != NULL) {
			cproc->parent = leader;
			cproc->state = STATE_ATTACHED;
			qnx_resume(cproc, 0, 0);
		} else {
			fprintf(stderr,
				"Couldn't initialize tracing of spawned "
				"process %d.\n", child);
			qnx_release_child(child);
		}
	} else if (child > 0) {
		qnx_release_child(child);
	}
	qnx_resume(task, 0, 0);
}

Event *
next_event(void)
{
	static Event event;

	if (have_pending_event) {
		have_pending_event = 0;
		return &pending_event;
	}

	{
		struct process *newproc
			= each_process(NULL, qnx_pending_new_cb, NULL);
		if (newproc != NULL) {
			newproc->os.pending_new = 0;
			memset(&event, 0, sizeof(event));
			event.proc = NULL;
			event.type = EVENT_NEW;
			event.e_un.newpid = newproc->pid;
			return &event;
		}
	}

	for (;;) {
		struct qnx_poll_data pd;

		if (each_process(NULL, &first_process, NULL) == NULL) {
			debug(DEBUG_EVENT, "event: No more traced programs: exiting");
			exit(0);
		}

		memset(&pd, 0, sizeof(pd));
		each_process(NULL, &qnx_poll_process, &pd);
		if (!pd.found) {
			usleep(200);
			continue;
		}

		struct process *leader = pd.leader;
		procfs_status status = pd.status;
		struct process *task;

		/* The stop is consumed by us until it is resumed. */
		leader->os.running = 0;

		if (status.why == _DEBUG_WHY_THREAD
		    && (status.flags & _DEBUG_FLAG_ISTOP)) {
			pthread_t etid = status.blocked.thread_event.tid;
			debug(DEBUG_PROCESS, "QNX thread event: pid=%d what=%u tid=%u",
			      leader->os.qpid, status.what, (unsigned) etid);
			if (status.what == _DEBUG_WHAT_CREATED)
				qnx_handle_thread_created(leader, etid);
			else if (status.what == _DEBUG_WHAT_DESTROYED)
				qnx_handle_thread_destroyed(leader, etid);
			else
				debug(DEBUG_PROCESS, "unknown QNX thread event what=%u",
				      status.what);
			qnx_store_status(leader, &status);
			qnx_resume(leader, 0, 0);
			continue;
		}

		if (status.why == _DEBUG_WHY_TERMINATED) {
			qnx_cleanup_other_tasks(leader);
			qnx_store_status(leader, &status);
			memset(&event, 0, sizeof(event));
			event.proc = leader;
			event.type = EVENT_EXIT;
			event.e_un.ret_val = status.what;
			return &event;
		}

		task = qnx_ensure_task_for_status(leader, &status);

		if (status.why == _DEBUG_WHY_CHILD) {
			qnx_fork_finish(leader);
			if (status.what == _DEBUG_WHAT_SPAWN) {
				qnx_handle_spawn_event(leader, task, &status);
				continue;
			}
			if (!options.follow) {
				/* Without -f, release the fork child untraced.
				 * The parent ran with no kernel breakpoints at
				 * fork time, so the child's text is clean. */
				pid_t child = status.blocked.fork_event.child;
				qnx_store_status(task, &status);
				if (child > 0)
					qnx_release_child(child);
				qnx_resume(task, 0, 0);
				continue;
			}
		}

		qnx_store_status(task, &status);
		if (qnx_status_to_event(task, &status, &event))
			return &event;
	}
}
