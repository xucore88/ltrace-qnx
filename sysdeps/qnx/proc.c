/*
 * QNX/Neutrino process, address-space and dynamic-linker backend for ltrace.
 *
 * This backend uses the QNX procfs /proc/<pid>/as control file and devctl()
 * commands instead of Linux ptrace().  Threads are mapped to ltrace tasks
 * with synthetic IDs, and fork/spawn/exec child processes are supported for
 * both parent-only and -f child-following operation.
 */
#include "config.h"

#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/debug.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/states.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "backend.h"
#include "breakpoint.h"
#include "debug.h"
#include "library.h"
#include "ltrace-elf.h"
#include "options.h"
#include "proc.h"
#include "qnx-internal.h"

static int
qnx_proc_path(char *buf, size_t size, pid_t pid, const char *file)
{
	int n = snprintf(buf, size, "/proc/%d/%s", (int) pid, file);
	return (n < 0 || (size_t) n >= size) ? -1 : 0;
}

static int
qnx_open_as(pid_t pid, int flags)
{
	char path[64];
	if (qnx_proc_path(path, sizeof(path), pid, "as") < 0) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return open(path, flags);
}

/* Set while open_program() is attaching a child reported by a QNX
 * _DEBUG_WHAT_SPAWN event.  Such a child is already held by the kernel's
 * spawn handshake, so os_process_init() must not stop it again or send it a
 * SIGCONT. */
static pid_t qnx_spawn_attach_pid;

/*
 * ltrace keys tasks by pid in pid2proc(), while QNX threads in the same
 * process do not have separate /proc/<pid> entries and their pthread_t IDs
 * are small process-local integers.  Represent each non-leader thread by a
 * synthetic PID in a disjoint high range and keep a binding table to the
 * real QNX process ID and thread ID.
 */
struct qnx_thread_binding {
	pid_t synth;
	pid_t qpid;
	pthread_t tid;
};

static struct qnx_thread_binding *qnx_bindings;
static size_t qnx_nbindings;
static size_t qnx_bindings_cap;
static pid_t qnx_next_synth = 0x40000000;

static struct qnx_thread_binding *
qnx_find_binding(pid_t synth)
{
	size_t i;
	for (i = 0; i < qnx_nbindings; ++i)
		if (qnx_bindings[i].synth == synth)
			return &qnx_bindings[i];
	return NULL;
}

static struct qnx_thread_binding *
qnx_find_binding_thread(pid_t qpid, pthread_t tid)
{
	size_t i;
	for (i = 0; i < qnx_nbindings; ++i)
		if (qnx_bindings[i].qpid == qpid
		    && qnx_bindings[i].tid == tid)
			return &qnx_bindings[i];
	return NULL;
}

int
qnx_binding_lookup(pid_t pid, pid_t *qpid, pthread_t *tid)
{
	struct qnx_thread_binding *b = qnx_find_binding(pid);
	if (b == NULL)
		return 0;
	if (qpid != NULL)
		*qpid = b->qpid;
	if (tid != NULL)
		*tid = b->tid;
	return 1;
}

pid_t
qnx_real_pid(pid_t pid)
{
	struct qnx_thread_binding *b = qnx_find_binding(pid);
	return b != NULL ? b->qpid : pid;
}

pid_t
qnx_register_thread(pid_t qpid, pthread_t tid)
{
	struct qnx_thread_binding *b;
	pid_t synth;

	b = qnx_find_binding_thread(qpid, tid);
	if (b != NULL)
		return b->synth;

	if (qnx_nbindings == qnx_bindings_cap) {
		size_t ncap = qnx_bindings_cap ? qnx_bindings_cap * 2 : 16;
		struct qnx_thread_binding *nb
			= realloc(qnx_bindings, ncap * sizeof(*nb));
		if (nb == NULL) {
			errno = ENOMEM;
			return -1;
		}
		qnx_bindings = nb;
		qnx_bindings_cap = ncap;
	}

	for (;;) {
		if (qnx_next_synth < 0x40000000
		    || qnx_next_synth > 0x7fff0000)
			qnx_next_synth = 0x40000000;
		synth = qnx_next_synth++;
		if (synth != qpid && qnx_find_binding(synth) == NULL)
			break;
	}

	b = &qnx_bindings[qnx_nbindings++];
	b->synth = synth;
	b->qpid = qpid;
	b->tid = tid;
	return synth;
}

void
qnx_unregister_thread(pid_t synth)
{
	struct qnx_thread_binding *b = qnx_find_binding(synth);
	size_t i;

	if (b == NULL)
		return;
	i = (size_t)(b - qnx_bindings);
	qnx_bindings[i] = qnx_bindings[--qnx_nbindings];
}

void
qnx_unregister_process(pid_t qpid)
{
	size_t i = 0;
	while (i < qnx_nbindings) {
		if (qnx_bindings[i].qpid == qpid)
			qnx_bindings[i] = qnx_bindings[--qnx_nbindings];
		else
			++i;
	}
}

char *
pid2name(pid_t pid)
{
	char path[64];
	char buf[PATH_MAX];
	pid_t qpid = qnx_real_pid(pid);
	int fd;
	ssize_t n;
	size_t len;

	if (qnx_proc_path(path, sizeof(path), qpid, "exefile") < 0)
		return NULL;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return NULL;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return NULL;
	buf[n] = '\0';
	len = (size_t) n;
	while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'
			   || buf[len - 1] == '\0'))
		buf[--len] = '\0';
	if (len == 0)
		return NULL;
	return strdup(buf);
}

pid_t
process_leader(pid_t pid)
{
	return qnx_real_pid(pid);
}

/* Iterate live QNX threads of the process behind FD.  The kernel returns
 * TIDSTATUS for the next existing thread when a hole is requested, so follow
 * the same protocol GDB's nto-procfs target uses.  Callback returns < 0 to
 * abort, > 0 to stop enumeration successfully.  */
static int
qnx_enumerate_tids(int fd,
		   int (*cb)(pthread_t tid, const procfs_status *st, void *data),
		   void *data)
{
	procfs_status status;
	unsigned long n;

	memset(&status, 0, sizeof(status));
	status.tid = 1;
	for (n = 1; n < 1000000; ++n) {
		pthread_t tid = (pthread_t) n;

		if (status.tid < tid)
			break;
		if (status.tid == tid) {
			if (devctl(fd, DCMD_PROC_TIDSTATUS, &status,
				   sizeof(status), NULL) != EOK)
				break;
		}
		if (status.tid != tid)
			continue;
		if (status.state != STATE_DEAD) {
			int rc = cb(tid, &status, data);
			if (rc < 0)
				return -1;
			if (rc > 0)
				return 0;
		}
		if (status.tid == (pthread_t) 0x7fffffff)
			break;
		status.tid = tid + 1;
	}
	return 0;
}

static int
qnx_first_tid_cb(pthread_t tid, const procfs_status *status, void *data)
{
	(void) status;
	*(pthread_t *) data = tid;
	return 1;
}

static pthread_t
qnx_choose_leader_tid(int fd)
{
	pthread_t tid = 0;

	/* The initial main thread is normally TID 1.  Prefer it when it is
	 * still alive; otherwise pick the first live thread.  */
	if (qnx_enumerate_tids(fd, qnx_first_tid_cb, &tid) < 0)
		return 1;
	return tid != 0 ? tid : 1;
}

struct qnx_task_list {
	pid_t qpid;
	pthread_t leader_tid;
	pid_t *tasks;
	size_t n;
	size_t alloc;
};

static int
qnx_register_tasks_cb(pthread_t tid, const procfs_status *status, void *data)
{
	struct qnx_task_list *list = data;
	pid_t synth;

	(void) status;
	if (tid == list->leader_tid)
		return 0;
	if (list->n == list->alloc) {
		size_t nalloc = list->alloc ? list->alloc * 2 : 8;
		pid_t *ntasks = realloc(list->tasks, nalloc * sizeof(*ntasks));
		if (ntasks == NULL)
			return -1;
		list->tasks = ntasks;
		list->alloc = nalloc;
	}
	synth = qnx_register_thread(list->qpid, tid);
	if (synth < 0)
		return -1;
	list->tasks[list->n++] = synth;
	return 0;
}

int
process_tasks(pid_t pid, pid_t **ret_tasks, size_t *ret_n)
{
	pid_t qpid = qnx_real_pid(pid);
	struct qnx_task_list list;
	int fd;

	memset(&list, 0, sizeof(list));
	list.qpid = qpid;
	list.alloc = 8;
	list.tasks = malloc(list.alloc * sizeof(*list.tasks));
	if (list.tasks == NULL)
		return -1;
	list.tasks[list.n++] = qpid;

	fd = qnx_open_as(qpid, O_RDONLY);
	if (fd >= 0) {
		list.leader_tid = qnx_choose_leader_tid(fd);
		if (qnx_enumerate_tids(fd, qnx_register_tasks_cb, &list) < 0) {
			close(fd);
			free(list.tasks);
			return -1;
		}
		close(fd);
	}

	*ret_tasks = list.tasks;
	*ret_n = list.n;
	return 0;
}

static int
qnx_query_status(pid_t pid, procfs_status *status)
{
	struct process *proc = pid2proc(pid);
	int fd = -1;
	int temporary = 0;
	int rc;

	memset(status, 0, sizeof(*status));
	if (proc != NULL && qnx_get_fd(proc) >= 0) {
		fd = qnx_get_fd(proc);
	} else {
		fd = qnx_open_as(qnx_real_pid(pid), O_RDONLY);
		if (fd < 0)
			return -1;
		temporary = 1;
	}

	rc = devctl(fd, DCMD_PROC_STATUS, status, sizeof(*status), NULL);
	if (temporary)
		close(fd);
	if (rc != EOK) {
		errno = rc;
		return -1;
	}
	return 0;
}

int
process_stopped(pid_t pid)
{
	procfs_status status;
	if (qnx_query_status(pid, &status) < 0)
		return -1;
	return (status.flags & (_DEBUG_FLAG_STOPPED | _DEBUG_FLAG_ISTOP)) != 0
		|| status.state == STATE_STOPPED;
}

enum process_status
process_status(pid_t pid)
{
	procfs_status status;

	if (qnx_query_status(pid, &status) < 0)
		return PS_ZOMBIE; /* /proc/<pid> no longer present */

	if (status.why == _DEBUG_WHY_TERMINATED || status.state == STATE_DEAD)
		return PS_ZOMBIE;

	if ((status.flags & (_DEBUG_FLAG_STOPPED | _DEBUG_FLAG_ISTOP))
	    || status.state == STATE_STOPPED)
		return PS_TRACING_STOP;

	if (status.state == STATE_READY || status.state == STATE_RUNNING)
		return PS_OTHER;
	return PS_SLEEPING;
}

int
wait_for_proc(pid_t pid)
{
	(void) pid;
	return 0;
}

int
task_kill(pid_t pid, int sig)
{
	return kill(qnx_real_pid(pid), sig);
}

void
trace_fail_warning(pid_t pid)
{
	(void) pid;
}

void
trace_set_options(struct process *proc)
{
	proc->tracesysgood = 0;
}

void
trace_me(void)
{
	/* Spawned QNX children are created with SPAWN_HOLD; see execute_program.c. */
}

int
trace_pid(pid_t pid)
{
	/* os_process_init() opens /proc/<pid>/as and stops the process. */
	(void) pid;
	return 0;
}

void
untrace_pid(pid_t pid)
{
	(void) pid;
}

int
os_process_init(struct process *proc)
{
	char path[64];
	struct sigevent event;
	procfs_status status;
	procfs_info info;
	pid_t qpid;
	pthread_t tid;
	sigset_t block;
	int fd;
	int rc;

	proc->os.fd = -1;
	proc->os.owns_fd = 0;
	proc->os.running = 0;

	if (proc->leader != NULL && proc->leader != proc) {
		/* A non-leader task already registered by process_tasks() or
		 * by the thread-creation event path.  It shares the leader's
		 * /proc/<pid>/as descriptor. */
		if (!qnx_binding_lookup(proc->pid, &qpid, &tid)) {
			errno = ESRCH;
			return -1;
		}
		proc->os.qpid = qpid;
		proc->os.tid = tid;
		proc->os.have_status = 0;
		proc->os.initial_stack = 0;
		proc->os.debug_addr = 0;
		proc->os.debug_state = 0;
		proc->os.pending_new = 0;
		return 0;
	}

	proc->os.qpid = proc->pid;
	if (qnx_proc_path(path, sizeof(path), proc->pid, "as") < 0)
		return -1;
	fd = open(path, O_RDWR);
	if (fd < 0)
		return -1;

	int spawned_attach = (qnx_spawn_attach_pid != 0
			      && qnx_spawn_attach_pid == proc->pid);
	memset(&status, 0, sizeof(status));
	if (!spawned_attach) {
		rc = devctl(fd, DCMD_PROC_STOP, &status, sizeof(status), NULL);
		if (rc != EOK) {
			close(fd);
			errno = rc;
			return -1;
		}
	}

	proc->os.fd = fd;
	proc->os.owns_fd = 1;
	proc->os.tid = qnx_choose_leader_tid(fd);
	rc = devctl(fd, DCMD_PROC_CURTHREAD, &proc->os.tid,
		    sizeof(proc->os.tid), NULL);
	if (rc != EOK)
		debug(DEBUG_PROCESS, "DCMD_PROC_CURTHREAD: pid=%d rc=%d", proc->pid, rc);

	/* Register a stop event, as QNX requires one for _DEBUG_RUN_ARM.
	 * The signal is blocked and only used as a kernel notification
	 * mechanism; next_event() polls DCMD_PROC_STATUS. */
	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	sigprocmask(SIG_BLOCK, &block, NULL);
	memset(&event, 0, sizeof(event));
	event.sigev_notify = SIGEV_SIGNAL_THREAD;
	event.sigev_signo = SIGUSR1;
	event.sigev_code = 0;
	event.sigev_priority = -1;
	if (MsgRegisterEvent(&event, SYSMGR_COID) == 0)
		devctl(fd, DCMD_PROC_EVENT, &event, sizeof(event), NULL);
	else
		debug(DEBUG_PROCESS, "MsgRegisterEvent failed: pid=%d errno=%d", proc->pid, errno);

	memset(&info, 0, sizeof(info));
	if (devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL) == EOK) {
		proc->os.initial_stack = info.initial_stack;
		/* Only reap processes that ltrace itself spawned.  A fork/spawn
		 * child belongs to the traced parent, and an attached process
		 * belongs to its original parent; calling waitpid() on the
		 * debugger's behalf would steal the real parent's wait status. */
		proc->os.should_reap = (info.parent == getpid());
	} else {
		proc->os.initial_stack = 0;
		proc->os.should_reap = 0;
	}

	memset(&status, 0, sizeof(status));
	if (devctl(fd, DCMD_PROC_STATUS, &status, sizeof(status), NULL) != EOK)
		memset(&status, 0, sizeof(status));
	proc->os.status = status;
	proc->os.have_status = 1;

	proc->os.debug_addr = 0;
	proc->os.debug_state = 0;
	proc->os.pending_new = 0;

	/* Release SPAWN_HOLD / job-control stop; the process remains held by
	 * the debugger stop until DCMD_PROC_RUN is issued.  A spawn-event
	 * child is already held by the spawn handshake and must stay held
	 * until its entry breakpoint is installed and it is explicitly run. */
	if (!spawned_attach && (status.flags & _DEBUG_FLAG_STOPPED))
		kill(proc->pid, SIGCONT);

	return 0;
}

void
os_process_destroy(struct process *proc)
{
	if (proc->os.owns_fd && proc->os.fd >= 0) {
		uint32_t flag = _DEBUG_FLAG_KLC;
		pid_t qpid = proc->os.qpid;
		int wst;
		devctl(proc->os.fd, DCMD_PROC_CLEAR_FLAG, &flag, sizeof(flag), NULL);
		close(proc->os.fd);
		proc->os.fd = -1;
		proc->os.owns_fd = 0;
		proc->os.running = 0;
		if (proc->os.should_reap)
			waitpid(qpid, &wst, WNOHANG);
		proc->os.should_reap = 0;
		qnx_unregister_process(qpid);
	} else if (proc->leader != NULL && proc->leader != proc) {
		/* Non-leader tasks share the leader's descriptor; drop only
		 * their synthetic-ID binding here. */
		qnx_unregister_thread(proc->pid);
		proc->os.fd = -1;
		proc->os.running = 0;
	}
}

static enum callback_status
qnx_enable_cloned_bp_cb(struct process *proc, struct breakpoint *bp, void *data)
{
	(void) data;
	if (bp->enabled > 0)
		enable_breakpoint(proc, bp);
	return CBS_CONT;
}

int
os_process_clone(struct process *retp, struct process *proc)
{
	pid_t qpid;
	pthread_t tid;
	int fd;

	if (retp->leader == retp) {
		/* fork()/vfork() child: same address space image as the
		 * parent.  QNX holds the child at the parent's CHILD event
		 * until the debugger attaches to /proc/<child>/as; opening
		 * it O_RDWR keeps it stopped for EVENT_NEW handling. */
		qpid = retp->pid;
		fd = qnx_open_as(qpid, O_RDWR);
		if (fd < 0) {
			return -1;
		}
		memset(&retp->os, 0, sizeof(retp->os));
		retp->os.fd = fd;
		retp->os.owns_fd = 1;
		retp->os.running = 0;
		retp->os.qpid = qpid;
		retp->os.tid = qnx_choose_leader_tid(fd);
		devctl(fd, DCMD_PROC_CURTHREAD, &retp->os.tid,
		       sizeof(retp->os.tid), NULL);
		struct process *pl = proc->leader != NULL ? proc->leader : proc;
		retp->os.have_status = 0;
		retp->os.initial_stack = pl->os.initial_stack;
		retp->os.debug_addr = pl->os.debug_addr;
		retp->os.debug_state = pl->os.debug_state;
		retp->os.pending_new = 1;

		/* The parent runs without software breakpoint patches at the
		 * moment of fork, so the child's text is clean.  Install the
		 * cloned breakpoints only if the child is going to be traced
		 * (-f); without -f handle_new marks it STATE_IGNORED and it
		 * runs freely. */
		if (options.follow)
			proc_each_breakpoint(retp, NULL,
					     qnx_enable_cloned_bp_cb, NULL);
		return 0;
	}

	if (!qnx_binding_lookup(retp->pid, &qpid, &tid))
		return -1;
	memset(&retp->os, 0, sizeof(retp->os));
	retp->os.fd = -1;
	retp->os.owns_fd = 0;
	retp->os.running = 0;
	retp->os.tid = tid;
	retp->os.qpid = qpid;
	return 0;
}

int
os_process_exec(struct process *proc)
{
	struct sigevent event;
	sigset_t block;
	procfs_status status;
	char *newname;
	int fd;
	int rc;

	/* After exec QNX requires a fresh /proc/<pid>/as debug OCB for
	 * single-step to work correctly.  Breakpoints from the old image are
	 * discarded with the old OCB / exec transition. */
	if (proc->os.owns_fd && proc->os.fd >= 0) {
		close(proc->os.fd);
		proc->os.fd = -1;
		proc->os.owns_fd = 0;
	}

	fd = qnx_open_as(proc->pid, O_RDWR);
	if (fd < 0)
		return -1;
	proc->os.fd = fd;
	proc->os.owns_fd = 1;

	memset(&status, 0, sizeof(status));
	rc = devctl(fd, DCMD_PROC_STOP, &status, sizeof(status), NULL);
	if (rc != EOK) {
		debug(DEBUG_PROCESS, "post-exec DCMD_PROC_STOP: pid=%d rc=%d",
		      proc->pid, rc);
		close(fd);
		proc->os.fd = -1;
		proc->os.owns_fd = 0;
		errno = rc;
		return -1;
	}

	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	sigprocmask(SIG_BLOCK, &block, NULL);
	memset(&event, 0, sizeof(event));
	event.sigev_notify = SIGEV_SIGNAL_THREAD;
	event.sigev_signo = SIGUSR1;
	event.sigev_code = 0;
	event.sigev_priority = -1;
	if (MsgRegisterEvent(&event, SYSMGR_COID) == 0)
		devctl(fd, DCMD_PROC_EVENT, &event, sizeof(event), NULL);
	else
		debug(DEBUG_PROCESS, "post-exec MsgRegisterEvent failed: pid=%d errno=%d",
		      proc->pid, errno);

	newname = pid2name(proc->pid);
	if (newname != NULL) {
		free(proc->filename);
		proc->filename = newname;
	}

	proc->os.have_status = 0;
	proc->os.running = 0;
	proc->os.initial_stack = 0;
	proc->os.debug_addr = 0;
	proc->os.debug_state = 0;
	proc->os.pending_new = 0;
	proc->os.fork_clean = 0;
	proc->os.tid = qnx_choose_leader_tid(fd);
	devctl(fd, DCMD_PROC_CURTHREAD, &proc->os.tid,
	       sizeof(proc->os.tid), NULL);
	return 0;
}

struct process *
qnx_open_spawned_child(pid_t child_pid)
{
	struct process *child;
	char *name = pid2name(child_pid);

	if (name == NULL)
		return NULL;
	qnx_spawn_attach_pid = child_pid;
	child = open_program(name, child_pid);
	qnx_spawn_attach_pid = 0;
	free(name);
	return child;
}

void
qnx_release_child(pid_t child_pid)
{
	/* Opening and closing /proc/<child>/as makes QNX release the child
	 * that was held at its spawn event, without installing breakpoints. */
	int fd = qnx_open_as(child_pid, O_RDWR);
	if (fd >= 0)
		close(fd);
}

size_t
umovebytes(struct process *proc, arch_addr_t addr, void *buf, size_t len)
{
	size_t total = 0;
	off_t off = (off_t)(uintptr_t) addr;
	int fd = qnx_get_fd(proc);

	if (fd < 0)
		return (size_t) -1;
	if ((uintptr_t) addr > (uintptr_t) ((off_t) -1))
		return (size_t) -1;
	if (lseek(fd, off, SEEK_SET) != off)
		return (size_t) -1;
	while (total < len) {
		ssize_t n = read(fd, (char *) buf + total, len - total);
		if (n <= 0)
			return total == 0 ? (size_t) -1 : total;
		total += (size_t) n;
	}
	return total;
}

int
proc_find_dynamic_entry_addr(struct process *proc, arch_addr_t src_addr,
			     int d_tag, arch_addr_t *ret)
{
	size_t i;

	if (ret == NULL || src_addr == NULL || d_tag < 0)
		return -1;
	for (i = 0; i < 1024; ++i) {
		Elf64_Dyn entry;
		if (umovebytes(proc, src_addr, &entry, sizeof(entry))
		    != sizeof(entry))
			return -1;
		if (entry.d_tag == DT_NULL)
			return -1;
		if (entry.d_tag == d_tag) {
			*ret = (arch_addr_t)(uintptr_t) entry.d_un.d_ptr;
			return 0;
		}
		src_addr = (arch_addr_t)((uintptr_t) src_addr + sizeof(entry));
	}
	return -1;
}

int
arch_find_dl_debug(struct process *proc, arch_addr_t dyn_addr,
		   arch_addr_t *ret)
{
	return proc_find_dynamic_entry_addr(proc, dyn_addr, DT_DEBUG, ret);
}

/* QNX 64-bit struct link_map prefix/extension (see <sys/link.h>). */
struct qnx_link_map64 {
	uint64_t l_addr;
	uint64_t l_name;
	uint64_t l_ld;
	uint64_t l_next;
	uint64_t l_prev;
	uint64_t l_refname;
	uint64_t l_loaded;
	uint64_t l_path;
};

struct qnx_r_debug64 {
	int32_t r_version;
	int32_t r_version_padding;
	uint64_t r_map;
	uint64_t r_brk;
	int32_t r_state;
	int32_t r_state_padding;
	uint64_t r_ldbase;
	uint64_t r_ldsomap;
	int32_t r_rdevent;
	int32_t r_flags;
};

#define RT_CONSISTENT 0

static int
qnx_read_target_string(struct process *proc, uint64_t addr, char *buf, size_t size)
{
	size_t i;

	if (addr == 0 || size == 0)
		return -1;
	for (i = 0; i + 1 < size; ++i) {
		char c;
		arch_addr_t p = (arch_addr_t)(uintptr_t)(addr + i);
		if (umovebytes(proc, p, &c, 1) != 1)
			return -1;
		buf[i] = c;
		if (c == '\0')
			return 0;
	}
	buf[size - 1] = '\0';
	return 0;
}

static int
qnx_read_linkmap_entry(struct process *proc, arch_addr_t addr,
		       struct qnx_link_map64 *lm,
		       char *name, size_t name_size,
		       char *path, size_t path_size)
{
	if (umovebytes(proc, addr, lm, sizeof(*lm)) != sizeof(*lm))
		return -1;

	name[0] = '\0';
	path[0] = '\0';
	if (lm->l_name != 0)
		qnx_read_target_string(proc, lm->l_name, name, name_size);
	if (lm->l_path != 0)
		qnx_read_target_string(proc, lm->l_path, path, path_size);
	return 0;
}

static int
qnx_library_matches_linkmap(const struct library *lib, arch_addr_t key,
			    uint64_t l_addr, const char *lib_path)
{
	return lib->key == key
		&& lib->base == (arch_addr_t)(uintptr_t) l_addr
		&& lib->pathname != NULL
		&& strcmp(lib->pathname, lib_path) == 0;
}

struct qnx_lib_bp_collect {
	struct library *lib;
	struct breakpoint **bps;
	size_t count;
	size_t alloc;
	int failed;
};

static enum callback_status
qnx_collect_lib_bp_cb(struct process *proc, struct breakpoint *bp, void *data)
{
	struct qnx_lib_bp_collect *collect = data;

	(void) proc;
	if (bp->libsym == NULL || bp->libsym->lib != collect->lib)
		return CBS_CONT;
	if (collect->count == collect->alloc) {
		size_t nalloc = collect->alloc ? collect->alloc * 2 : 8;
		struct breakpoint **nb
			= realloc(collect->bps, nalloc * sizeof(*nb));
		if (nb == NULL) {
			collect->failed = 1;
			return CBS_STOP;
		}
		collect->bps = nb;
		collect->alloc = nalloc;
	}
	collect->bps[collect->count++] = bp;
	return CBS_CONT;
}

static int
qnx_remove_library(struct process *leader, struct library *lib)
{
	struct qnx_lib_bp_collect collect;
	size_t i;

	memset(&collect, 0, sizeof(collect));
	collect.lib = lib;
	proc_each_breakpoint(leader, NULL, qnx_collect_lib_bp_cb, &collect);
	if (collect.failed) {
		free(collect.bps);
		debug(DEBUG_PROCESS,
		      "qnx_remove_library: couldn't collect breakpoints for %s",
		      lib->pathname != NULL ? lib->pathname : "?");
		return -1;
	}

	for (i = 0; i < collect.count; ++i) {
		struct breakpoint *bp = collect.bps[i];
		/* The core may share one breakpoint between aliased symbol
		 * names, incrementing its enabled count for each one.  Drop
		 * all references before destroying the owning library. */
		while (bp->enabled > 1)
			breakpoint_turn_off(bp, leader);
		if (bp->enabled == 1) {
			if (delete_breakpoint(leader, bp) < 0)
				debug(DEBUG_PROCESS,
				      "qnx_remove_library: couldn't delete breakpoint");
		} else if (bp->enabled == 0) {
			proc_remove_breakpoint(leader, bp);
			breakpoint_destroy(bp);
			free(bp);
		}
	}
	free(collect.bps);

	proc_remove_library(leader, lib);
	debug(DEBUG_PROCESS, "qnx_remove_library: removed library %s",
	      lib->pathname != NULL ? lib->pathname : "?");
	library_destroy(lib);
	free(lib);
	return 0;
}

static int
qnx_linkmap_contains_library(struct process *proc,
			     const struct qnx_r_debug64 *dbg,
			     const struct library *lib)
{
	arch_addr_t addr;

	if (dbg == NULL || dbg->r_map == 0)
		return 0;

	addr = (arch_addr_t)(uintptr_t) dbg->r_map;
	while (addr != NULL) {
		struct qnx_link_map64 lm;
		char name[PATH_MAX];
		char path[PATH_MAX];
		arch_addr_t key = addr;
		const char *lib_path;

		if (qnx_read_linkmap_entry(proc, addr, &lm, name,
					   sizeof(name), path,
					   sizeof(path)) < 0)
			return 1; /* Be conservative on an incomplete scan. */
		addr = (arch_addr_t)(uintptr_t) lm.l_next;

		if (key != lib->key)
			continue;
		if (name[0] == '\0')
			return 0;
		lib_path = path[0] != '\0' ? path : name;
		return qnx_library_matches_linkmap(lib, key, lm.l_addr,
						   lib_path);
	}
	return 0;
}

static void
qnx_crawl_linkmap(struct process *proc, const struct qnx_r_debug64 *dbg)
{
	struct library *lib;
	arch_addr_t addr;

	if (dbg == NULL || dbg->r_map == 0)
		return;

	/* Add newly mapped libraries and refresh entries whose link_map
	 * slot has been reused for a different object. */
	addr = (arch_addr_t)(uintptr_t) dbg->r_map;
	while (addr != NULL) {
		struct qnx_link_map64 lm;
		char name[PATH_MAX];
		char path[PATH_MAX];
		const char *lib_path;
		arch_addr_t key = addr;
		struct library *existing;

		if (qnx_read_linkmap_entry(proc, addr, &lm, name,
					   sizeof(name), path,
					   sizeof(path)) < 0)
			break;
		addr = (arch_addr_t)(uintptr_t) lm.l_next;

		/* QNX reports a NULL l_name for the main executable, which
		 * ltrace already loaded from /proc/<pid>/exefile. */
		if (name[0] == '\0')
			continue;

		lib_path = path[0] != '\0' ? path : name;
		debug(DEBUG_PROCESS,
		      "qnx_crawl_linkmap: key=%p l_addr=%#llx name='%s' path='%s'",
		      (void *)(uintptr_t) key,
		      (unsigned long long) lm.l_addr, name, path);

		existing = proc_each_library(proc, NULL,
					     library_with_key_cb, &key);
		if (existing != NULL) {
			if (qnx_library_matches_linkmap(existing, key,
							lm.l_addr, lib_path)) {
				debug(DEBUG_PROCESS,
				      "qnx_crawl_linkmap: keeping library %s",
				      lib_path);
				continue;
			}
			debug(DEBUG_PROCESS,
			      "qnx_crawl_linkmap: replacing changed library %s",
			      lib_path);
			if (qnx_remove_library(proc, existing) < 0)
				continue;
		}

		lib = malloc(sizeof(*lib));
		if (lib == NULL) {
			fprintf(stderr, "Couldn't allocate library for %s: %s\n",
				lib_path, strerror(errno));
			continue;
		}
		if (library_init(lib, LT_LIBTYPE_DSO) < 0) {
			free(lib);
			continue;
		}
		if (ltelf_read_library(lib, proc, lib_path, lm.l_addr) < 0) {
			debug(DEBUG_PROCESS,
			      "qnx_crawl_linkmap: ltelf_read_library(%s) failed",
			      lib_path);
			library_destroy(lib);
			free(lib);
			continue;
		}
		lib->key = key;
		debug(DEBUG_PROCESS,
		      "qnx_crawl_linkmap: added library %s base=%p key=%p",
		      lib_path, lib->base, (void *)(uintptr_t) key);
		proc_add_library(proc, lib);
	}

	/* Drop DSOs removed from the link map (dlclose).  Main executable
	 * and other non-DSO entries are not part of the DSO namespace list. */
	lib = proc->libraries;
	while (lib != NULL) {
		struct library *next = lib->next;
		if (lib->type == LT_LIBTYPE_DSO
		    && !qnx_linkmap_contains_library(proc, dbg, lib)) {
			debug(DEBUG_PROCESS,
			      "qnx_crawl_linkmap: removing unloaded library %s",
			      lib->pathname != NULL ? lib->pathname : "?");
			if (qnx_remove_library(proc, lib) < 0)
				debug(DEBUG_PROCESS,
				      "qnx_crawl_linkmap: failed to remove library");
		}
		lib = next;
	}
}

static int
qnx_load_debug_struct(struct process *proc, struct qnx_r_debug64 *ret)
{
	if (proc->os.debug_addr == NULL)
		return -1;
	return umovebytes(proc, proc->os.debug_addr, ret, sizeof(*ret))
		== sizeof(*ret) ? 0 : -1;
}

static void
rdebug_bp_on_hit(struct breakpoint *bp, struct process *proc)
{
	struct process *leader = proc->leader != NULL ? proc->leader : proc;
	struct qnx_r_debug64 rdbg;

	(void) bp;
	if (leader == NULL)
		return;
	if (qnx_load_debug_struct(leader, &rdbg) < 0) {
		debug(DEBUG_PROCESS,
		      "rdebug_bp_on_hit: couldn't load debug struct for pid=%d",
		      leader->pid);
		return;
	}
	debug(DEBUG_PROCESS,
	      "rdebug_bp_on_hit: pid=%d state=%d rdevent=%d flags=%d",
	      leader->pid, rdbg.r_state, rdbg.r_rdevent, rdbg.r_flags);

	/* QNX ldqnx calls r_brk once per link-map change after setting
	 * r_state back to RT_CONSISTENT (and clearing r_rdevent), unlike
	 * glibc's RT_ADD/RT_CONSISTENT pair.  Reconcile the link map on
	 * every consistent notification; this also handles dlclose/removal
	 * and multi-threaded dlopen (where the hitting task may not be
	 * the leader). */
	if (rdbg.r_state == RT_CONSISTENT)
		qnx_crawl_linkmap(leader, &rdbg);
	leader->os.debug_state = rdbg.r_state;
}

int
linkmap_init(struct process *proc, arch_addr_t dyn_addr)
{
	struct qnx_r_debug64 rdbg;
	struct breakpoint *rdebug_bp;
	arch_addr_t addr;

	debug(DEBUG_FUNCTION, "linkmap_init(%d, dyn_addr=%p)", proc->pid, dyn_addr);
	if (arch_find_dl_debug(proc, dyn_addr, &proc->os.debug_addr) == -1) {
		debug(DEBUG_PROCESS, "Couldn't find DT_DEBUG");
		return -1;
	}
	if (qnx_load_debug_struct(proc, &rdbg) < 0) {
		debug(DEBUG_PROCESS, "linkmap_init: couldn't load debug struct");
		return -1;
	}
	debug(DEBUG_PROCESS,
	      "linkmap_init: pid=%d debug_addr=%p version=%d map=%#llx brk=%#llx "
	      "state=%d rdevent=%d flags=%d ldbase=%#llx ldsomap=%#llx",
	      proc->pid, (void *) proc->os.debug_addr, rdbg.r_version,
	      (unsigned long long) rdbg.r_map, (unsigned long long) rdbg.r_brk,
	      rdbg.r_state, rdbg.r_rdevent, rdbg.r_flags,
	      (unsigned long long) rdbg.r_ldbase,
	      (unsigned long long) rdbg.r_ldsomap);
	proc->os.debug_state = rdbg.r_state;

	qnx_crawl_linkmap(proc, &rdbg);

	addr = (arch_addr_t)(uintptr_t) rdbg.r_brk;
	if (arch_translate_address_dyn(proc, addr, &addr) < 0)
		return -1;
	rdebug_bp = insert_breakpoint_at(proc, addr, NULL);
	if (rdebug_bp == NULL) {
		fprintf(stderr,
			"Couldn't insert _r_debug breakpoint to %d: %s.\n"
			"As a result of that, ltrace will not be able to "
			"detect and trace newly-loaded libraries.\n",
			proc->pid, strerror(errno));
	} else {
		static struct bp_callbacks rdebug_callbacks = {
			.on_hit = rdebug_bp_on_hit,
		};
		rdebug_bp->cbs = &rdebug_callbacks;
	}
	return 0;
}

int
process_get_entry(struct process *proc,
		  arch_addr_t *entryp,
		  arch_addr_t *interp_biasp)
{
	uint32_t argc;
	uint64_t data_ofs;
	uint64_t aux_addr;
	uint64_t entry = 0;
	uint64_t base = 0;
	int seen_null = 0;
	int i;

	if (proc->os.initial_stack == 0) {
		procfs_info info;
		int fd = qnx_get_fd(proc);
		memset(&info, 0, sizeof(info));
		if (fd < 0
		    || devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL)
		       != EOK)
			return -1;
		proc->os.initial_stack = info.initial_stack;
	}

	if (umovebytes(proc, (arch_addr_t)(uintptr_t) proc->os.initial_stack,
		       &argc, sizeof(argc)) != sizeof(argc))
		return -1;

	data_ofs = (uint64_t)(argc + 2) * sizeof(uint64_t);
	for (i = 0; i < 65536; ++i) {
		uint64_t val;
		arch_addr_t p = (arch_addr_t)(uintptr_t)
			(proc->os.initial_stack + data_ofs);
		if (umovebytes(proc, p, &val, sizeof(val)) != sizeof(val))
			return -1;
		if (val == 0)
			seen_null = 1;
		else if (seen_null)
			break;
		data_ofs += sizeof(uint64_t);
	}
	if (i == 65536)
		return -1;

	aux_addr = proc->os.initial_stack + data_ofs;
	for (i = 0; i < 256; ++i) {
		struct {
			int64_t type;
			uint64_t val;
		} ent;
		arch_addr_t p = (arch_addr_t)(uintptr_t) aux_addr;
		if (umovebytes(proc, p, &ent, sizeof(ent)) != sizeof(ent))
			return -1;
		if (ent.type == AT_NULL)
			break;
		if (ent.type == AT_ENTRY)
			entry = ent.val;
		else if (ent.type == AT_BASE)
			base = ent.val;
		aux_addr += sizeof(ent);
	}

	if (entryp != NULL)
		*entryp = (arch_addr_t)(uintptr_t) entry;
	if (interp_biasp != NULL)
		*interp_biasp = (arch_addr_t)(uintptr_t) base;
	return entry == 0 ? -1 : 0;
}

int
qnx_get_fd(struct process *proc)
{
	if (proc == NULL)
		return -1;
	if (proc->os.fd >= 0)
		return proc->os.fd;
	if (proc->leader != NULL && proc->leader != proc
	    && proc->leader->os.fd >= 0)
		return proc->leader->os.fd;
	return -1;
}

struct qnx_task_find {
	pthread_t tid;
	struct process *found;
};

static enum callback_status
qnx_find_task_cb(struct process *task, void *data)
{
	struct qnx_task_find *find = data;
	if (find->tid != 0 && task->os.tid == find->tid) {
		find->found = task;
		return CBS_STOP;
	}
	return CBS_CONT;
}

struct process *
qnx_find_task_by_tid(struct process *leader, pthread_t tid)
{
	struct qnx_task_find find;
	if (leader == NULL || tid == 0)
		return NULL;
	find.tid = tid;
	find.found = NULL;
	each_task(leader, NULL, qnx_find_task_cb, &find);
	return find.found;
}

void
process_removed(struct process *proc)
{
	(void) proc;
}
