/*
 * QNX execution breakpoints are installed in the kernel via
 * DCMD_PROC_BREAK, so no instruction bytes are patched by ltrace itself.
 */
#include "config.h"

#include <devctl.h>
#include <errno.h>
#include <string.h>
#include <sys/debug.h>
#include <sys/procfs.h>

#include "backend.h"
#include "breakpoint.h"
#include "debug.h"
#include "proc.h"
#include "qnx-internal.h"

static void
qnx_set_breakpoint(struct process *proc, const struct breakpoint *sbp, int size)
{
	procfs_break brk;
	int rc;

	int fd = qnx_get_fd(proc);
	if (fd < 0)
		return;

	memset(&brk, 0, sizeof(brk));
	brk.type = _DEBUG_BREAK_EXEC;
	brk.addr = (uint64_t)(uintptr_t) sbp->addr;
	brk.size = size;
	rc = devctl(fd, DCMD_PROC_BREAK, &brk, sizeof(brk), NULL);
	if (rc != EOK) {
		debug(1, "DCMD_PROC_BREAK %s: pid=%d addr=%p rc=%d (%s)",
		      size < 0 ? "remove" : "insert", proc->pid, sbp->addr,
		      rc, strerror(rc));
		errno = rc;
	}
}

void
enable_breakpoint(struct process *proc, struct breakpoint *sbp)
{
	debug(DEBUG_PROCESS, "enable_breakpoint: pid=%d, addr=%p, symbol=%s",
	      proc->pid, sbp->addr, breakpoint_name(sbp));
	/* Remember the original instruction bytes.  QNX's fork() copies the
	 * parent's breakpoint-patched memory into the child; the child debug
	 * layer does not inherit the breakpoint table, so we need the original
	 * bytes to restore child text before installing the cloned breakpoints
	 * (or before running an untraced child). */
	if (umovebytes(proc, sbp->addr, sbp->orig_value,
		       BREAKPOINT_LENGTH) == BREAKPOINT_LENGTH) {
		debug(DEBUG_PROCESS, "saved original instruction at %p",
		      sbp->addr);
	} else {
		debug(DEBUG_PROCESS,
		      "couldn't read original instruction at %p", sbp->addr);
	}
	qnx_set_breakpoint(proc, sbp, 0);
}

void
disable_breakpoint(struct process *proc, struct breakpoint *sbp)
{
	debug(DEBUG_PROCESS, "disable_breakpoint: pid=%d, addr=%p, symbol=%s",
	      proc->pid, sbp->addr, breakpoint_name(sbp));
	qnx_set_breakpoint(proc, sbp, -1);
}
