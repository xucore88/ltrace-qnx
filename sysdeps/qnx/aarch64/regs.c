/*
 * QNX AArch64 register access through /proc/<pid>/as devctl().
 */
#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "backend.h"
#include "debug.h"
#include "proc.h"
#include "regs.h"
#include "qnx-internal.h"

static int
qnx_devctl_error(struct process *proc, const char *what, int rc)
{
	debug(1, "%s: pid=%d rc=%d (%s)", what, proc->pid, rc, strerror(rc));
	errno = rc;
	return -1;
}

int
qnx_read_gregs(struct process *proc, AARCH64_CPU_REGISTERS *regs)
{
	procfs_greg g;
	int size = 0;
	int rc;

	if (proc == NULL || qnx_get_fd(proc) < 0)
		return -1;

	if (qnx_select_thread(proc, proc->os.tid) < 0)
		return -1;
	memset(&g, 0, sizeof(g));
	rc = devctl(qnx_get_fd(proc), DCMD_PROC_GETGREG, &g, sizeof(g), &size);
	if (rc != EOK)
		return qnx_devctl_error(proc, "DCMD_PROC_GETGREG", rc);

	*regs = g.aarch64;
	return 0;
}

int
qnx_write_gregs(struct process *proc, const AARCH64_CPU_REGISTERS *regs)
{
	procfs_greg g;
	int rc;

	if (proc == NULL || qnx_get_fd(proc) < 0)
		return -1;

	if (qnx_select_thread(proc, proc->os.tid) < 0)
		return -1;
	memset(&g, 0, sizeof(g));
	g.aarch64 = *regs;
	rc = devctl(qnx_get_fd(proc), DCMD_PROC_SETGREG, &g,
		    (int) sizeof(AARCH64_CPU_REGISTERS), NULL);
	if (rc != EOK)
		return qnx_devctl_error(proc, "DCMD_PROC_SETGREG", rc);

	return 0;
}

int
qnx_read_fpregs(struct process *proc, AARCH64_FPU_REGISTERS *regs)
{
	procfs_fpreg f;
	int size = 0;
	int rc;

	if (proc == NULL || qnx_get_fd(proc) < 0)
		return -1;

	if (qnx_select_thread(proc, proc->os.tid) < 0)
		return -1;
	memset(&f, 0, sizeof(f));
	rc = devctl(qnx_get_fd(proc), DCMD_PROC_GETFPREG, &f, sizeof(f), &size);
	if (rc != EOK)
		return qnx_devctl_error(proc, "DCMD_PROC_GETFPREG", rc);

	*regs = f.aarch64;
	return 0;
}

arch_addr_t
get_instruction_pointer(struct process *proc)
{
	AARCH64_CPU_REGISTERS regs;

	if (qnx_read_gregs(proc, &regs) < 0) {
		fprintf(stderr, "get_instruction_pointer: "
			"Couldn't read registers of %d: %s\n",
			proc->pid, strerror(errno));
		return (arch_addr_t)(uintptr_t)-1;
	}

	return (arch_addr_t)(uintptr_t) regs.elr;
}

void
set_instruction_pointer(struct process *proc, arch_addr_t addr)
{
	AARCH64_CPU_REGISTERS regs;

	if (qnx_read_gregs(proc, &regs) < 0) {
		fprintf(stderr, "set_instruction_pointer: "
			"Couldn't read registers of %d: %s\n",
			proc->pid, strerror(errno));
		return;
	}

	regs.elr = (uint64_t)(uintptr_t) addr;

	if (qnx_write_gregs(proc, &regs) < 0) {
		fprintf(stderr, "set_instruction_pointer: "
			"Couldn't write registers of %d: %s\n",
			proc->pid, strerror(errno));
	}
}

arch_addr_t
get_stack_pointer(struct process *proc)
{
	AARCH64_CPU_REGISTERS regs;

	if (qnx_read_gregs(proc, &regs) < 0) {
		fprintf(stderr, "get_stack_pointer: "
			"Couldn't read registers of %d: %s\n",
			proc->pid, strerror(errno));
		return NULL;
	}

	return (arch_addr_t)(uintptr_t) regs.gpr[AARCH64_REG_SP];
}

arch_addr_t
get_return_addr(struct process *proc, arch_addr_t stack_pointer)
{
	AARCH64_CPU_REGISTERS regs;

	(void) stack_pointer;

	if (qnx_read_gregs(proc, &regs) < 0) {
		fprintf(stderr, "get_return_addr: "
			"Couldn't read registers of %d: %s\n",
			proc->pid, strerror(errno));
		return NULL;
	}

	return (arch_addr_t)(uintptr_t) regs.gpr[AARCH64_REG_LR];
}

int
qnx_select_thread(struct process *proc, pthread_t tid)
{
	int rc;
	int fd = qnx_get_fd(proc);

	if (proc == NULL || fd < 0 || tid == 0)
		return -1;
	rc = devctl(fd, DCMD_PROC_CURTHREAD, &tid, sizeof(tid), NULL);
	if (rc != EOK) {
		debug(1, "DCMD_PROC_CURTHREAD: pid=%d tid=%u rc=%d (%s)",
		      proc->pid, (unsigned) tid, rc, strerror(rc));
		errno = rc;
		return -1;
	}
	return 0;
}
