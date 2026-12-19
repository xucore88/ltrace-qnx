/*
 * QNX AArch64 arch-specific tracing hooks.
 */
#include "config.h"

#include <errno.h>
#include <sys/procfs.h>

#include "backend.h"
#include "proc.h"

void
get_arch_dep(struct process *proc)
{
	(void) proc;
}

/*
 * QNX syscall tracing is not exposed through the debug-stop interface used
 * by this port.  System call tracing (-S) is therefore disabled; library
 * call tracing uses PLT breakpoints only.
 */
int
syscall_p(struct process *proc, int status, int *sysnum)
{
	(void) proc;
	(void) status;
	(void) sysnum;
	return 0;
}
