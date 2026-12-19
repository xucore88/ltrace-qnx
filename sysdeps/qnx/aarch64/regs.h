#ifndef LTRACE_QNX_AARCH64_REGS_H
#define LTRACE_QNX_AARCH64_REGS_H

#include <sys/procfs.h>
#include <sys/debug.h>

struct process;

int qnx_read_gregs(struct process *proc, AARCH64_CPU_REGISTERS *regs);
int qnx_write_gregs(struct process *proc, const AARCH64_CPU_REGISTERS *regs);
int qnx_read_fpregs(struct process *proc, AARCH64_FPU_REGISTERS *regs);

#endif
