/*
 * QNX libunwind compatibility header.
 *
 * QNX's libunwind uses its own NTO remote-unwinding accessors
 * (<libunwind-nto.h>) instead of libunwind's ptrace port.  The ltrace core
 * only needs the small _UPT interface, which is implemented in unwind.c on
 * top of the existing /proc/<pid>/as debug descriptor.
 */
#ifndef LTRACE_QNX_LIBUNWIND_PTRACE_H
#define LTRACE_QNX_LIBUNWIND_PTRACE_H

#include <sys/types.h>
#include <libunwind.h>

#ifdef __cplusplus
extern "C" {
#endif

void *_UPT_create(pid_t pid);
void _UPT_destroy(void *priv);
extern unw_accessors_t _UPT_accessors;

#ifdef __cplusplus
}
#endif

#endif /* LTRACE_QNX_LIBUNWIND_PTRACE_H */
