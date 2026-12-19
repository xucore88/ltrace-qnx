/*
 * QNX AArch64 PLT symbol resolution.
 */
#include "config.h"

#include <gelf.h>

#include "backend.h"
#include "proc.h"
#include "library.h"
#include "ltrace-elf.h"

arch_addr_t
sym2addr(struct process *proc, struct library_symbol *sym)
{
	(void) proc;
	return sym->enter_addr;
}

GElf_Addr
arch_plt_sym_val(struct ltelf *lte, size_t ndx, GElf_Rela *rela)
{
	(void) rela;
	/* QNX ldqnx uses the standard AArch64 PLT layout:
	 * 0x20-byte header followed by 0x10-byte stubs. */
	return lte->plt_addr + 32 + ndx * 16;
}
