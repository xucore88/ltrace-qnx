/*
 * QNX libunwind support for ltrace -w / --where backtraces.
 *
 * QNX ships libunwind built for Neutrino (libunwind-nto / libunwind-aarch64).
 * Its normal remote API (unw_nto_create/unw_nto_destroy) opens another
 * /proc/<pid>/as descriptor for writing and briefly holds the target thread,
 * and its ELF lookup helpers open /proc/<pid>/ctl for writing to enumerate
 * mappings.  Both conflict with ltrace's own debugger descriptor: QNX allows
 * only one writable /proc/<pid>/as or /proc/<pid>/ctl debug OCB per process.
 *
 * This file exposes the _UPT interface used by ltrace core, but implements it
 * with:
 *   - register and memory access through ltrace's existing stopped task
 *     context and shared /proc/<pid>/as descriptor;
 *   - map lookup through the already-open debug descriptor using
 *     DCMD_PROC_MAPINFO/DCMD_PROC_MAPDEBUG;
 *   - libunwind-aarch64's exported DWARF unwinder entry points, fed with an
 *     ELF file image mapped by us in ltrace's own address space;
 *   - our own ELF symbol lookup for get_proc_name.
 *
 * Nothing here takes a second writable procfs OCB or resumes the target.
 */
#include "config.h"

#if defined(HAVE_LIBUNWIND)

#include <libunwind.h>
#include <libelf.h>

#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/procfs.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "backend.h"
#include "debug.h"
#include "proc.h"
#include "qnx-internal.h"
#include "libunwind-ptrace.h"
#include "regs.h"

/*
 * libunwind-aarch64 exports these two internal entry points; libunwind-nto
 * calls them to implement unw_nto_find_proc_info().  They take the QNX
 * libunwind "info" layout below.
 */
extern int _Uaarch64_dwarf_find_unwind_table(void *image, unw_addr_space_t as,
					     char *path, unw_word_t segbase,
					     unw_word_t mapoff, unw_word_t ip);
extern int _Uaarch64_dwarf_search_unwind_table(unw_addr_space_t as,
					       unw_word_t ip, void *cache,
					       unw_proc_info_t *pi,
					       int need_unwind_info, void *arg);

struct qnx_unwind_cache {
	unsigned char opaque[88];
};

/*
 * Layout of the libunwind-nto private per-address-space info.  Its first
 * 200 bytes are fixed: pid/tid, then an ELF image descriptor followed by two
 * 88-byte DWARF unwind caches.  We preserve the layout so libunwind-aarch64's
 * internal DWARF helpers can operate on it, but never call unw_nto_create()
 * (which would take another writable procfs descriptor and hold the thread).
 */
struct qnx_unwind_info {
	pid_t pid;                 /* +0 */
	pthread_t tid;             /* +4 */
	void *image_data;          /* +8: mmap of ELF file */
	size_t image_size;         /* +16 */
	struct qnx_unwind_cache cache1; /* +24, 88 bytes */
	struct qnx_unwind_cache cache2; /* +112, 88 bytes */
};

_Static_assert(offsetof(struct qnx_unwind_info, image_data) == 8,
	       "libunwind-nto image offset mismatch");
_Static_assert(offsetof(struct qnx_unwind_info, image_size) == 16,
	       "libunwind-nto image size offset mismatch");
_Static_assert(offsetof(struct qnx_unwind_info, cache1) == 24,
	       "libunwind-nto cache1 offset mismatch");
_Static_assert(offsetof(struct qnx_unwind_info, cache2) == 112,
	       "libunwind-nto cache2 offset mismatch");
_Static_assert(sizeof(struct qnx_unwind_info) == 200,
	       "libunwind-nto info size mismatch");

/* The cache type field is at offset 40 within each 88-byte cache. */
static void
qnx_cache_set_type(struct qnx_unwind_cache *cache, int type)
{
	memcpy(cache->opaque + 40, &type, sizeof(type));
}

static int
qnx_cache_get_type(const struct qnx_unwind_cache *cache)
{
	int type;
	memcpy(&type, cache->opaque + 40, sizeof(type));
	return type;
}

struct qnx_unwind_priv {
	struct qnx_unwind_info info;
	struct process *proc;

	/* Cached ELF image used for symbol name lookups. */
	void *sym_data;
	size_t sym_size;
	char sym_path[1024];
};

static void
qnx_unmap_image(void **data, size_t *size)
{
	if (*data != NULL) {
		munmap(*data, *size);
		*data = NULL;
		*size = 0;
	}
}

void *
_UPT_create(pid_t pid)
{
	struct qnx_unwind_priv *priv;
	struct process *proc;

	proc = pid2proc(pid);
	if (proc == NULL)
		return NULL;

	priv = calloc(1, sizeof(*priv));
	if (priv == NULL)
		return NULL;
	priv->proc = proc;
	priv->info.pid = qnx_real_pid(proc->pid);
	priv->info.tid = proc->os.tid;
	qnx_cache_set_type(&priv->info.cache1, -1);
	qnx_cache_set_type(&priv->info.cache2, -1);
	return priv;
}

void
_UPT_destroy(void *arg)
{
	struct qnx_unwind_priv *priv = arg;

	if (priv == NULL)
		return;

	qnx_unmap_image(&priv->info.image_data, &priv->info.image_size);
	qnx_unmap_image(&priv->sym_data, &priv->sym_size);
	free(priv);
}

static int
qnx_get_maps(int fd, procfs_mapinfo **ret_maps, int *ret_n)
{
	procfs_mapinfo *maps;
	int n = 0;
	int got = 0;
	int rc;

	if (fd < 0)
		return -1;
	rc = devctl(fd, DCMD_PROC_MAPINFO, NULL, 0, &n);
	if (rc != EOK)
		return -1;
	if (n <= 0) {
		*ret_maps = NULL;
		*ret_n = 0;
		return 0;
	}
	maps = calloc((size_t) n, sizeof(*maps));
	if (maps == NULL)
		return -1;
	rc = devctl(fd, DCMD_PROC_MAPINFO, maps,
		    (size_t) n * sizeof(*maps), &got);
	if (rc != EOK) {
		free(maps);
		return -1;
	}
	if (got < 0)
		got = 0;
	if (got > n)
		got = n;
	*ret_maps = maps;
	*ret_n = got;
	return 0;
}

/*
 * Find the mapped ELF object containing IP in the traced process, mirroring
 * the mapping logic of QNX's libunwind-aarch64 _get_remote_elf_image().
 * Returns the runtime address of the mapping (segbase), the un-relocated
 * address reported by DCMD_PROC_MAPDEBUG (mapoff), and the on-disk path.
 */
static int
qnx_get_elf_image(struct qnx_unwind_priv *priv, unw_word_t ip,
		  unw_word_t *segbasep, unw_word_t *mapoffp,
		  char *path, size_t path_size)
{
	struct process *proc = priv->proc;
	procfs_mapinfo *maps = NULL;
	int n = 0;
	int fd;
	int rc = -UNW_ENOINFO;
	int i;

	fd = qnx_get_fd(proc);
	if (fd < 0)
		return -UNW_EINVAL;
	if (qnx_get_maps(fd, &maps, &n) < 0)
		return -UNW_ENOINFO;

	for (i = 0; i < n; ++i) {
		procfs_mapinfo *m = &maps[i];
		Elf64_Ehdr eh;
		uint64_t base;
		uint64_t total;
		uint64_t phaddr;
		uint64_t mapoff = 0;
		int have_mapoff = 0;
		unsigned j;
		union {
			procfs_debuginfo di;
			char buf[1024];
		} dbg;

		if ((m->flags & (MAP_ELF | PROT_EXEC))
		    != (MAP_ELF | PROT_EXEC))
			continue;

		base = (uint64_t) m->vaddr;
		if (umovebytes(proc, (arch_addr_t)(uintptr_t) base,
			       &eh, sizeof(eh)) != sizeof(eh))
			continue;
		if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0
		    || eh.e_ident[EI_CLASS] != ELFCLASS64
		    || eh.e_ident[EI_DATA] != ELFDATA2LSB)
			continue;

		/* The mapping that starts with the ELF header covers the
		 * module's load image starting at file offset 0.  Use the
		 * PT_LOAD sizes to bound IP, like libunwind does. */
		total = (uint64_t) eh.e_ehsize;
		if (eh.e_phnum > 0 && eh.e_phnum <= 1024
		    && eh.e_phentsize >= sizeof(Elf64_Phdr)) {
			phaddr = base + (uint64_t) eh.e_phoff;
			for (j = 0; j < eh.e_phnum; ++j) {
				Elf64_Phdr ph;
				uint64_t addr = phaddr
					+ (uint64_t) j * eh.e_phentsize;
				if (umovebytes(proc,
					       (arch_addr_t)(uintptr_t) addr,
					       &ph, sizeof(ph)) != sizeof(ph))
					continue;
				if (ph.p_type == PT_LOAD) {
					total += (uint64_t) ph.p_memsz;
					/* The mapping starts with the ELF header at
					 * file offset 0.  Its original (linked) vaddr
					 * is the p_vaddr of the PT_LOAD covering
					 * offset 0.  Derive it from the image itself
					 * rather than depending on MAPDEBUG's
					 * relocation-undo result, which differs when
					 * the target is under debugger control. */
					if (!have_mapoff && ph.p_offset == 0) {
						mapoff = (uint64_t) ph.p_vaddr;
						have_mapoff = 1;
					}
				}
			}
		}
		if (ip < base || ip - base >= total)
			continue;

		memset(&dbg, 0, sizeof(dbg));
		dbg.di.vaddr = base;
		if (devctl(fd, DCMD_PROC_MAPDEBUG, &dbg, sizeof(dbg), NULL)
		    != EOK)
			continue;
		dbg.buf[sizeof(dbg.buf) - 1] = '\0';
		if (dbg.di.path[0] == '\0')
			continue;

		snprintf(path, path_size, "%s", dbg.di.path);
		*segbasep = (unw_word_t) base;
		*mapoffp = (unw_word_t) (have_mapoff ? mapoff
						     : (uint64_t) dbg.di.vaddr);
		rc = 0;
		break;
	}

	free(maps);
	return rc;
}

static int
qnx_map_elf_file(const char *path, void **ret_data, size_t *ret_size)
{
	struct stat st;
	const Elf64_Ehdr *eh;
	void *map;
	int fd;

	if (path == NULL || path[0] == '\0')
		return -1;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) < 0 || st.st_size < (off_t) sizeof(Elf64_Ehdr)) {
		close(fd);
		return -1;
	}
	size_t size = (size_t) st.st_size;
	map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (map == MAP_FAILED)
		return -1;
	eh = map;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0
	    || eh->e_ident[EI_CLASS] != ELFCLASS64
	    || eh->e_ident[EI_DATA] != ELFDATA2LSB) {
		munmap(map, size);
		return -1;
	}
	*ret_data = map;
	*ret_size = size;
	return 0;
}

static int
qnx_u_find_proc_info(unw_addr_space_t as, unw_word_t ip,
		     unw_proc_info_t *pi, int need_unwind_info, void *arg)
{
	struct qnx_unwind_priv *priv = arg;
	char path[1024];
	unw_word_t segbase = 0;
	unw_word_t mapoff = 0;
	int rc;

	if (priv == NULL)
		return -UNW_EINVAL;

	/* Drop the previous image and reset caches, matching
	 * unw_nto_find_proc_info(). */
	qnx_unmap_image(&priv->info.image_data, &priv->info.image_size);
	memset(&priv->info.cache1, 0, sizeof(priv->info.cache1));
	memset(&priv->info.cache2, 0, sizeof(priv->info.cache2));
	qnx_cache_set_type(&priv->info.cache1, -1);
	qnx_cache_set_type(&priv->info.cache2, -1);

	rc = qnx_get_elf_image(priv, ip, &segbase, &mapoff,
			       path, sizeof(path));
	if (rc < 0)
		return rc;
	rc = qnx_map_elf_file(path, &priv->info.image_data,
			      &priv->info.image_size);
	if (rc < 0)
		return -UNW_ENOINFO;

	rc = _Uaarch64_dwarf_find_unwind_table(&priv->info.image_data, as,
					       path, segbase, mapoff, ip);
	if (rc < 0)
		return rc;

	if (qnx_cache_get_type(&priv->info.cache1) != -1) {
		rc = _Uaarch64_dwarf_search_unwind_table(as, ip,
							 &priv->info.cache1,
							 pi, need_unwind_info,
							 priv);
		if (rc == -UNW_ENOINFO
		    && qnx_cache_get_type(&priv->info.cache2) != -1)
			rc = _Uaarch64_dwarf_search_unwind_table(as, ip,
								 &priv->info.cache2,
								 pi,
								 need_unwind_info,
								 priv);
	} else if (qnx_cache_get_type(&priv->info.cache2) != -1) {
		rc = _Uaarch64_dwarf_search_unwind_table(as, ip,
							 &priv->info.cache2,
							 pi, need_unwind_info,
							 priv);
	} else {
		rc = -UNW_ENOINFO;
	}
	return rc;
}

static void
qnx_u_put_unwind_info(unw_addr_space_t as, unw_proc_info_t *pi, void *arg)
{
	(void) as;
	(void) pi;
	(void) arg;
	/* Matches unw_nto_put_unwind_info(): images are released on the next
	 * find_proc_info or in _UPT_destroy. */
}

static int
qnx_u_get_dyn_info_list_addr(unw_addr_space_t as, unw_word_t *addr, void *arg)
{
	(void) as;
	(void) addr;
	(void) arg;
	return -UNW_ENOINFO;
}

static int
qnx_u_access_mem(unw_addr_space_t as, unw_word_t addr, unw_word_t *val,
		 int write, void *arg)
{
	struct qnx_unwind_priv *priv = arg;
	size_t got;

	(void) as;
	if (priv == NULL)
		return -UNW_EINVAL;
	if (write)
		return -UNW_EREADONLYREG;
	got = umovebytes(priv->proc, (arch_addr_t)(uintptr_t) addr,
			 val, sizeof(*val));
	if (got != sizeof(*val))
		return -UNW_ENOINFO;
	return 0;
}

static int
qnx_u_access_reg(unw_addr_space_t as, unw_regnum_t reg, unw_word_t *val,
		 int write, void *arg)
{
	struct qnx_unwind_priv *priv = arg;
	AARCH64_CPU_REGISTERS regs;

	(void) as;
	if (priv == NULL)
		return -UNW_EINVAL;
	if (write)
		return -UNW_EREADONLYREG;

	if (qnx_read_gregs(priv->proc, &regs) < 0)
		return -UNW_ENOINFO;

	if (reg <= UNW_AARCH64_X30) {
		*val = regs.gpr[reg];
		return 0;
	}
	if (reg == UNW_AARCH64_SP) {
		*val = regs.gpr[31];
		return 0;
	}
	if (reg == UNW_AARCH64_PC) {
		*val = regs.elr;
		return 0;
	}
	if (reg == UNW_AARCH64_PSTATE) {
		*val = regs.pstate;
		return 0;
	}
	if (reg == UNW_AARCH64_RA_SIGN_STATE || reg == UNW_AARCH64_VG) {
		*val = 0;
		return 0;
	}
	return -UNW_EBADREG;
}

static int
qnx_u_access_fpreg(unw_addr_space_t as, unw_regnum_t reg,
		   unw_fpreg_t *val, int write, void *arg)
{
	(void) as;
	(void) reg;
	(void) arg;
	/* Match libunwind-nto's behavior for now; FP/vector registers are not
	 * needed for regular backtraces. */
	if (!write)
		*val = 0;
	return 0;
}

static int
qnx_u_resume(unw_addr_space_t as, unw_cursor_t *cursor, void *arg)
{
	(void) as;
	(void) cursor;
	(void) arg;
	return 0;
}

/* Look up an ELF function symbol for runtime address ADDR.  On success,
 * fills NAME (if BUF is non-NULL), OFFP (offset from symbol start), and
 * optionally the symbol's runtime address range. */
static int
qnx_lookup_symbol(struct qnx_unwind_priv *priv, unw_word_t addr,
		  char *buf, size_t buf_len, unw_word_t *offp,
		  unw_word_t *startp, unw_word_t *endp)
{
	char path[1024];
	unw_word_t segbase = 0;
	unw_word_t mapoff = 0;
	const Elf64_Ehdr *eh;
	const unsigned char *data;
	size_t size;
	unw_word_t bias;
	unw_word_t linked;
	const char *best_name = NULL;
	uint64_t best_value = 0;
	uint64_t best_size = 0;
	uint64_t best_dist = 0;
	int found = 0;
	unsigned i;

	if (priv == NULL)
		return -UNW_EINVAL;
	if (qnx_get_elf_image(priv, addr, &segbase, &mapoff,
			      path, sizeof(path)) < 0)
		return -UNW_ENOINFO;

	if (priv->sym_data == NULL || strcmp(priv->sym_path, path) != 0) {
		qnx_unmap_image(&priv->sym_data, &priv->sym_size);
		if (qnx_map_elf_file(path, &priv->sym_data,
				     &priv->sym_size) < 0) {
			priv->sym_path[0] = '\0';
			return -UNW_ENOINFO;
		}
		snprintf(priv->sym_path, sizeof(priv->sym_path), "%s", path);
	}

	data = priv->sym_data;
	size = priv->sym_size;
	eh = (const Elf64_Ehdr *) data;
	if (size < sizeof(*eh) || eh->e_shoff == 0
	    || eh->e_shentsize < sizeof(Elf64_Shdr) || eh->e_shnum == 0
	    || (uint64_t) eh->e_shoff > size
	    || (uint64_t) eh->e_shnum * eh->e_shentsize
	       > size - (uint64_t) eh->e_shoff)
		return -UNW_ENOINFO;

	/* Runtime address of linked vaddr 0 is segbase - mapoff. */
	bias = segbase - mapoff;
	linked = addr - bias;

	for (i = 0; i < eh->e_shnum; ++i) {
		const Elf64_Shdr *sh;
		const Elf64_Shdr *strsh;
		const char *strtab;
		size_t strsz;
		size_t entsize;
		size_t count;
		size_t j;

		sh = (const Elf64_Shdr *) (data + eh->e_shoff
					   + (uint64_t) i * eh->e_shentsize);
		if (sh->sh_type != SHT_SYMTAB && sh->sh_type != SHT_DYNSYM)
			continue;
		if (sh->sh_link >= eh->e_shnum)
			continue;
		if ((uint64_t) sh->sh_offset > size)
			continue;
		strsh = (const Elf64_Shdr *) (data + eh->e_shoff
					      + (uint64_t) sh->sh_link
						* eh->e_shentsize);
		if ((uint64_t) strsh->sh_offset > size
		    || (uint64_t) strsh->sh_size
		       > size - (uint64_t) strsh->sh_offset)
			continue;
		strtab = (const char *) data + strsh->sh_offset;
		strsz = (size_t) strsh->sh_size;
		entsize = (size_t) sh->sh_entsize;
		if (entsize < sizeof(Elf64_Sym))
			entsize = sizeof(Elf64_Sym);
		count = (size_t) sh->sh_size / entsize;
		if (count > (size - (uint64_t) sh->sh_offset) / entsize)
			count = (size - (uint64_t) sh->sh_offset) / entsize;

		for (j = 0; j < count; ++j) {
			const Elf64_Sym *sym
				= (const Elf64_Sym *) (data + sh->sh_offset
						       + (uint64_t) j * entsize);
			const char *name;
			uint64_t value;
			uint64_t sz;

			if (ELF64_ST_TYPE(sym->st_info) != STT_FUNC)
				continue;
			if (sym->st_shndx == SHN_UNDEF)
				continue;
			if ((uint64_t) sym->st_name >= strsz)
				continue;
			name = strtab + sym->st_name;
			if (memchr(name, '\0', strsz - sym->st_name) == NULL)
				continue;
			if (name[0] == '\0')
				continue;
			value = (uint64_t) sym->st_value;
			sz = (uint64_t) sym->st_size;
			if (sz == 0 || linked < value
			    || linked - value >= sz)
				continue;
			if (!found || linked - value < best_dist) {
				found = 1;
				best_name = name;
				best_value = value;
				best_size = sz;
				best_dist = linked - value;
			}
		}
	}

	if (!found)
		return -UNW_ENOINFO;

	if (startp != NULL)
		*startp = bias + best_value;
	if (endp != NULL)
		*endp = bias + best_value + best_size;
	if (offp != NULL)
		*offp = linked - best_value;
	if (buf != NULL && buf_len > 0) {
		size_t n = strlen(best_name);
		size_t copy = n < buf_len - 1 ? n : buf_len - 1;
		memcpy(buf, best_name, copy);
		buf[copy] = '\0';
		if (n >= buf_len)
			return -UNW_ENOMEM;
	}
	return 0;
}

static int
qnx_u_get_proc_name(unw_addr_space_t as, unw_word_t addr, char *buf,
		    size_t buf_len, unw_word_t *offp, void *arg)
{
	(void) as;
	return qnx_lookup_symbol(arg, addr, buf, buf_len, offp, NULL, NULL);
}

static int
qnx_u_get_elf_filename(unw_addr_space_t as, unw_word_t addr, char *buf,
		       size_t buf_len, unw_word_t *offp, void *arg)
{
	struct qnx_unwind_priv *priv = arg;
	char path[1024];
	unw_word_t segbase = 0;
	unw_word_t mapoff = 0;
	int rc;

	(void) as;
	if (priv == NULL)
		return -UNW_EINVAL;
	rc = qnx_get_elf_image(priv, addr, &segbase, &mapoff,
			       path, sizeof(path));
	if (rc < 0)
		return rc;
	if (buf != NULL && buf_len > 0) {
		size_t n = strlen(path);
		size_t copy = n < buf_len - 1 ? n : buf_len - 1;
		memcpy(buf, path, copy);
		buf[copy] = '\0';
		if (offp != NULL)
			*offp = 0;
		if (n >= buf_len)
			return -UNW_ENOMEM;
	}
	if (offp != NULL)
		*offp = 0;
	return 0;
}

static int
qnx_u_get_proc_ip_range(unw_addr_space_t as, unw_word_t ip,
			unw_word_t *start, unw_word_t *end, void *arg)
{
	unw_word_t st = 0;
	unw_word_t en = 0;
	int rc;

	(void) as;
	rc = qnx_lookup_symbol(arg, ip, NULL, 0, NULL, &st, &en);
	if (rc < 0)
		return rc;
	if (start != NULL)
		*start = st;
	if (end != NULL)
		*end = en;
	return 0;
}

unw_accessors_t _UPT_accessors = {
	.find_proc_info = qnx_u_find_proc_info,
	.put_unwind_info = qnx_u_put_unwind_info,
	.get_dyn_info_list_addr = qnx_u_get_dyn_info_list_addr,
	.access_mem = qnx_u_access_mem,
	.access_reg = qnx_u_access_reg,
	.access_fpreg = qnx_u_access_fpreg,
	.resume = qnx_u_resume,
	.get_proc_name = qnx_u_get_proc_name,
	.get_elf_filename = qnx_u_get_elf_filename,
	.get_proc_ip_range = qnx_u_get_proc_ip_range,
};

#endif /* defined(HAVE_LIBUNWIND) */
