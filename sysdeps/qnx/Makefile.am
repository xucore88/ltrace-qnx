## QNX/Neutrino backend for ltrace.

DIST_SUBDIRS = aarch64
SUBDIRS = \
	$(HOST_CPU)

noinst_LTLIBRARIES = ../libos.la

___libos_la_SOURCES = trace.c proc.c breakpoint.c hooks.c unwind.c

___libos_la_LIBADD = \
	libcpu.la

noinst_HEADERS = os.h qnx-internal.h libunwind-ptrace.h

MAINTAINERCLEANFILES = Makefile.in
