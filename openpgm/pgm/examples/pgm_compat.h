/* vim:ts=8:sts=8:sw=4:noai:noexpandtab
 *
 * Minimal, GLib-free replacements for the handful of GLib conveniences
 * (printf-style logging macros, TRUE/FALSE, MIN()) that some of the plain
 * PGM example programs pulled in <glib.h> for.  PGM's own public headers
 * (pgm/pgm.h and friends) have no GLib dependency; this header lets such
 * examples drop theirs too, replacing:
 *
 *	g_message()/g_warning()/g_error()  -> pgm_ex_message()/pgm_ex_warning()/pgm_ex_error()
 *	gboolean/gpointer/gconstpointer    -> int / void* / const void* (token substitution in callers)
 *	TRUE/FALSE, MIN()                  -> defined below, guarded against double-definition
 *	G_GNUC_NORETURN                    -> __attribute__((noreturn)) (token substitution in callers)
 *	G_OS_UNIX / G_OS_WIN32             -> !defined(_WIN32) / defined(_WIN32) (token substitution in callers)
 *
 * Copyright (c) 2006-2010 Miru Limited.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#ifndef __PGM_EXAMPLES_PGM_COMPAT_H__
#define __PGM_EXAMPLES_PGM_COMPAT_H__

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

#if defined(__GNUC__) || defined(__clang__)
#	define PGM_EX_NORETURN		__attribute__((noreturn))
#	define PGM_EX_PRINTF(fmt_ix, first_check) \
		__attribute__((format(printf, fmt_ix, first_check)))
#else
#	define PGM_EX_NORETURN
#	define PGM_EX_PRINTF(fmt_ix, first_check)
#endif

/* PGM's own public headers (pgm_st/macros.h, pulled in transitively via
 * <pgm/pgm.h>) already define TRUE, FALSE, MIN, and MAX behind #ifndef
 * guards.  Guard here too so this header stays self-contained if it is
 * ever included stand-alone, without risking redefinition warnings when
 * both headers are present. */
#ifndef FALSE
#	define FALSE	(0)
#endif
#ifndef TRUE
#	define TRUE	(!FALSE)
#endif
#ifndef MIN
#	define MIN(a,b)	(((a) < (b)) ? (a) : (b))
#endif

/* Roughly matches the visible shape of GLib's g_message()/g_warning():
 * a short level prefix, the caller's printf-style message, one trailing
 * newline, to stderr. */
static inline void pgm_ex_message (const char* format, ...) PGM_EX_PRINTF(1,2);

static inline void
pgm_ex_message (const char* format, ...)
{
	va_list args;
	fprintf (stderr, "** Message: ");
	va_start (args, format);
	vfprintf (stderr, format, args);
	va_end (args);
	fprintf (stderr, "\n");
}

static inline void pgm_ex_warning (const char* format, ...) PGM_EX_PRINTF(1,2);

static inline void
pgm_ex_warning (const char* format, ...)
{
	va_list args;
	fprintf (stderr, "** WARNING: ");
	va_start (args, format);
	vfprintf (stderr, format, args);
	va_end (args);
	fprintf (stderr, "\n");
}

/* GLib's g_error() is a fatal log level: it logs and then terminates the
 * process.  Preserve that terminate-after-print behaviour exactly -- any
 * code following a pgm_ex_error() call site (e.g. "pgm_ex_error(...);
 * return X;" or "goto err;") becomes dead/unreachable, same as it was
 * effectively dead under g_error() at runtime. */
static inline void
pgm_ex_error (const char* format, ...) PGM_EX_PRINTF(1,2) PGM_EX_NORETURN;

static inline void
pgm_ex_error (const char* format, ...)
{
	va_list args;
	fprintf (stderr, "** ERROR: ");
	va_start (args, format);
	vfprintf (stderr, format, args);
	va_end (args);
	fprintf (stderr, "\n");
	exit (EXIT_FAILURE);
}

#endif /* __PGM_EXAMPLES_PGM_COMPAT_H__ */

/* eof */
