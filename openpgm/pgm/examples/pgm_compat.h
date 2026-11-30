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

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <time.h>

#ifdef _WIN32
/* winsock2.h defines struct pollfd (a.k.a. WSAPOLLFD) with a SOCKET in
 * .fd, and POLLIN/POLLOUT; WSAPoll() takes that struct directly.  There
 * is no <poll.h> on Windows, so examples that follow the portable
 * "poll() on the PGM fds" pattern need this shim instead. */
#	include <winsock2.h>
#	include <ws2tcpip.h>
#	include <windows.h>
#	include <pthread.h>
#	include <time.h>
#	ifndef PGM_EX_POLL_SHIM
#	define PGM_EX_POLL_SHIM

static inline int
pgm_ex_poll (struct pollfd* fds, unsigned long nfds, int timeout)
{
	return WSAPoll (fds, nfds, timeout);
}

#	define poll(fds, nfds, timeout)	pgm_ex_poll((fds), (unsigned long)(nfds), (timeout))
#	endif

/* Windows has no pipe() that poll() can wait on, so the examples' quit
 * self-pipe is a loopback socket pair -- the same trick the library uses
 * for its own notifications (impl/notify.h). */
typedef SOCKET pgm_ex_fd_t;
#	define PGM_EX_PATH_SEP	0x5c	/* backslash */
#	define PGM_EX_INVALID_FD	INVALID_SOCKET
#	define PGM_EX_MSG_DONTWAIT	0	/* socket is made non-blocking instead */

static inline int
pgm_ex_pipe (pgm_ex_fd_t s[2])
{
	struct sockaddr_in addr;
	SOCKET listener = socket (AF_INET, SOCK_STREAM, 0);
	if (listener == INVALID_SOCKET)
		return -1;
	memset (&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = inet_addr ("127.0.0.1");
	int addrlen = sizeof(addr);
	if (SOCKET_ERROR == bind (listener, (struct sockaddr*)&addr, addrlen) ||
	    SOCKET_ERROR == getsockname (listener, (struct sockaddr*)&addr, &addrlen) ||
	    SOCKET_ERROR == listen (listener, 1))
	{
		closesocket (listener);
		return -1;
	}
	s[1] = socket (AF_INET, SOCK_STREAM, 0);
	if (INVALID_SOCKET == s[1] || SOCKET_ERROR == connect (s[1], (struct sockaddr*)&addr, addrlen))
	{
		closesocket (listener);
		if (INVALID_SOCKET != s[1]) closesocket (s[1]);
		s[1] = INVALID_SOCKET;
		return -1;
	}
	s[0] = accept (listener, NULL, NULL);
	closesocket (listener);
	return s[0] == INVALID_SOCKET ? -1 : 0;
}

static inline int   pgm_ex_close (pgm_ex_fd_t fd) { return closesocket (fd); }
static inline int   pgm_ex_write (pgm_ex_fd_t fd, const void* buf, size_t len) { return (int)send (fd, (const char*)buf, (int)len, 0); }
static inline int   pgm_ex_would_block (void) { return WSAEWOULDBLOCK == WSAGetLastError (); }
static inline int   pgm_ex_write_stdout (const void* buf, size_t len) { return (int)fwrite (buf, 1, len, stdout); }
static inline int64_t pgm_ex_monotonic_ms (void)
{
	struct timespec ts;
	clock_gettime (CLOCK_MONOTONIC, &ts);	/* winpthreads */
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
#else
#	include <poll.h>
#	include <unistd.h>
typedef int pgm_ex_fd_t;
#	define PGM_EX_PATH_SEP	'/'
#	define PGM_EX_INVALID_FD	(-1)
#	define PGM_EX_MSG_DONTWAIT	MSG_DONTWAIT
static inline int   pgm_ex_pipe (pgm_ex_fd_t s[2]) { return pipe (s); }
static inline int   pgm_ex_close (pgm_ex_fd_t fd) { return close (fd); }
static inline int   pgm_ex_write (pgm_ex_fd_t fd, const void* buf, size_t len) { return (int)write (fd, buf, len); }
static inline int   pgm_ex_would_block (void) { return EAGAIN == errno || EWOULDBLOCK == errno; }
static inline int   pgm_ex_write_stdout (const void* buf, size_t len) { return (int)write (STDOUT_FILENO, buf, len); }
static inline int64_t pgm_ex_monotonic_ms (void)
{
	struct timespec ts;
	clock_gettime (CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
#endif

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
