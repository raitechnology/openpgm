/* vim:ts=8:sts=8:sw=4:noai:noexpandtab
 *
 * Dump PGM packets to the console similar to tcpdump, but not as good.
 *
 * Copyright (c) 2006-2007 Miru Limited.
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

#include <errno.h>
#include <locale.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/time.h>
#ifndef _WIN32
#	include <netdb.h>
#	include <arpa/inet.h>
#	include <netinet/in.h>
#	include <sys/socket.h>
#	include <grp.h>
#endif
#ifdef HAVE_BACKTRACE
#	include <execinfo.h>
#endif

#include <pgm_st/pgm.h>

/* PGM internals */
#include <impl/packet_test.h>

/* example dependencies.  This file used to also pull in <pgm/log.h> and
 * <pgm/backtrace.h> for log_init()/on_sigsegv(), but those are implemented
 * in openpgm/pgm/log.c and backtrace.c, which are only ever compiled into
 * the GLib-dependent "libpgmex" support archive (see
 * openpgm/pgm/SConscript.libpgmex).  Dropping GLib from this example means
 * not linking that archive either, so logging and the crash handler are
 * reimplemented locally below without any GLib dependency. */
#include "pgm_compat.h"


/* globals */

static const char* g_network = "239.192.0.1";

static int g_raw_sock = -1;
static int g_quit_pipe[2] = { -1, -1 };
static volatile sig_atomic_t g_quit = 0;


static void on_signal (int);
static PGM_GNUC_NORETURN void on_sigsegv (int);
static int on_startup (void);
static void on_mark (void);

static void on_io_data (void);


static int64_t
monotonic_ms (void)
{
	struct timespec ts;
	clock_gettime (CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int
main (
	PGM_GNUC_UNUSED int	argc,
	PGM_GNUC_UNUSED char   *argv[]
	)
{
	setlocale (LC_ALL, "");

	pgm_ex_message ("pgmdump");

/* setup signal handlers */
	signal (SIGSEGV, on_sigsegv);
	signal (SIGINT, on_signal);
	signal (SIGTERM, on_signal);
#ifdef SIGHUP
	signal (SIGHUP, SIG_IGN);
#endif

/* self-pipe so the signal handler above can wake the poll() loop below
 * using only an async-signal-safe write(), rather than touching any
 * non-reentrant state directly from signal context. */
	if (0 != pipe (g_quit_pipe)) {
		perror ("pgmdump: pipe() failed");
		return EXIT_FAILURE;
	}

/* delayed startup: the original scheduled this via g_timeout_add(0, ...)
 * to run once the loop started; here it simply runs immediately before
 * the loop since there is nothing else to dispatch first. */
	pgm_ex_message ("scheduling startup.");
	if (!on_startup ()) {
		close (g_quit_pipe[0]);
		close (g_quit_pipe[1]);
		return EXIT_FAILURE;
	}

/* dispatch loop */
	pgm_ex_message ("entering main event loop ... ");

	int64_t next_mark = monotonic_ms () + (10 * 1000);
	while (!g_quit) {
		struct pollfd fds[2];
		fds[0].fd = g_raw_sock;	fds[0].events = POLLIN | POLLPRI; fds[0].revents = 0;
		fds[1].fd = g_quit_pipe[0]; fds[1].events = POLLIN;         fds[1].revents = 0;

		int64_t timeout = next_mark - monotonic_ms ();
		if (timeout < 0) timeout = 0;

		const int ready = poll (fds, 2, (int)timeout);
		if (ready < 0) {
			if (EINTR == errno) continue;
			perror ("pgmdump: poll() failed");
			break;
		}

		if (monotonic_ms () >= next_mark) {
			on_mark ();
			next_mark += (10 * 1000);
		}

		if (fds[1].revents & POLLIN)
			break;		/* quit requested */

		if (fds[0].revents & (POLLIN | POLLPRI))
			on_io_data ();
	}

	pgm_ex_message ("event loop terminated, cleaning up.");

/* cleanup */
	if (g_raw_sock >= 0) {
		pgm_ex_message ("closing socket.");
		close (g_raw_sock);
		g_raw_sock = -1;
	}
	close (g_quit_pipe[0]);
	close (g_quit_pipe[1]);

	pgm_ex_message ("finished.");
	return EXIT_SUCCESS;
}

static void
on_signal (
	PGM_GNUC_UNUSED int signum
	)
{
	static const char msg[] = "on_signal\n";
	ssize_t ignored = write (STDOUT_FILENO, msg, sizeof (msg) - 1);
	(void)ignored;

	g_quit = 1;
	const char one = '1';
	ignored = write (g_quit_pipe[1], &one, sizeof (one));
	(void)ignored;
}

static int
on_startup (void)
{
	int e;

	pgm_ex_message ("startup.");

/* find PGM protocol id */
// TODO: fix valgrind errors
	int ipproto_pgm = IPPROTO_PGM;
	struct protoent *proto = getprotobyname ("pgm");
	if (proto != NULL) {
		if (proto->p_proto != ipproto_pgm) {
			pgm_ex_message ("Setting PGM protocol number to %i from /etc/protocols.", proto
->p_proto);
			ipproto_pgm = proto->p_proto;
		}
	}

/* open socket for snooping */
	pgm_ex_message ("opening raw socket.");
	int sock = socket (PF_INET, SOCK_RAW, ipproto_pgm);
	if (sock < 0) {
		perror("on_startup() failed");
		if (EPERM == errno && 0 != getuid()) {
			pgm_ex_message ("PGM protocol requires this program to run as superuser.");
		}
		return FALSE;
	}

	int _t = 1;
	e = setsockopt (sock, IPPROTO_IP, IP_HDRINCL, (const char*)&_t, sizeof(_t));
	if (e < 0) {
		perror ("on_startup() failed");
		close (sock);
		return FALSE;
	}

/* drop out of setuid 0 */
	if (0 == getuid ()) {
		pgm_ex_message ("dropping superuser privileges.");
		setgroups(0, NULL);
		setuid ((gid_t)65534);
		setgid ((uid_t)65534);
	}

/* buffers */
	int buffer_size = 0;
	socklen_t len = 0;
	e = getsockopt (sock, SOL_SOCKET, SO_RCVBUF, (char*)&buffer_size, &len);
	if (e == 0) {
		pgm_ex_message ("receive buffer set at %i bytes.", buffer_size);
	}
	e = getsockopt (sock, SOL_SOCKET, SO_SNDBUF, (char*)&buffer_size, &len);
	if (e == 0) {
		pgm_ex_message ("send buffer set at %i bytes.", buffer_size);
	}

/* bind */
	struct sockaddr_in addr;
	memset (&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);

	e = bind (sock, (struct sockaddr*)&addr, sizeof(addr));
	if (e < 0) {
		perror ("on_startup() failed");
		close (sock);
		return FALSE;
	}

/* multicast */
	struct ip_mreq mreq;
	memset (&mreq, 0, sizeof(mreq));
	mreq.imr_interface.s_addr = htonl (INADDR_ANY);
	pgm_ex_message ("listening on interface %s.", inet_ntoa (mreq.imr_interface));
	mreq.imr_multiaddr.s_addr = inet_addr (g_network);
	pgm_ex_message ("subscription on multicast address %s.", inet_ntoa (mreq.imr_multiaddr));
	e = setsockopt (sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char*)&mreq, sizeof(mreq));
	if (e < 0) {
		perror ("on_startup() failed");
		close (sock);
		return FALSE;
	}

/* multicast loopback */
/* multicast ttl */

/* add socket to event manager */
	g_raw_sock = sock;
	pgm_ex_message ("socket opened.");

/* periodic timer to indicate some form of life is handled directly in the
 * poll() loop in main(), see "next_mark" there -- this used to be
 * g_timeout_add(10 * 1000, on_mark). */

	pgm_ex_message ("startup complete.");
	return TRUE;
}

static void
on_mark (void)
{
	pgm_ex_message ("-- MARK --");
}

static void
on_io_data (void)
{
	char buffer[4096];

	struct sockaddr_in addr;
	socklen_t addr_len = sizeof(addr);
	int len = recvfrom (g_raw_sock, buffer, sizeof(buffer), MSG_DONTWAIT, (struct sockaddr*)&addr, &addr_len);
	if (len < 0) {
		if (EAGAIN == errno || EWOULDBLOCK == errno)
			return;
		perror ("pgmdump: recvfrom() failed");
		return;
	}

	pgm_ex_message ("%i bytes received from %s.", len, inet_ntoa (addr.sin_addr));

	if (!pgm_print_packet (buffer, (size_t)len)) {
		pgm_ex_message ("invalid packet :(");
	}

	fflush (stdout);
}

/* Dump a best-effort backtrace to stderr and abort.  This used to call
 * on_sigsegv() from openpgm/pgm/backtrace.c, which is only ever compiled
 * into the GLib-dependent "libpgmex" archive; reimplemented locally here
 * to avoid that dependency. */
static PGM_GNUC_NORETURN void
on_sigsegv (
	PGM_GNUC_UNUSED int signum
	)
{
#ifdef HAVE_BACKTRACE
	void* array[64];
	const int size = backtrace (array, PGM_N_ELEMENTS (array));
	fprintf (stderr, "\n======= Backtrace: =========\n");
	backtrace_symbols_fd (array, size, STDERR_FILENO);
	fflush (stderr);
#endif
	abort ();
}

/* eof */
