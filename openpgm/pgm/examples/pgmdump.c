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
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#ifndef _WIN32
#	include <netdb.h>
#	include <arpa/inet.h>
#	include <netinet/in.h>
#	include <sys/socket.h>
#	include <ifaddrs.h>
#	include <grp.h>
#	include <getopt.h>
#else
#	include <windows.h>
#	include "getopt.h"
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
static struct in_addr g_if_addr = { INADDR_ANY };	/* where the IGMP join goes; ANY = kernel picks */
static int g_is_multicast = 1;		/* 0 = unicast address: no group is joined */
static int g_udp_port = 0;		/* 0 = raw PGM (IP proto 113), else UDP-encapsulated on this port */


static pgm_ex_fd_t g_raw_sock = PGM_EX_INVALID_FD;
static pgm_ex_fd_t g_quit_pipe[2] = { PGM_EX_INVALID_FD, PGM_EX_INVALID_FD };
static volatile sig_atomic_t g_quit = 0;


static void on_signal (int);
static PGM_GNUC_NORETURN void on_sigsegv (int);
static int on_startup (void);
static void on_mark (void);

static void on_io_data (void);
static int  parse_network (const char* spec, const char* bin);
static int  on_startup_udp (void);
static void on_io_data_udp (void);

static void usage (const char* bin) PGM_EX_NORETURN;


/* Resolve the local hostname to its first IPv4 address, the same way the
 * library does for an empty interface entity (pgm_getnodeaddr():
 * gethostname() then getaddrinfo(), ordered by RFC 3484 / gai.conf). */
static int
resolve_hostname (
	struct in_addr*	addr,
	const char*	bin
	)
{
	char hostname[NI_MAXHOST];
	if (0 != gethostname (hostname, sizeof (hostname))) {
		fprintf (stderr, "%s: cannot get hostname: %s\n", bin, strerror (errno));
		return FALSE;
	}
	hostname[sizeof (hostname) - 1] = '\0';
	struct addrinfo hints, *result;
	memset (&hints, 0, sizeof (hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	if (0 != getaddrinfo (hostname, NULL, &hints, &result)) {
		fprintf (stderr, "%s: cannot resolve hostname \"%s\"\n", bin, hostname);
		return FALSE;
	}
	int found = FALSE;
	for (struct addrinfo* ai = result; ai != NULL; ai = ai->ai_next) {
		if (AF_INET != ai->ai_family || NULL == ai->ai_addr)
			continue;
		*addr = ((const struct sockaddr_in*)ai->ai_addr)->sin_addr;
		found = TRUE;
		break;
	}
	freeaddrinfo (result);
	if (!found) {
		fprintf (stderr, "%s: hostname \"%s\" has no IPv4 address\n", bin, hostname);
		return FALSE;
	}
	return TRUE;
}

/* Split a network spec of GROUP, "DEVICE;GROUP", "IFADDR;GROUP" or
 * ";GROUP".  The device or address is where the IGMP membership report
 * goes; the group is what is subscribed.  A device name is resolved to
 * its first IPv4 address, which is what IP_ADD_MEMBERSHIP takes.  An
 * empty interface (";GROUP") means the local hostname is resolved and
 * that address used, as in the other examples.  Returns FALSE on a bad
 * spec, an interface with no IPv4 address, or an unresolvable hostname. */
static int
parse_network (
	const char*	spec,
	const char*	bin
	)
{
	g_network = spec;
	g_if_addr.s_addr = htonl (INADDR_ANY);
	const char* sep = strchr (spec, ';');
	if (sep != NULL) {
		size_t iface_len = (size_t)(sep - spec);
		g_network = sep + 1;
		if ('\0' == *g_network) {
			fprintf (stderr, "%s: network spec \"%s\" is missing the group\n", bin, spec);
			return FALSE;
		}
		if (0 == iface_len)
			return resolve_hostname (&g_if_addr, bin);	/* ";GROUP": the hostname's address */
		char name[256];
		if (iface_len >= sizeof(name)) {
			fprintf (stderr, "%s: interface name too long in \"%s\"\n", bin, spec);
			return FALSE;
		}
		memcpy (name, spec, iface_len);
		name[iface_len] = '\0';

		if (inet_pton (AF_INET, name, &g_if_addr) == 1)
			goto check_group;		/* an address: use it as is */

#ifdef _WIN32
		/* no getifaddrs() before Vista IP Helper API: an address is required */
		fprintf (stderr, "%s: use the interface address, not the name \"%s\": \"IFADDR;%s\"\n", bin, name, g_network);
		return FALSE;
#else
		struct ifaddrs* ifap;
		if (0 != getifaddrs (&ifap)) {
			fprintf (stderr, "%s: cannot enumerate interfaces: %s\n", bin, strerror (errno));
			return FALSE;
		}
		int found = FALSE;
		for (struct ifaddrs* ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
			if (NULL == ifa->ifa_addr || AF_INET != ifa->ifa_addr->sa_family)
				continue;
			if (0 != strcmp (ifa->ifa_name, name))
				continue;
			g_if_addr = ((const struct sockaddr_in*)ifa->ifa_addr)->sin_addr;
			found = TRUE;
			break;
		}
		freeifaddrs (ifap);
		if (!found) {
			fprintf (stderr, "%s: interface \"%s\" has no IPv4 address\n", bin, name);
			return FALSE;
		}
#endif
	}

check_group:
	{
		struct in_addr group;
		if (inet_pton (AF_INET, g_network, &group) != 1) {
			fprintf (stderr, "%s: invalid address \"%s\"\n", bin, g_network);
			return FALSE;
		}
		g_is_multicast = IN_MULTICAST (ntohl (group.s_addr)) ? 1 : 0;
		if (!g_is_multicast) {
			/* a unicast address names the interface, as in pgmping and the
			 * library: the group falls back to the default 239.192.0.1 */
			if (INADDR_ANY == ntohl (g_if_addr.s_addr))
				g_if_addr = group;
			g_network = "239.192.0.1";
			g_is_multicast = 1;
		}
	}
	return TRUE;
}

/* Print command line usage. *//* Print command line usage. */
static void
usage (
	const char*	bin
	)
{
	fprintf (stderr, "Usage: %s [options]\n", bin);
	fprintf (stderr, "  -n, --network SPEC    : Group to snoop, default 239.192.0.1; a lone unicast ADDRESS is the interface.  SPEC is GROUP,\n");
	fprintf (stderr, "                           \"DEVICE;GROUP\" / \"IFADDR;GROUP\" for the IGMP join on that\n");
	fprintf (stderr, "                           interface, or \";GROUP\" to use the local hostname's address\n");
	fprintf (stderr, "  -p, --port PORT       : PGM encapsulated in UDP on this port (no root needed)\n");
	fprintf (stderr, "  -h, --help            : this text\n");
	exit (EXIT_SUCCESS);
}

int
main (
	int	argc,
	char	*argv[]
	)
{
	setlocale (LC_ALL, "");

/* command line: with -p we listen on a plain UDP socket for PGM in UDP
 * encapsulation, which needs no privileges; without it we open a raw
 * socket for PGM as an IP protocol (113), which needs root or
 * CAP_NET_RAW. */
	{
		static struct option long_options[] = {
			{ "network", required_argument, NULL, 'n' },
			{ "port",    required_argument, NULL, 'p' },
			{ "help",    no_argument,       NULL, 'h' },
			{ NULL, 0, NULL, 0 }
		};
		int c;
		while ((c = getopt_long (argc, argv, "n:p:h", long_options, NULL)) != -1) {
			switch (c) {
			case 'n': g_network = optarg; break;
			case 'p': g_udp_port = atoi (optarg); break;
			case 'h':
			case '?': usage (argv[0]);
			}
		}
		if (optind < argc) {
			fprintf (stderr, "%s: extra argument \"%s\"\n", argv[0], argv[optind]);
			usage (argv[0]);
		}
		if (g_udp_port < 0 || g_udp_port > 65535) {
			fprintf (stderr, "%s: invalid port %d\n", argv[0], g_udp_port);
			exit (EXIT_FAILURE);
		}
		if (!parse_network (g_network, argv[0]))
			exit (EXIT_FAILURE);
	}

	pgm_ex_message ("pgmdump");

/* pgm_init() is what installs the library's CPU-dispatched checksum
 * routine; pgm_print_packet() -> pgm_inet_checksum() calls through that
 * pointer, so without this the first packet dereferences NULL.  On
 * Windows it also performs WSAStartup(). */
	{
		pgm_error_t* pgm_err = NULL;
		if (!pgm_init (&pgm_err)) {
			pgm_ex_error ("Unable to start PGM engine: %s", pgm_err->message);
		}
	}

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
	if (0 != pgm_ex_pipe (g_quit_pipe)) {
		perror ("pgmdump: pipe() failed");
		return EXIT_FAILURE;
	}

/* delayed startup: the original scheduled this via g_timeout_add(0, ...)
 * to run once the loop started; here it simply runs immediately before
 * the loop since there is nothing else to dispatch first. */
	pgm_ex_message ("scheduling startup.");
	if (g_udp_port ? !on_startup_udp () : !on_startup ()) {
		pgm_ex_close (g_quit_pipe[0]);
		pgm_ex_close (g_quit_pipe[1]);
		return EXIT_FAILURE;
	}

/* dispatch loop */
	pgm_ex_message ("entering main event loop ... ");

	int64_t next_mark = pgm_ex_monotonic_ms () + (10 * 1000);
	while (!g_quit) {
		struct pollfd fds[2];
		fds[0].fd = g_raw_sock;	fds[0].events = POLLIN | POLLPRI; fds[0].revents = 0;
		fds[1].fd = g_quit_pipe[0]; fds[1].events = POLLIN;         fds[1].revents = 0;

		int64_t timeout = next_mark - pgm_ex_monotonic_ms ();
		if (timeout < 0) timeout = 0;

		const int ready = poll (fds, 2, (int)timeout);
		if (ready < 0) {
			if (EINTR == errno) continue;
			perror ("pgmdump: poll() failed");
			break;
		}

		if (pgm_ex_monotonic_ms () >= next_mark) {
			on_mark ();
			next_mark += (10 * 1000);
		}

		if (fds[1].revents & POLLIN)
			break;		/* quit requested */

		if (fds[0].revents & (POLLIN | POLLPRI)) {
			if (g_udp_port)
				on_io_data_udp ();
			else
				on_io_data ();
		}
	}

	pgm_ex_message ("event loop terminated, cleaning up.");

/* cleanup */
	if (g_raw_sock != PGM_EX_INVALID_FD) {
		pgm_ex_message ("closing socket.");
		pgm_ex_close (g_raw_sock);
		g_raw_sock = PGM_EX_INVALID_FD;
	}
	pgm_ex_close (g_quit_pipe[0]);
	pgm_ex_close (g_quit_pipe[1]);

	pgm_shutdown ();
	pgm_ex_message ("finished.");
	return EXIT_SUCCESS;
}

static void
on_signal (
	PGM_GNUC_UNUSED int signum
	)
{
	static const char msg[] = "on_signal\n";
	ssize_t ignored = pgm_ex_write_stdout (msg, sizeof (msg) - 1);
	(void)ignored;

	g_quit = 1;
	const char one = '1';
	ignored = pgm_ex_write (g_quit_pipe[1], &one, sizeof (one));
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
	pgm_ex_fd_t sock = socket (PF_INET, SOCK_RAW, ipproto_pgm);
	if (sock == PGM_EX_INVALID_FD) {
		perror("on_startup() failed");
#ifndef _WIN32
		if (EPERM == errno && 0 != getuid()) {
#else
		if (WSAEACCES == WSAGetLastError ()) {
#endif
			pgm_ex_message ("PGM protocol requires this program to run as superuser.");
		}
		return FALSE;
	}

	int _t = 1;
	e = setsockopt (sock, IPPROTO_IP, IP_HDRINCL, (const char*)&_t, sizeof(_t));
	if (e < 0) {
		perror ("on_startup() failed");
		pgm_ex_close (sock);
		return FALSE;
	}

#ifdef _WIN32
/* recvfrom() below uses MSG_DONTWAIT, which does not exist on Windows */
	u_long nonblocking = 1;
	ioctlsocket (sock, FIONBIO, &nonblocking);
#else
/* drop out of setuid 0 */
	if (0 == getuid ()) {
		pgm_ex_message ("dropping superuser privileges.");
		setgroups(0, NULL);
		setuid ((gid_t)65534);
		setgid ((uid_t)65534);
	}
#endif

/* buffers */
	int buffer_size = 0;
	socklen_t len = sizeof(buffer_size);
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
		pgm_ex_close (sock);
		return FALSE;
	}

/* multicast */
	struct ip_mreq mreq;
	memset (&mreq, 0, sizeof(mreq));
	mreq.imr_interface = g_if_addr;
	pgm_ex_message ("listening on interface %s.", inet_ntoa (mreq.imr_interface));
	mreq.imr_multiaddr.s_addr = inet_addr (g_network);
	if (!g_is_multicast) {
		pgm_ex_message ("%s is a unicast address, no group joined.", g_network);
		e = 0;
	} else {
		pgm_ex_message ("subscription on multicast address %s.", inet_ntoa (mreq.imr_multiaddr));
		e = setsockopt (sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char*)&mreq, sizeof(mreq));
	}
	if (e < 0) {
		perror ("on_startup() failed");
		pgm_ex_close (sock);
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

/* Listen for PGM encapsulated in UDP (RFC 3208 appendix / I-D "PGM UDP
 * encapsulation"): the UDP payload is the PGM packet with no extra
 * header.  A plain datagram socket, so this needs no privileges and sees
 * exactly what pgmping/pgmrecv/raims send with -p. */
static int
on_startup_udp (void)
{
	pgm_ex_message ("startup.");

	struct in_addr group;
	if (inet_pton (AF_INET, g_network, &group) != 1) {
		fprintf (stderr, "pgmdump: invalid multicast address \"%s\"\n", g_network);
		return FALSE;
	}

/* open socket for snooping */
	pgm_ex_message ("opening UDP socket on port %i.", g_udp_port);
	pgm_ex_fd_t sock = socket (PF_INET, SOCK_DGRAM, 0);
	if (sock == PGM_EX_INVALID_FD) {
		perror ("on_startup_udp() failed");
		return FALSE;
	}

#ifdef _WIN32
/* recvfrom() below uses MSG_DONTWAIT, which does not exist on Windows */
	u_long nonblocking = 1;
	ioctlsocket (sock, FIONBIO, &nonblocking);
#else
/* drop out of setuid 0 */
	if (0 == getuid ()) {
		pgm_ex_message ("dropping superuser privileges.");
		setgroups(0, NULL);
		setuid ((gid_t)65534);
		setgid ((uid_t)65534);
	}
#endif

/* socket sharing, the same as the PGM library's own UDP sockets: the
 * dump must not stop real senders and receivers from binding the same
 * port.  On Linux SO_REUSEADDR alone does not allow that for UDP, so
 * SO_REUSEPORT is needed; it also lets several dumps run at once. */
	{
		const int reuse = 1;
#ifdef SO_REUSEPORT
		(void) setsockopt (sock, SOL_SOCKET, SO_REUSEPORT, (const char*)&reuse, sizeof(reuse));
#endif
		(void) setsockopt (sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse));
#ifdef DISABLE_IP_MULTICAST_ALL
		/* only deliver datagrams for groups this socket joined */
		const int ip_mcast_all = 0;
		(void) setsockopt (sock, IPPROTO_IP, IP_MULTICAST_ALL, (const char*)&ip_mcast_all, sizeof(ip_mcast_all));
#endif
	}

/* bind: all interfaces, the encapsulation port */
	struct sockaddr_in addr;
	memset (&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl (INADDR_ANY);
	addr.sin_port = htons ((uint16_t)g_udp_port);

	int e = bind (sock, (struct sockaddr*)&addr, sizeof(addr));
	if (e < 0) {
		perror ("on_startup_udp() failed");
		pgm_ex_close (sock);
		return FALSE;
	}

/* multicast */
	struct ip_mreq mreq;
	memset (&mreq, 0, sizeof(mreq));
	mreq.imr_interface = g_if_addr;
	mreq.imr_multiaddr = group;
	pgm_ex_message ("listening on interface %s.", inet_ntoa (mreq.imr_interface));
	if (!g_is_multicast) {
		pgm_ex_message ("%s is a unicast address, no group joined.", g_network);
		e = 0;
	} else {
		pgm_ex_message ("subscription on multicast address %s.", inet_ntoa (mreq.imr_multiaddr));
		e = setsockopt (sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, (const char*)&mreq, sizeof(mreq));
	}
	if (e < 0) {
		perror ("on_startup_udp() failed");
		pgm_ex_close (sock);
		return FALSE;
	}

/* add socket to event manager */
	g_raw_sock = sock;
	pgm_ex_message ("socket opened.");
	pgm_ex_message ("startup complete.");
	return TRUE;
}

#define PGMDUMP_IPHDR	20	/* sizeof(struct pgm_ip) without including impl/ip.h */

/* Read one encapsulated datagram and print it.  pgm_print_packet()
 * expects an IPv4 header followed by the PGM packet, and reads tos, ttl,
 * id, flags, addresses and the header checksum from it.  A UDP datagram
 * has none of that, so a minimal one is put in front of the payload with
 * a valid checksum, so the decoder reports real values instead of
 * "bad cksum!". */
static void
on_io_data_udp (void)
{
	/* 20-byte synthesised IP header + one encapsulated PGM packet */
	unsigned char buffer[PGMDUMP_IPHDR + 65536];
	unsigned char* payload = buffer + PGMDUMP_IPHDR;

	struct sockaddr_in addr;
	struct in_addr dst;
	int len;

#if !defined(_WIN32) && defined(IP_PKTINFO)
	/* ask the kernel which group the datagram was sent to, so a dump
	 * joined to several groups reports the right destination */
	struct iovec iov = { (char*)payload, 65536 };
	struct in_pktinfo pktinfo;
	struct msghdr msg;
	char cmsg[CMSG_SPACE (sizeof (pktinfo))];
	memset (&msg, 0, sizeof(msg));
	msg.msg_name = &addr; msg.msg_namelen = sizeof(addr);
	msg.msg_iov = &iov; msg.msg_iovlen = 1;
	msg.msg_control = cmsg; msg.msg_controllen = sizeof(cmsg);
	len = (int)recvmsg (g_raw_sock, &msg, PGM_EX_MSG_DONTWAIT);
	if (len < 0) {
		if (pgm_ex_would_block ())
			return;
		perror ("pgmdump: recvmsg() failed");
		return;
	}
	dst.s_addr = inet_addr (g_network);
	for (struct cmsghdr* c = CMSG_FIRSTHDR (&msg); c != NULL; c = CMSG_NXTHDR (&msg, c)) {
		if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
			memcpy (&pktinfo, CMSG_DATA (c), sizeof (pktinfo));
			dst = pktinfo.ipi_addr;
			break;
		}
	}
#else
	/* no ancillary data API (Windows has no recvmsg): destination is the -n group */
	socklen_t addr_len = sizeof(addr);
	len = (int)recvfrom (g_raw_sock, (char*)payload, 65536, PGM_EX_MSG_DONTWAIT, (struct sockaddr*)&addr, &addr_len);
	if (len < 0) {
		if (pgm_ex_would_block ())
			return;
		perror ("pgmdump: recvfrom() failed");
		return;
	}
	dst.s_addr = inet_addr (g_network);
#endif

	/* the fields by offset, so this does not depend on a packed struct */
	memset (buffer, 0, PGMDUMP_IPHDR);
	buffer[0] = 0x45;						/* version 4, header length 5 */
	buffer[1] = 0;							/* tos */
	buffer[2] = (unsigned char)((len + PGMDUMP_IPHDR) >> 8);	/* total length */
	buffer[3] = (unsigned char)(len + PGMDUMP_IPHDR);
	buffer[8] = 1;							/* ttl */
	buffer[9] = IPPROTO_PGM;				/* protocol */
	memcpy (buffer + 12, &addr.sin_addr, 4);		/* src */
	memcpy (buffer + 16, &dst, 4);				/* dst */
	/* the decoder verifies the checksum over the whole packet (header +
	 * payload), so that is what is checksummed; pgm_inet_checksum()
	 * returns network order, which is what goes on the wire. */
	const uint16_t sum = pgm_inet_checksum (buffer, (uint16_t)(len + PGMDUMP_IPHDR), 0);
	memcpy (buffer + 10, &sum, 2);

	if (!pgm_print_packet (buffer, (size_t)(len + PGMDUMP_IPHDR))) {
		pgm_ex_message ("invalid packet :( (%i byte payload from %s)", len, inet_ntoa (addr.sin_addr));
	}

	fflush (stdout);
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
	int len = recvfrom (g_raw_sock, buffer, sizeof(buffer), PGM_EX_MSG_DONTWAIT, (struct sockaddr*)&addr, &addr_len);
	if (len < 0) {
		if (pgm_ex_would_block ())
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
