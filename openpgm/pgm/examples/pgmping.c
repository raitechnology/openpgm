/* vim:ts=8:sts=8:sw=4:noai:noexpandtab
 *
 * PGM reliable-multicast ping/pong round-trip latency tool.
 *
 * Run one instance with --pong on each responder, and one instance with
 * --ping on the initiator, both on the same --network. The ping side
 * sends a small timestamped request over PGM; every pong instance that
 * has it joined replies; ping prints round-trip time per reply, like a
 * classic ping(8) but over reliable multicast instead of ICMP unicast.
 *
 * No GLib dependency (see pgm_compat.h).
 *
 * Socket model (matches raims/src/pgm_sock.cpp, the proven reference in
 * this tree, not the simpler blocksyncrecv.c/pgmsend.c examples):
 *   - ONE pgm_sock_t does both send and recv -- neither PGM_SEND_ONLY nor
 *     PGM_RECV_ONLY/PGM_PASSIVE is set. An earlier version of this file
 *     wrongly split send/recv across two sockets and additionally left
 *     the socket in (default) rate-controlled blocking mode, which made
 *     the very first pgm_send() block forever.
 *   - PGM_UNCONTROLLED_ODATA/PGM_UNCONTROLLED_RDATA are set so original
 *     and repair data sends aren't paced against a rate limit this tool
 *     never configures.
 *   - PGM_NOBLOCK is set (true -- actually non-blocking), with
 *     PGM_IO_STATUS_WOULD_BLOCK/RATE_LIMITED/CONGESTION/TIMER_PENDING
 *     handled by waiting on PGM_TIME_REMAIN and/or the pollable fd from
 *     pgm_poll_info() before retrying, instead of assuming pgm_send()/
 *     pgm_recvfrom() block synchronously.
 *   - pgm_poll_info() gives the fd to multiplex on (this tool only reads
 *     fds[0] of what it returns, same as PgmSock::start_pgm() does --
 *     the library's own internal timers/status codes drive what to do
 *     next, not which exact fd among several woke the poll).
 */

#include <errno.h>
#include <locale.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#	include <netdb.h>
#	include <unistd.h>
#	include <arpa/inet.h>
#	include <netinet/in.h>
#	include <sys/socket.h>
#	include <sys/time.h>
#	include <getopt.h>
#else
#	include "getopt.h"
#endif
#include <pgm_st/pgm.h>
#include "pgm_compat.h"


/* ---- wire payload: fixed-size, serialized with memcpy (not a raw struct
 * send) to dodge any padding/ABI surprises between builds ---- */

#define PGMPING_KIND_REQUEST	'Q'
#define PGMPING_KIND_REPLY	'R'
#define PGMPING_MSG_LEN		(1 + sizeof(uint32_t) + sizeof(int64_t) + sizeof(int64_t))

static void
pack_msg (
	unsigned char*	buf,
	char		kind,
	uint32_t	seq,
	int64_t		sec,
	int64_t		nsec
	)
{
	size_t o = 0;
	buf[o] = (unsigned char)kind; o += 1;
	memcpy (&buf[o], &seq,  sizeof(seq));  o += sizeof(seq);
	memcpy (&buf[o], &sec,  sizeof(sec));  o += sizeof(sec);
	memcpy (&buf[o], &nsec, sizeof(nsec));
}

static void
unpack_msg (
	const unsigned char*	buf,
	char*			kind,
	uint32_t*		seq,
	int64_t*		sec,
	int64_t*		nsec
	)
{
	size_t o = 0;
	*kind = (char)buf[o]; o += 1;
	memcpy (seq,  &buf[o], sizeof(*seq));  o += sizeof(*seq);
	memcpy (sec,  &buf[o], sizeof(*sec));  o += sizeof(*sec);
	memcpy (nsec, &buf[o], sizeof(*nsec));
}


/* globals, matching the style of the other examples */

static int		g_port = 0;
static const char*	g_network = "";
static int		g_multicast_loop = TRUE;
static int		g_udp_encap_port = 0;

static int		g_max_tpdu = 1500;
static int		g_sqns = 100;

static int		g_is_ping = -1;		/* -1 unset, 0 pong, 1 ping */
static int64_t		g_interval_ns = 1000000000LL;	/* -i takes fractional ms */
static long		g_count = -1;		/* -1 = infinite */
static int		g_timeout_ms = 2000;	/* ping: max wait per reply */
static int		g_verbose = 0;		/* pong: log every request (slow on a Windows console) */
static uint32_t		g_cur_seq = 0;		/* ping: seq of the request in flight */
static int64_t		g_cur_t0_ns = 0;	/* ping: send time of that request */
static int		g_cur_answered = 1;	/* ping: 1 once its reply has been counted */
static long		g_gap_replies = 0;	/* replies read during the sleep gap */
static long		g_gap_credited = 0;	/* replies the sleep gap picked up and counted */
static long		g_total_recv = 0;	/* every reply counted, whichever loop saw it */
static int64_t		g_win_start_ns = 0;	/* ping: current 1 s summary window */
static long		g_win_sent = 0, g_win_recv = 0;
static double		g_win_sum_ms = 0, g_win_min_ms = 0, g_win_max_ms = 0;

static pgm_sock_t*	g_sock = NULL;
static pgm_ex_fd_t		g_quit_pipe[2] = { PGM_EX_INVALID_FD, PGM_EX_INVALID_FD };
static volatile sig_atomic_t g_quit = 0;
static int		g_trace = 0;		/* PGMPING_TRACE=1: log recv/wait steps to stderr */

static void on_signal (int);
static int  create_socket (void);
static void close_socket (void);
static int  wait_io_ready (int);
static int  sleep_interval (int64_t);
static void win_flush (void);
static void count_reply (double);
static void win_tick (void);
static int  do_send (const void*, size_t);
static int  try_recv (int, char*, uint32_t*, int64_t*, int64_t*, struct pgm_sockaddr_t*);
static int  run_ping (void);
static int  run_pong (void);

__attribute__((noreturn)) static
void
usage (
	const char*	bin
	)
{
	fprintf (stderr, "Usage: %s --ping|--pong [options]\n", bin);
	fprintf (stderr, "  -n, --network NETWORK    : Multicast group or unicast IP address\n");
	fprintf (stderr, "  -s, --service PORT       : IP port\n");
	fprintf (stderr, "  -p, --port PORT          : Encapsulate PGM in UDP on IP port\n");
	fprintf (stderr, "  -l, --enable-loop        : Enable multicast loopback and address sharing (default)\n      --no-loop            : Disable multicast loopback\n");
	fprintf (stderr, "      --ping               : Act as the ping initiator\n");
	fprintf (stderr, "      --pong               : Act as the pong responder\n");
	fprintf (stderr, "  -c, --count N            : Stop after N pings (ping only; default infinite)\n");
	fprintf (stderr, "  -i, --interval MS        : Milliseconds between pings, fractions allowed (default 1000; under 1 spins a core)\n");
	fprintf (stderr, "  -W, --timeout MS         : Milliseconds to wait for a reply (default 2000)\n");
	fprintf (stderr, "  -v, --verbose            : Pong: log every request (a console write can stall the pong and lose pings)\n");
	exit (EXIT_SUCCESS);
}

static int64_t
monotonic_ns (void)
{
	struct timespec ts;
	clock_gettime (CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int
main (
	int	argc,
	char*	argv[]
	)
{
	pgm_error_t* pgm_err = NULL;

	setlocale (LC_ALL, "");

/* a redirected or piped stdout is full-buffered and holds every line until
 * exit.  _IOLBF is not enough: the Windows C runtime treats it as full
 * buffering, so use _IONBF (output is a few short lines per second) */
	setvbuf (stdout, NULL, _IONBF, 0);
	{
		const char* t = getenv ("PGMPING_TRACE");
		g_trace = (t && *t && 0 != strcmp (t, "0"));	/* unset, empty or "0" = off */
	}

	if (!pgm_init (&pgm_err)) {
		pgm_ex_error ("Unable to start PGM engine: %s", pgm_err->message);
	}

	const char* binary_name = strrchr (argv[0], PGM_EX_PATH_SEP);

	enum { OPT_PING = 1000, OPT_PONG, OPT_NO_LOOP };
	static struct option long_options[] = {
		{ "network",     required_argument, NULL, 'n' },
		{ "service",     required_argument, NULL, 's' },
		{ "port",        required_argument, NULL, 'p' },
		{ "enable-loop", no_argument,       NULL, 'l' },
		{ "no-loop",       no_argument,       NULL, OPT_NO_LOOP },
		{ "ping",        no_argument,       NULL, OPT_PING },
		{ "pong",        no_argument,       NULL, OPT_PONG },
		{ "count",       required_argument, NULL, 'c' },
		{ "interval",    required_argument, NULL, 'i' },
		{ "timeout",     required_argument, NULL, 'W' },
		{ "verbose",     no_argument,       NULL, 'v' },
		{ "help",        no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};

	int c;
	while ((c = getopt_long (argc, argv, "n:s:p:lc:i:W:vh", long_options, NULL)) != -1)
	{
		switch (c) {
		case 'n':	g_network = optarg; break;
		case 's':	g_port = atoi (optarg); break;
		case 'p':	g_udp_encap_port = atoi (optarg); break;
		case 'l':	g_multicast_loop = TRUE; break;
	case OPT_NO_LOOP:	g_multicast_loop = FALSE; break;
		case OPT_PING:	g_is_ping = 1; break;
		case OPT_PONG:	g_is_ping = 0; break;
		case 'c':	g_count = atol (optarg); break;
		case 'i':	g_interval_ns = (int64_t)(atof (optarg) * 1e6); if (g_interval_ns < 0) g_interval_ns = 0; break;
		case 'W':	g_timeout_ms = atoi (optarg); break;
		case 'v':	g_verbose = 1; break;

		case 'h':
		case '?': usage (binary_name);
		}
	}

	if (-1 == g_is_ping) {
		pgm_ex_warning ("Must specify exactly one of --ping or --pong.");
		usage (binary_name);
	}
	if (!g_network[0]) {
		pgm_ex_warning ("Must specify --network.");
		usage (binary_name);
	}

/* setup signal handlers: a self-pipe so a signal can wake poll() safely,
 * same pattern as pgmdump.c/pgmrecv.c */
#ifdef SIGHUP
	signal (SIGHUP, SIG_IGN);
#endif
#ifdef SIGPIPE
	signal (SIGPIPE, SIG_IGN);
#endif
	if (pgm_ex_pipe (g_quit_pipe) < 0) {
		pgm_ex_error ("pipe() failed: %s", strerror (errno));
	}
	signal (SIGINT,  on_signal);
	signal (SIGTERM, on_signal);

	if (!create_socket ()) {
		close_socket ();
		pgm_ex_close (g_quit_pipe[0]);
		pgm_ex_close (g_quit_pipe[1]);
		pgm_shutdown ();
		return EXIT_FAILURE;
	}

/* socket now exists; safe to drop CAP_NET_RAW for the rest of the
 * process lifetime (no-op when using UDP encapsulation) */
	pgm_drop_superuser ();

	const int ok = g_is_ping ? run_ping () : run_pong ();

	close_socket ();
	pgm_ex_close (g_quit_pipe[0]);
	pgm_ex_close (g_quit_pipe[1]);
	pgm_shutdown ();
	return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

static
void
on_signal (
	int	signum
	)
{
	(void)signum;
	g_quit = 1;
	const char one = 1;
	ssize_t ignored = pgm_ex_write (g_quit_pipe[1], &one, sizeof (one));
	(void)ignored;
}

static
int
create_socket (void)
{
	struct pgm_addrinfo_t*	res = NULL;
	pgm_error_t*		pgm_err = NULL;
	sa_family_t		sa_family = AF_UNSPEC;
	pgm_sock_t*		sock = NULL;

	if (!pgm_getaddrinfo (g_network, NULL, &res, &pgm_err)) {
		pgm_ex_warning ("parsing network parameter: %s", pgm_err->message);
		goto err_abort;
	}

	sa_family = res->ai_send_addrs[0].gsr_group.ss_family;

	if (g_udp_encap_port) {
		if (!pgm_socket (&sock, sa_family, SOCK_SEQPACKET, IPPROTO_UDP, &pgm_err)) {
			pgm_ex_warning ("socket: %s", pgm_err->message);
			goto err_abort;
		}
		pgm_setsockopt (sock, IPPROTO_PGM, PGM_UDP_ENCAP_UCAST_PORT, &g_udp_encap_port, sizeof(g_udp_encap_port));
		pgm_setsockopt (sock, IPPROTO_PGM, PGM_UDP_ENCAP_MCAST_PORT, &g_udp_encap_port, sizeof(g_udp_encap_port));
	} else {
		if (!pgm_socket (&sock, sa_family, SOCK_SEQPACKET, IPPROTO_PGM, &pgm_err)) {
			pgm_ex_warning ("socket: %s", pgm_err->message);
			goto err_abort;
		}
	}

/* Use RFC 2113 tagging for PGM Router Assist */
	const int no_router_assist = 0;
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_IP_ROUTER_ALERT, &no_router_assist, sizeof(no_router_assist));

/* single bidirectional socket: no PGM_SEND_ONLY/PGM_RECV_ONLY/PGM_PASSIVE.
 * PGM_UNCONTROLLED_ODATA/RDATA matter here: without them, odata/rdata
 * sends are paced against a rate limit this tool never configures, and
 * the very first pgm_send() would simply never return. */
	const int	uncontrolled = 1,
/* ambient_spm matters more here than in a bulk-transfer tool: a peer
 * first discovered via raw ODATA (not SPM) gets its receive window
 * created with no trail/lead reference at all -- only pgm_on_spm()'s
 * pgm_rxw_update(lead, trail, ...) anchors it properly (the actual
 * "late join" mechanism: a late-joining receiver starts tracking from
 * wherever the source currently is, not from sequence zero). With the
 * usual bulk-transfer default of pgm_secs(30), a short ping/pong run
 * never sees an SPM at all, so the window is left anchored on nothing
 * and legitimate later packets look like gaps needing repair. */
			ambient_spm = pgm_msecs (100),
			peer_expiry = pgm_secs (300),
			spmr_expiry = pgm_msecs (250),
			nak_bo_ivl = pgm_msecs (50),
			nak_rpt_ivl = pgm_secs (2),
			nak_rdata_ivl = pgm_secs (2),
			nak_data_retries = 50,
			nak_ncf_retries = 50,
			heartbeat_spm[] = { pgm_msecs (100),
					    pgm_msecs (100),
					    pgm_msecs (100),
					    pgm_msecs (100),
					    pgm_msecs (1300),
					    pgm_secs  (7),
					    pgm_secs  (16),
					    pgm_secs  (25),
					    pgm_secs  (30) };
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_UNCONTROLLED_ODATA, &uncontrolled, sizeof(uncontrolled));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_UNCONTROLLED_RDATA, &uncontrolled, sizeof(uncontrolled));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_MTU, &g_max_tpdu, sizeof(g_max_tpdu));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_TXW_SQNS, &g_sqns, sizeof(g_sqns));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_RXW_SQNS, &g_sqns, sizeof(g_sqns));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_AMBIENT_SPM, &ambient_spm, sizeof(ambient_spm));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_HEARTBEAT_SPM, &heartbeat_spm, sizeof(heartbeat_spm));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_PEER_EXPIRY, &peer_expiry, sizeof(peer_expiry));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_SPMR_EXPIRY, &spmr_expiry, sizeof(spmr_expiry));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_NAK_BO_IVL, &nak_bo_ivl, sizeof(nak_bo_ivl));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_NAK_RPT_IVL, &nak_rpt_ivl, sizeof(nak_rpt_ivl));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_NAK_RDATA_IVL, &nak_rdata_ivl, sizeof(nak_rdata_ivl));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_NAK_DATA_RETRIES, &nak_data_retries, sizeof(nak_data_retries));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_NAK_NCF_RETRIES, &nak_ncf_retries, sizeof(nak_ncf_retries));

/* create global session identifier */
	struct pgm_sockaddr_t addr;
	memset (&addr, 0, sizeof(addr));
	addr.sa_port = g_port ? g_port : DEFAULT_DATA_DESTINATION_PORT;
	addr.sa_addr.sport = DEFAULT_DATA_SOURCE_PORT;
	if (!pgm_gsi_create_from_hostname (&addr.sa_addr.gsi, &pgm_err)) {
		pgm_ex_warning ("creating GSI: %s", pgm_err->message);
		goto err_abort;
	}

/* assign socket to specified address */
	struct pgm_interface_req_t if_req;
	memset (&if_req, 0, sizeof(if_req));
	if_req.ir_interface = res->ai_recv_addrs[0].gsr_interface;
	memcpy (&if_req.ir_address, &res->ai_send_addrs[0].gsr_addr, sizeof(struct sockaddr_storage));
	if (!pgm_bind3 (sock,
			&addr, sizeof(addr),
			&if_req, sizeof(if_req),	/* tx interface */
			&if_req, sizeof(if_req),	/* rx interface */
			&pgm_err))
	{
		pgm_ex_warning ("binding PGM socket: %s", pgm_err->message);
		goto err_abort;
	}

/* join IP multicast groups */
	for (unsigned i = 0; i < res->ai_recv_addrs_len; i++)
		pgm_setsockopt (sock, IPPROTO_PGM, PGM_JOIN_GROUP, &res->ai_recv_addrs[i], sizeof(struct pgm_group_source_req));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_SEND_GROUP, &res->ai_send_addrs[0], sizeof(struct pgm_group_source_req));
	pgm_freeaddrinfo (res);
	res = NULL;

/* set IP parameters -- PGM_NOBLOCK=1 here means actually non-blocking
 * (confirmed against raims/src/pgm_sock.cpp), not "blocking=0" the way
 * the simpler recv-only/send-only examples use that same variable name */
	const int nonblocking = 1,
		  multicast_loop = g_multicast_loop ? 1 : 0,
		  multicast_hops = 16,
		  dscp = 0x2e << 2;		/* Expedited Forwarding PHB for network elements, no ECN. */

	pgm_setsockopt (sock, IPPROTO_PGM, PGM_MULTICAST_LOOP, &multicast_loop, sizeof(multicast_loop));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_MULTICAST_HOPS, &multicast_hops, sizeof(multicast_hops));
	if (AF_INET6 != sa_family)
		pgm_setsockopt (sock, IPPROTO_PGM, PGM_TOS, &dscp, sizeof(dscp));
	pgm_setsockopt (sock, IPPROTO_PGM, PGM_NOBLOCK, &nonblocking, sizeof(nonblocking));

	if (!pgm_connect (sock, &pgm_err)) {
		pgm_ex_warning ("connecting PGM socket: %s", pgm_err->message);
		goto err_abort;
	}

	g_sock = sock;
	return TRUE;

err_abort:
	if (NULL != sock) {
		pgm_close (sock, FALSE);
	}
	if (NULL != res) {
		pgm_freeaddrinfo (res);
	}
	if (NULL != pgm_err) {
		pgm_error_free (pgm_err);
	}
	return FALSE;
}

static
void
close_socket (void)
{
	if (g_sock) { pgm_close (g_sock, TRUE); g_sock = NULL; }
}

/* Wait up to timeout_ms (or block if negative) for the socket's pollable
 * fd or quit-pipe activity. Returns 1 if the socket fd is ready, 0 on
 * timeout, -1 on quit/error. Only reads fds[0] of what pgm_poll_info()
 * returns -- same as PgmSock::start_pgm() -- the library's own status
 * codes (PGM_IO_STATUS_*) drive what to actually do next, not which of
 * the (up to 5) underlying fds woke the poll. */
static
int
wait_io_ready (
	int	timeout_ms
	)
{
	struct pollfd	pgm_fds[5];
#ifdef _WIN32
	/* Windows exposes the same thing as pgm_wsapoll_info() (Vista+), with
	 * a ULONG fd count; struct pollfd is WSAPOLLFD there. */
	ULONG		n_fds = 5;
	if (pgm_wsapoll_info (g_sock, pgm_fds, &n_fds, POLLIN) < 1) {
#else
	int		n_fds = 5;
	if (pgm_poll_info (g_sock, pgm_fds, &n_fds, POLLIN) < 1) {
#endif
		pgm_ex_warning ("pgm_poll_info() failed");
		return -1;
	}

	struct pollfd fds[2];
	fds[0].fd = g_quit_pipe[0]; fds[0].events = POLLIN; fds[0].revents = 0;
	fds[1].fd = pgm_fds[0].fd;  fds[1].events = POLLIN; fds[1].revents = 0;

	const int ready = poll (fds, 2, timeout_ms);
	if (ready < 0) {
		if (EINTR == errno)
			return g_quit ? -1 : 0;
		pgm_ex_warning ("poll() failed: %s", strerror (errno));
		return -1;
	}
	if (g_quit || (fds[0].revents & POLLIN))
		return -1;
	if (0 == ready)
		return 0;
	return (fds[1].revents & POLLIN) ? 1 : 0;
}

/* how long PGM wants us to wait before retrying a WOULD_BLOCK-family
 * status, per PGM_TIME_REMAIN; pgm_getsockopt() follows PGM's bool
 * TRUE/FALSE convention (like pgm_socket()/pgm_connect()), not POSIX
 * getsockopt's 0-on-success. */
static
int
pgm_time_remain_ms (void)
{
	struct timeval	tv;
	socklen_t	optlen = sizeof(tv);

	if (!pgm_getsockopt (g_sock, IPPROTO_PGM, PGM_TIME_REMAIN, &tv, &optlen))
		return -1;
	return (int)(tv.tv_sec * 1000 + tv.tv_usec / 1000);
}

/* Send one message, retrying through WOULD_BLOCK/RATE_LIMITED/CONGESTION
 * by waiting (on PGM_TIME_REMAIN when given one, else the pollable fd)
 * and trying again. Returns TRUE on success, FALSE on quit/real error. */
static
int
do_send (
	const void*	buf,
	size_t		len
	)
{
	for (;;) {
		const int status = pgm_send (g_sock, buf, len, NULL);
		if (PGM_IO_STATUS_NORMAL == status)
			return TRUE;

		if (PGM_IO_STATUS_WOULD_BLOCK != status &&
		    PGM_IO_STATUS_RATE_LIMITED != status &&
		    PGM_IO_STATUS_CONGESTION != status)
		{
			pgm_ex_warning ("pgm_send failed, status:%d", status);
			return FALSE;
		}

		int wait_ms = 10;	/* WOULD_BLOCK: no timer given, poll briefly */
		if (PGM_IO_STATUS_RATE_LIMITED == status || PGM_IO_STATUS_CONGESTION == status) {
			const int tms = pgm_time_remain_ms ();
			if (tms >= 0)
				wait_ms = tms;
		}
		const int rdy = wait_io_ready (wait_ms);
		if (rdy < 0)
			return FALSE; /* quit or poll error */
		/* rdy == 0 (timed out) or 1 (ready): either way, retry send */
	}
}

/* Wait out the --interval between pings.  This must NOT be try_recv(): that
 * function shortens its wait to the library's next internal timer
 * (PGM_TIME_REMAIN) so a receive loop wakes promptly to service it -- which
 * turned any interval into "time until the next heartbeat SPM / NAK timer"
 * (tens of ms).  Here the deadline is fixed: library timers are still
 * serviced by draining with a zero budget whenever the poll wakes, but the
 * only early exit is quit.  Returns 0 when the interval elapsed, -1 on quit. */
static
int
sleep_interval (
	int64_t	ns
	)
{
	if (ns <= 0)
		return 0;
	const int64_t deadline = monotonic_ns () + ns;
	for (;;) {
		const int64_t remain_ns = deadline - monotonic_ns ();
		if (remain_ns <= 0 || g_quit)
			return 0;
		/* drain one pending event / service library timers, without waiting */
		char kind; uint32_t rseq; int64_t rsec, rnsec; struct pgm_sockaddr_t from;
		if (1 == try_recv (0, &kind, &rseq, &rsec, &rnsec, &from) && PGMPING_KIND_REPLY == kind) {
			g_gap_replies++;
			if (rseq == g_cur_seq && !g_cur_answered) {
				/* the reply the ping stopped waiting for: count it */
				count_reply ((monotonic_ns () - g_cur_t0_ns) / 1e6);
				g_cur_answered = 1;
				g_gap_credited++;
			}
			if (g_trace)
				fprintf (stderr, "gap-reply seq=%u current=%u age_ms=%.3f\n", rseq, g_cur_seq,
					(monotonic_ns () - ((int64_t)rsec * 1000000000LL + rnsec)) / 1e6);
		}
		/* poll() takes whole ms: under 1 ms keep draining (spins a core) */
		if (remain_ns < 1000000LL)
			continue;
		if (wait_io_ready ((int)(remain_ns / 1000000LL)) < 0)
			return -1;
	}
}

/* Try to receive one PGMPING_MSG_LEN message within timeout_ms (or block
 * if negative), retrying through WOULD_BLOCK/RATE_LIMITED/TIMER_PENDING.
 * Returns 1 with *out_* filled on success, 0 on timeout, -1 on quit. */
static
int
try_recv (
	int			timeout_ms,
	char*			out_kind,
	uint32_t*		out_seq,
	int64_t*		out_sec,
	int64_t*		out_nsec,
	struct pgm_sockaddr_t*	out_from
	)
{
	const int64_t deadline = (timeout_ms < 0) ? -1 : monotonic_ns () + (int64_t)timeout_ms * 1000000LL;

	for (;;) {
		unsigned char	rbuf[4096];
		size_t		len = 0;
		socklen_t	fromlen = sizeof(*out_from);
		pgm_error_t*	pgm_err = NULL;

		const int status = pgm_recvfrom (g_sock, rbuf, sizeof(rbuf), 0, &len, out_from, &fromlen, &pgm_err);
		if (g_trace)
			fprintf (stderr, "trace %lld.%03lld recvfrom status=%d len=%lu\n",
				(long long)(monotonic_ns () / 1000000000LL), (long long)((monotonic_ns () / 1000000LL) % 1000LL),
				status, (unsigned long)len);
		if (PGM_IO_STATUS_NORMAL == status) {
			if (len == PGMPING_MSG_LEN) {
				unpack_msg (rbuf, out_kind, out_seq, out_sec, out_nsec);
				return 1;
			}
			continue; /* unexpected size; keep reading within budget */
		}
		if (pgm_err) { pgm_ex_warning ("%s", pgm_err->message); pgm_error_free (pgm_err); }

		int wait_ms;
		if (deadline < 0) {
			wait_ms = -1;
		} else {
			const int64_t remain_ns = deadline - monotonic_ns ();
			if (remain_ns <= 0)
				return 0;
			wait_ms = (int)(remain_ns / 1000000LL);
		}
		if (PGM_IO_STATUS_RATE_LIMITED == status || PGM_IO_STATUS_TIMER_PENDING == status) {
			const int tms = pgm_time_remain_ms ();
			if (tms >= 0 && (wait_ms < 0 || tms < wait_ms))
				wait_ms = tms;
		}

		const int rdy = wait_io_ready (wait_ms);
		if (g_trace)
			fprintf (stderr, "trace %lld.%03lld wait_ms=%d ready=%d\n",
				(long long)(monotonic_ns () / 1000000000LL), (long long)((monotonic_ns () / 1000000LL) % 1000LL),
				wait_ms, rdy);
		if (rdy < 0)
			return -1;
		if (0 == rdy && deadline >= 0)
			return 0;
		/* ready (or blocking wait returned for an unbounded recv): retry */
	}
}

/* A console write can stall for milliseconds, and the ping loop is also the
 * receive loop, so do not print per ping.  Count in a 1 s window and print one
 * summary line per window: sent, received, loss and rtt min/avg/max. */
static
void
win_flush (void)
{
	if (g_win_sent) {
		const long lost = g_win_sent - g_win_recv;
		if (g_win_recv)
			printf ("sent=%ld recv=%ld lost=%ld (%.1f%%) rtt ms min/avg/max = %.3f/%.3f/%.3f\n",
				g_win_sent, g_win_recv, lost, 100.0 * lost / g_win_sent,
				g_win_min_ms, g_win_sum_ms / g_win_recv, g_win_max_ms);
		else
			printf ("sent=%ld recv=0 lost=%ld (100.0%%)\n", g_win_sent, lost);
		fflush (stdout);
	}
	g_win_sent = g_win_recv = 0;
	g_win_sum_ms = g_win_min_ms = g_win_max_ms = 0;
	g_win_start_ns = monotonic_ns ();
}

static
void
count_reply (
	double	rtt_ms
	)
{
	if (0 == g_win_recv || rtt_ms < g_win_min_ms) g_win_min_ms = rtt_ms;
	if (rtt_ms > g_win_max_ms) g_win_max_ms = rtt_ms;
	g_win_sum_ms += rtt_ms;
	g_win_recv++;
	g_total_recv++;
}

static
void
win_tick (void)
{
	if (monotonic_ns () - g_win_start_ns >= 1000000000LL)
		win_flush ();
}

static
int
run_ping (void)
{
	unsigned char	buf[PGMPING_MSG_LEN];
	uint32_t	seq = 0;
	long		sent = 0, send_failed = 0;

	g_win_start_ns = monotonic_ns ();
	pgm_ex_message ("PING %s (service port %d).", g_network, g_port);

	while (!g_quit && (g_count < 0 || sent < g_count)) {
		seq++;
		g_cur_seq = seq;
		g_cur_answered = 0;
		const int64_t t0 = monotonic_ns ();
		g_cur_t0_ns = t0;
		pack_msg (buf, PGMPING_KIND_REQUEST, seq, t0 / 1000000000LL, t0 % 1000000000LL);

		sent++; g_win_sent++;
		if (!do_send (buf, sizeof(buf))) {
			if (g_quit) break;
			send_failed++;
			pgm_ex_warning ("seq=%u send failed", seq);
			goto wait_next;
		}

		for (;;) {
			const int64_t	elapsed_ms = (monotonic_ns () - t0) / 1000000LL;
			const int	remaining = g_timeout_ms - (int)elapsed_ms;
			if (remaining <= 0) {
				break;
			}

			char kind; uint32_t rseq; int64_t rsec, rnsec;
			struct pgm_sockaddr_t from;
			const int rc = try_recv (remaining, &kind, &rseq, &rsec, &rnsec, &from);
			if (rc < 0) goto out;
			if (0 == rc) break;
			if (PGMPING_KIND_REPLY != kind || rseq != seq)
				continue; /* not our reply; keep waiting out the budget */

			count_reply ((monotonic_ns () - t0) / 1e6);
			g_cur_answered = 1;
			break;
		}
wait_next:
		win_tick ();
		if (g_quit)
			break;
		if (g_count >= 0 && sent >= g_count)
			break;
		/* sleep the interval; wakes early only on quit.  A reply that lands
		 * during the gap for the ping in flight is counted there. */
		if (sleep_interval (g_interval_ns) < 0)
			break;
	}
out:
	win_flush ();
	printf ("--- %s ping statistics ---\n", g_network);
	printf ("%ld transmitted, %ld received, %ld send failures, %ld picked up in the sleep gap\n", sent, g_total_recv, send_failed, g_gap_credited);
	return TRUE;
}

static
int
run_pong (void)
{
	long nreq = 0, nrep = 0, nfail = 0;
	pgm_ex_message ("pong: waiting for pings on %s.", g_network);

	for (;;) {
		char kind; uint32_t seq; int64_t sec, nsec;
		struct pgm_sockaddr_t from;
		const int rc = try_recv (-1 /* block until quit or data */, &kind, &seq, &sec, &nsec, &from);
		if (rc < 0) break;
		if (0 == rc) continue;
		if (PGMPING_KIND_REQUEST != kind) continue;

		nreq++;
		if (g_verbose) {
			char tsi[PGM_TSISTRLEN];
			pgm_tsi_print_r (&from.sa_addr, tsi, sizeof(tsi));
			pgm_ex_message ("seq=%u request from %s", seq, tsi);
		}

		unsigned char obuf[PGMPING_MSG_LEN];
		pack_msg (obuf, PGMPING_KIND_REPLY, seq, sec, nsec);
		if (!do_send (obuf, sizeof(obuf))) {
			if (!g_quit) {
				nfail++;
				pgm_ex_warning ("seq=%u reply send failed", seq);
			}
		} else
			nrep++;
	}

	pgm_ex_message ("pong: shutting down after %ld requests, %ld replies sent, %ld reply send failures.", nreq, nrep, nfail);
	return TRUE;
}

/* eof */
