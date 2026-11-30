/* vim:ts=8:sts=8:sw=4:noai:noexpandtab
 *
 * NCurses based PGM packet monitor: use Wireshark instead.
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
#include <ncurses.h>
#include <netdb.h>
#include <panel.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <grp.h>
#include <getopt.h>
#include <ifaddrs.h>
#ifdef HAVE_BACKTRACE
#	include <execinfo.h>
#endif

#include <pgm_st/pgm.h>

/* PGM internals */
#include <pgm_st/packet.h>
#include <impl/framework.h>
#include <impl/packet_parse.h>

/* example dependencies.  This file used to also pull in <pgm/log.h> and
 * <pgm/backtrace.h> for log_init()/on_sigsegv(), but those are
 * implemented in openpgm/pgm/log.c and backtrace.c, which are only ever
 * compiled into the GLib-dependent "libpgmex" support archive (see
 * openpgm/pgm/SConscript.libpgmex).  Dropping GLib from this example
 * means not linking that archive either, so logging and the crash
 * handler are reimplemented locally below without any GLib dependency.
 * pgm_signal_install() (declared in <pgm/signal.h>) has the same problem
 * one level further: its implementation in signal.c dispatches through a
 * GIOChannel on the default GLib main context, so it cannot fire at all
 * once there is no GLib main loop running -- SIGINT/SIGTERM are
 * installed directly with sigaction()/signal() further down instead. */
#include "pgm_compat.h"


struct ncurses_window;

typedef void (*paint_func)(struct ncurses_window*);
typedef void (*resize_func)(struct ncurses_window*, int, int);

struct ncurses_window {
	WINDOW*		window;
	PANEL*		panel;
	char*		title;
	paint_func	paint;
	resize_func	resize;
};

struct pgm_stat {
	unsigned long	count, snap_count;
	unsigned long	bytes, snap_bytes;
	unsigned long	tsdu;

	unsigned long	duplicate;
	unsigned long	invalid;

	struct timeval	last;
	struct timeval	last_valid;
	struct timeval	last_invalid;
};

struct pgm_netstat {
	struct in_addr	addr;
	unsigned long	corrupt;
};

struct pgm_hoststat {
	pgm_tsi_t	tsi;

	struct in_addr	last_addr;
	struct in_addr	nla;

	unsigned long	txw_secs;
	unsigned long	txw_trail;
	unsigned long	txw_lead;
	unsigned long	txw_sqns;

	unsigned long	rxw_trail;
	unsigned long	rxw_lead;

	unsigned long	rxw_trail_init;
	int		window_defined;
	int		rxw_constrained;

	unsigned long	spm_sqn;

	struct pgm_stat	spm,
			poll,
			polr,
			odata,
			rdata,
			nak,
			nnak,
			ncf,
			spmr,

			general;

	struct timeval	session_start;
};


/* globals */

static int g_port = 7500;
static const char* g_network = "239.192.0.1";
static struct in_addr g_if_addr = { INADDR_ANY };	/* where the IGMP join goes; ANY = kernel picks */
static int g_udp_port = 0;				/* 0 = raw PGM (IP proto 113, needs root), else PGM in UDP on this port */
static struct in_addr g_filter = { 0 };

static int g_raw_sock = -1;
static int g_stdin_fd = -1;

static volatile sig_atomic_t g_quit = 0;
static int g_quit_pipe[2] = { -1, -1 };

static unsigned g_status_height = 6;
static unsigned g_info_width = 10;
static time_t start_time;

/* fixed-capacity replacements for the original GList* g_window_list
 * (always holds exactly the 3 windows created by init_ncurses(), well
 * under this cap) and GList* g_status_list (a small scrolling status
 * log, trimmed down to g_status_height entries every paint, same as
 * the original). */
#define MAX_WINDOWS	8
static struct ncurses_window* g_windows[MAX_WINDOWS];
static int g_window_count = 0;

#define STATUS_CAPACITY	64
static char* g_status_msgs[STATUS_CAPACITY];
static size_t g_status_count = 0;

static struct ncurses_window *g_peer, *g_info, *g_status, *g_active;
static unsigned g_paint_interval = ( 1 * 1000 ) / 15;
static unsigned g_snap_interval = 10 * 1000;
static struct timeval g_last_snap, g_now;

static uint32_t g_packets = 0;

/* fixed-capacity replacements for the original GHashTable* g_hosts
 * (keyed by TSI) and GHashTable* g_nets (keyed by source IP of corrupt
 * packets).  Neither the original nor this version ever removes an
 * entry, only appends, so a flat array with a linear scan for
 * lookup/insert matches the original's add/iterate/lookup-by-key
 * behaviour exactly without needing a real hash table. */
#define MAX_HOSTS	256
static struct pgm_hoststat g_hosts[MAX_HOSTS];
static size_t g_hosts_count = 0;

#define MAX_NETS	256
static struct pgm_netstat g_nets[MAX_NETS];
static size_t g_nets_count = 0;

static void init_ncurses (void);
static void paint_ncurses (void);
static void resize_ncurses (int, int);

static void paint_peer (struct ncurses_window*);
static void tsi_row (struct pgm_hoststat*, int*);

static void paint_info (struct ncurses_window*);
static void paint_status (struct ncurses_window*);
static void resize_peer (struct ncurses_window*, int, int);
static void resize_info (struct ncurses_window*, int, int);
static void resize_status (struct ncurses_window*, int, int);

static void write_status (const char*, ...) PGM_GNUC_PRINTF (1, 2);
static void write_statusv (const char*, va_list);

static void request_quit (void);
static void on_signal (int);
static void on_winch (int);
static int on_startup (void);
static void on_snap (void);
static void on_paint (void);

static void on_io_data (void);
static void on_io_data_udp (void);
static void on_io_data_skb (struct pgm_sk_buff_t*, struct sockaddr_in*);
static void on_io_error (void);

static void on_stdin_data (void);

static struct pgm_hoststat* host_lookup (const pgm_tsi_t*);
static struct pgm_hoststat* host_insert (const pgm_tsi_t*);
static struct pgm_netstat* net_lookup (const struct in_addr*);
static struct pgm_netstat* net_insert (const struct in_addr*);


static int64_t
monotonic_ms (void)
{
	struct timespec ts;
	clock_gettime (CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Dump a best-effort backtrace to stderr and abort.  Replaces
 * on_sigsegv() from openpgm/pgm/backtrace.c, see comment at the top of
 * this file. */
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

/* the address must be a valid IPv4 address.  A multicast group is joined; a
 * unicast address (for example 127.0.0.1, as pgmping accepts) is not, and
 * only the UDP port is bound. */
static int g_is_multicast = 1;

static int
check_group (const char* bin)
{
	struct in_addr group;
	if (inet_pton (AF_INET, g_network, &group) != 1) {
		fprintf (stderr, "%s: invalid address \"%s\"\n", bin, g_network);
		return FALSE;
	}
	g_is_multicast = IN_MULTICAST (ntohl (group.s_addr)) ? 1 : 0;
	if (!g_is_multicast) {
		/* a unicast address names the interface, as in pgmping and the library:
		 * the group falls back to the default 239.192.0.1 (IF_DEFAULT_GROUP) */
		if (INADDR_ANY == ntohl (g_if_addr.s_addr))
			g_if_addr = group;
		g_network = "239.192.0.1";
		g_is_multicast = 1;
	}
	return TRUE;
}

/* Resolve the local hostname to its first IPv4 address, the same way the
 * library does for an empty interface entity (pgm_getnodeaddr()). */
static int
resolve_hostname (struct in_addr* addr, const char* bin)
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

/* Split a network spec of GROUP, "DEVICE;GROUP", "IFADDR;GROUP" or ";GROUP".
 * The device or address is where the IGMP membership report goes; the group
 * is what is subscribed.  ";GROUP" resolves the local hostname. */
static int
parse_network (const char* spec, const char* bin)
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
			return resolve_hostname (&g_if_addr, bin) && check_group (bin);
		char name[256];
		if (iface_len >= sizeof(name)) {
			fprintf (stderr, "%s: interface name too long in \"%s\"\n", bin, spec);
			return FALSE;
		}
		memcpy (name, spec, iface_len);
		name[iface_len] = '\0';
		if (inet_pton (AF_INET, name, &g_if_addr) != 1) {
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
		}
	}
	return check_group (bin);
}

static void
usage (const char* bin)
{
	fprintf (stderr, "Usage: %s [options]\n", bin);
	fprintf (stderr, "  -n, --network SPEC  : GROUP, \"DEVICE;GROUP\", \"IFADDR;GROUP\" or \";GROUP\"; a lone unicast ADDRESS is the interface, group 239.192.0.1 (default)\n");
	fprintf (stderr, "  -p, --port PORT     : PGM encapsulated in UDP on PORT (no root needed); default raw PGM, needs root\n");
	fprintf (stderr, "  -h, --help          : this text\n");
}

int
main (
	int	argc,
	char     *argv[]
	)
{
	pgm_error_t* pgm_err = NULL;

	setlocale (LC_ALL, "");

	static const struct option long_opts[] = {
		{ "network", required_argument, NULL, 'n' },
		{ "port",    required_argument, NULL, 'p' },
		{ "help",    no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	int opt;
	while ((opt = getopt_long (argc, argv, "n:p:h", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'n':	if (!parse_network (optarg, argv[0])) return EXIT_FAILURE; break;
		case 'p':	g_udp_port = atoi (optarg); break;
		case 'h':	usage (argv[0]); return EXIT_SUCCESS;
		default:	usage (argv[0]); return EXIT_FAILURE;
		}
	}
	if (g_udp_port < 0 || g_udp_port > 65535) {
		fprintf (stderr, "%s: invalid port %d\n", argv[0], g_udp_port);
		return EXIT_FAILURE;
	}

	pgm_ex_message ("pgmtop");

	if (!pgm_init (&pgm_err)) {
		pgm_ex_error ("Unable to start PGM engine: %s", pgm_err->message);
		pgm_error_free (pgm_err);
		return EXIT_FAILURE;
	}

/* setup signal handlers */
	signal (SIGSEGV, on_sigsegv);
	signal (SIGHUP,  SIG_IGN);
	if (0 != pipe (g_quit_pipe)) {
		perror ("pgmtop: pipe() failed");
		pgm_shutdown ();
		return EXIT_FAILURE;
	}
	signal (SIGINT,  on_signal);
	signal (SIGTERM, on_signal);

/* delayed startup: the original scheduled this via g_timeout_add(0, ...)
 * to run once the loop started; here it simply runs immediately before
 * the loop since there is nothing else to dispatch first. */
	pgm_ex_message ("scheduling startup.");
	const int started = on_startup ();

/* dispatch loop */
	if (started) {
		pgm_ex_message ("entering main event loop ...");

		int64_t next_snap  = monotonic_ms () + g_snap_interval;
		int64_t next_paint = monotonic_ms () + g_paint_interval;

		while (!g_quit) {
			struct pollfd fds[3];
			int nfds = 0;
			const int quit_idx = nfds++;
			fds[quit_idx].fd = g_quit_pipe[0]; fds[quit_idx].events = POLLIN; fds[quit_idx].revents = 0;

			int sock_idx = -1;
			if (g_raw_sock >= 0) {
				sock_idx = nfds++;
				fds[sock_idx].fd = g_raw_sock;
				fds[sock_idx].events = POLLIN | POLLPRI;
				fds[sock_idx].revents = 0;
			}

			int stdin_idx = -1;
			if (g_stdin_fd >= 0) {
				stdin_idx = nfds++;
				fds[stdin_idx].fd = g_stdin_fd;
				fds[stdin_idx].events = POLLIN | POLLPRI;
				fds[stdin_idx].revents = 0;
			}

			int64_t next_deadline = next_snap < next_paint ? next_snap : next_paint;
			int64_t timeout = next_deadline - monotonic_ms ();
			if (timeout < 0) timeout = 0;

			const int ready = poll (fds, (nfds_t)nfds, (int)timeout);
			if (ready < 0) {
				if (EINTR == errno) continue;
				perror ("pgmtop: poll() failed");
				break;
			}

			const int64_t now = monotonic_ms ();
			if (now >= next_snap) {
				on_snap ();
				next_snap += g_snap_interval;
			}
			if (now >= next_paint) {
				on_paint ();
				next_paint += g_paint_interval;
			}

			if (fds[quit_idx].revents & POLLIN)
				break;		/* quit requested */

			if (sock_idx >= 0) {
				if (fds[sock_idx].revents & (POLLERR | POLLHUP | POLLNVAL))
					on_io_error ();
				else if (fds[sock_idx].revents & (POLLIN | POLLPRI))
					if (g_udp_port) on_io_data_udp (); else on_io_data ();
			}

			if (stdin_idx >= 0 && (fds[stdin_idx].revents & (POLLIN | POLLPRI)))
				on_stdin_data ();
		}

		endwin();
		pgm_ex_message ("event loop terminated, cleaning up.");
	}

/* cleanup */
	if (g_raw_sock >= 0) {
		pgm_ex_message ("closing socket.");
		close (g_raw_sock);
		g_raw_sock = -1;
	}

	if (g_stdin_fd >= 0) {
		pgm_ex_message ("unbinding stdin.");
		g_stdin_fd = -1;
	}

	if (g_quit_pipe[0] >= 0) close (g_quit_pipe[0]);
	if (g_quit_pipe[1] >= 0) close (g_quit_pipe[1]);

	pgm_ex_message ("PGM engine shutdown.");
	pgm_shutdown ();
	pgm_ex_message ("finished.");
	return started ? EXIT_SUCCESS : EXIT_FAILURE;
}

static struct ncurses_window*
create_window (
	char*		name,
	paint_func	paint,
	resize_func	resize
	)
{
	struct ncurses_window* nw = calloc (1, sizeof(struct ncurses_window));
	nw->window = newwin (0, 0, 0, 0);
	nw->panel = new_panel (nw->window);
	nw->title = name;

	nw->paint = paint;
	nw->resize = resize;

	if (g_window_count < MAX_WINDOWS)
		g_windows[g_window_count++] = nw;
	return nw;
}

/*  +-Peer list --------------++-Info-+
 *  |                         ||      |
 *  |      < peer window >    || < info window >
 *  |                         ||      |
 *  +-------------------------++------+
 *  +-Status--------------------------+
 *  |        < status window >        |
 *  +---------------------------------+
 */

static void
init_ncurses (void)
{
/* setup ncurses terminal display */
	initscr();		/* init ncurses library */

//	signal_install (SIGWINCH, on_winch);

	noecho();		/* hide entered keys */
	cbreak();

/* setup ncurses windows */
	g_peer = create_window ("Peers", paint_peer, resize_peer);

	g_info = create_window ("Info", paint_info, resize_info);
	start_time = time (0);

	g_status = create_window ("Status", paint_status, resize_status);
	scrollok (g_status->window, 1);

	g_active = g_peer;
	top_panel (g_active->panel);

	paint_ncurses();
}

static void
resize_ncurses (
	int		hsize,
	int		vsize
	)
{
	for (int i = 0; i < g_window_count; i++) {
		struct ncurses_window* nw = g_windows[i];
		nw->resize (nw, hsize, vsize);
	}
}

static void
paint_ncurses (void)
{
	static int hsize = 0, vsize = 0;

	if (hsize != COLS || vsize != LINES)
	{
		hsize = COLS; vsize = LINES;
		resize_ncurses(hsize, vsize);
	}

	for (int i = 0; i < g_window_count; i++) {
		struct ncurses_window* nw = g_windows[i];
		werase (nw->window);

		box (nw->window, ACS_VLINE, ACS_HLINE);
		mvwaddstr (nw->window, 0, 2, nw->title);

		nw->paint (nw);
	}

/* have cursor stay at top left of active window */
	wmove (g_active->window, 0, 0);

	update_panels();	/* update virtual screen */
	doupdate();		/* update real screen */
}

/* peer window */

static void
paint_peer (
	struct ncurses_window*	nw
	)
{

/*           1         2         3         4         5         6         7         8
 * 012345678901234567890123456789012345678901234567890123456789012345678901234567890
 *  TSI                            Packets Bytes   Packet/s  Bit/s     Data Inv  Dupe
 *  100.200.300.400.500.600.70000  1,000K  1,000MB 1,000     1,000     100% 100% 100%
 */
	mvwaddstr (nw->window, 1, 1, "TSI");
	mvwaddstr (nw->window, 1, 32, "Packets");
	mvwaddstr (nw->window, 1, 40, "Bytes");
	mvwaddstr (nw->window, 1, 48, "Packet/s");
	mvwaddstr (nw->window, 1, 58, "Bit/s");
	mvwaddstr (nw->window, 1, 68, "Data");
	mvwaddstr (nw->window, 1, 73, "Inv");
	mvwaddstr (nw->window, 1, 78, "Dupe");

	if (g_hosts_count)
	{
		int row = 2;
		gettimeofday(&g_now, NULL);
		for (size_t i = 0; i < g_hosts_count; i++)
			tsi_row (&g_hosts[i], &row);
	}
}

static char*
print_si (
	float*			v
	)
{
	static char prefix[5] = "";

	if (*v > 100 * 1000 * 1000) {
		strcpy (prefix, "G");
		*v /= 1000.0 * 1000.0 * 1000.0;
	} else if (*v > 100 * 1000) {
		strcpy (prefix, "M");
		*v /= 1000.0 * 1000.0;
	} else if (*v > 100) {
		strcpy (prefix, "K");
		*v /= 1000.0;
	} else {
		*prefix = 0;
	}

	return prefix;
}

static void
tsi_row (
	struct pgm_hoststat*	hoststat,
	int*			row
	)
{
	float secs = (g_now.tv_sec - g_last_snap.tv_sec) +
			( (g_now.tv_usec - g_last_snap.tv_usec) / 1000.0 / 1000.0 );

/* TSI */
	char* tsi_string = pgm_tsi_print (&hoststat->tsi);
	mvwaddstr (g_peer->window, *row,  1, tsi_string);

/* Packets */
	char buffer[100];
	float v = hoststat->general.count;
	char* prefix = print_si (&v);
	snprintf (buffer, sizeof(buffer), "%lu%s", (unsigned long)v, prefix);
	mvwaddstr (g_peer->window, *row, 32, buffer);

/* Bytes */
	v = hoststat->general.bytes;
	prefix = print_si (&v);
	snprintf (buffer, sizeof(buffer), "%lu%s", (unsigned long)v, prefix);
	mvwaddstr (g_peer->window, *row, 40, buffer);

/* Packet/s */
	v = ( hoststat->general.count - hoststat->general.snap_count ) / secs;
	prefix = print_si (&v);
	snprintf (buffer, sizeof(buffer), "%.1f%s", v, prefix);
	mvwaddstr (g_peer->window, *row, 48, buffer);

/* Bit/s */
	float bitrate = ((float)( hoststat->general.bytes - hoststat->general.snap_bytes ) * 8.0 / secs);
	char* bitprefix = print_si (&bitrate);
	snprintf (buffer, sizeof(buffer), "%.1f%s", bitrate, bitprefix);
	mvwaddstr (g_peer->window, *row, 58, buffer);

/* % Data */
	snprintf (buffer, sizeof(buffer), "%d%%", (int)((100.0 * hoststat->odata.tsdu) / hoststat->general.bytes));
	mvwaddstr (g_peer->window, *row, 68, buffer);

/* % Invalid */
	snprintf (buffer, sizeof(buffer), "%d%%", (int)(hoststat->general.invalid ? (100.0 * hoststat->general.invalid) / hoststat->general.count : 0.0));
	mvwaddstr (g_peer->window, *row, 73, buffer);

/* % Duplicate */
	snprintf (buffer, sizeof(buffer), "%d%%", (int)(hoststat->general.duplicate ? (100.0 * hoststat->general.duplicate) / hoststat->general.count : 0.0));
	mvwaddstr (g_peer->window, *row, 78, buffer);

	*row = *row + 1;
}

static void
resize_peer (
	struct ncurses_window*	nw,
	int			hsize,	/* COLS */
	int			vsize	/* LINES */
	)
{
	wresize (nw->window, vsize - g_status_height, hsize - g_info_width);
	replace_panel (nw->panel, nw->window);
	move_panel (nw->panel, 0, 0);
}

/* info window */

static void
paint_info (
	struct ncurses_window*	nw
	)
{
	char buffer[20];

	mvwaddstr (nw->window, 1, 2, "Peers");
	snprintf (buffer, sizeof(buffer), "%u", (unsigned)g_hosts_count);
	mvwaddstr (nw->window, 2, 2, buffer);

	mvwaddstr (nw->window, 3, 2, "Packets");
	snprintf (buffer, sizeof(buffer), "%u", g_packets);
	mvwaddstr (nw->window, 4, 2, buffer);

	mvwaddstr (nw->window, LINES - g_status_height - 2, 2, "Elapsed");
	time_t elapsed = time(0) - start_time;
	snprintf (buffer, sizeof(buffer), "%02d:%02d:%02d",
			(int) (elapsed / 60) / 60, (int) (elapsed / 60) % 60,
			(int) elapsed % 60);
	mvwaddstr (nw->window, LINES - g_status_height - 1, 1, buffer);
}

static void
resize_info (
	struct ncurses_window*	nw,
	int			hsize,	/* COLS */
	int			vsize	/* LINES */
	)
{
	wresize (nw->window, vsize - g_status_height, g_info_width);
	replace_panel (nw->panel, nw->window);
	move_panel (nw->panel, 0, hsize - g_info_width);
}

/* status window */

static void
paint_status (
	PGM_GNUC_UNUSED struct ncurses_window*	nw
	)
{
	if (!g_status_count) return;

/* trim down to the last g_status_height lines, same as the original
 * trimmed its GList down in-place here. */
	while (g_status_count > g_status_height) {
		free (g_status_msgs[0]);
		memmove (&g_status_msgs[0], &g_status_msgs[1], (g_status_count - 1) * sizeof(char*));
		g_status_count--;
	}

	for (size_t i = 0; i < g_status_count; i++)
		mvwaddstr (g_status->window, (int)i + 1, 3, g_status_msgs[i]);
}

static void
resize_status (
	struct ncurses_window*	nw,
	int			hsize,	/* COLS */
	int			vsize	/* LINES */
	)
{
	wresize (nw->window, g_status_height, hsize);
	replace_panel (nw->panel, nw->window);
	move_panel (nw->panel, vsize - g_status_height, 0);
}

static void
write_status (
	const char*		format,
	...
	)
{
	va_list args;

	va_start (args, format);
	write_statusv (format, args);
	va_end (args);
}

static void
write_statusv (
	const char*		format,
	va_list			args1
	)
{
	char buffer[1024];
	vsnprintf (buffer, sizeof(buffer), format, args1);

/* same capacity-bounded append as the original's g_list_append(); if the
 * (generous, well above g_status_height) capacity is ever exhausted,
 * drop the oldest entry immediately instead of growing unbounded. */
	if (g_status_count == STATUS_CAPACITY) {
		free (g_status_msgs[0]);
		memmove (&g_status_msgs[0], &g_status_msgs[1], (STATUS_CAPACITY - 1) * sizeof(char*));
		g_status_count--;
	}
	g_status_msgs[g_status_count++] = strdup (buffer);
}

/* Request shutdown from either a signal handler or the raw-socket error
 * path.  Only async-signal-safe calls (sig_atomic_t store, write()) are
 * used so this may be invoked directly from signal context -- this
 * preserves the original self-pipe/quit-pipe pattern so the poll() call
 * blocked on g_quit_pipe[0] wakes up immediately instead of relying on
 * an unsafe flag-only check. */
static void
request_quit (void)
{
	g_quit = 1;
	const char one = '1';
	ssize_t ignored = write (g_quit_pipe[1], &one, sizeof (one));
	(void)ignored;
}

static
void
on_signal (
	int			signum
	)
{
	static const char msg[] = "on_signal\n";
	ssize_t ignored = write (STDOUT_FILENO, msg, sizeof (msg) - 1);
	(void)ignored;
	(void)signum;
	request_quit ();
}

/* terminal resize signal
 */

static void
on_winch (
	PGM_GNUC_UNUSED int	signum
	)
{
	paint_ncurses ();
}

static int
on_startup (void)
{
	int e;

	puts ("startup.");

/* find PGM protocol id */
// TODO: fix valgrind errors
	int ipproto_pgm = IPPROTO_PGM;
#if HAVE_GETPROTOBYNAME_R
	char b[1024];
	struct protoent protobuf, *proto;
	e = getprotobyname_r ("pgm", &protobuf, b, sizeof(b), &proto);
	if (e != -1 && proto != NULL) {
		if (proto->p_proto != ipproto_pgm) {
			printf("Setting PGM protocol number to %i from /etc/protocols.\n", proto->p_proto);
			ipproto_pgm = proto->p_proto;
		}
	}
#else
	struct protoent *proto = getprotobyname ("pgm");
	if (proto != NULL) {
		if (proto->p_proto != ipproto_pgm) {
			printf("Setting PGM protocol number to %i from /etc/protocols.\n", proto->p_proto);
			ipproto_pgm = proto->p_proto;
		}
	}
#endif

/* open socket for snooping */
	puts ("opening raw socket.");
	int sock = g_udp_port ? socket (PF_INET, SOCK_DGRAM, 0) : socket (PF_INET, SOCK_RAW, ipproto_pgm);
	if (sock < 0) {
		int _e = errno;
		puts ("on_startup() failed");

		if (_e == EPERM && 0 != getuid()) {
			puts ("PGM protocol requires this program to run as superuser.");
		}
		return FALSE;
	}

/* drop out of setuid 0 */
	if (0 == getuid ()) {
		puts ("dropping superuser privileges.");
		setgroups(0, NULL);
		setuid ((gid_t)65534);
		setgid ((uid_t)65534);
	}

	char _t = 1;
	if (g_udp_port) {
/* share the port with real senders and receivers, the same as the PGM
 * library's own UDP sockets.  On Linux SO_REUSEADDR alone does not allow
 * that for UDP, so SO_REUSEPORT is needed too. */
		const int reuse = 1;
#ifdef SO_REUSEPORT
		(void) setsockopt (sock, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif
		e = setsockopt (sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef IP_MULTICAST_ALL
		/* only deliver datagrams for groups this socket joined */
		const int ip_mcast_all = 0;
		(void) setsockopt (sock, IPPROTO_IP, IP_MULTICAST_ALL, &ip_mcast_all, sizeof(ip_mcast_all));
#endif
	} 
	else
		e = setsockopt (sock, IPPROTO_IP, IP_HDRINCL, &_t, sizeof(_t));
	if (e < 0) {
		perror (g_udp_port ? "on_startup() SO_REUSEADDR" : "on_startup() IP_HDRINCL");
		close (sock);
		return FALSE;
	}

/* buffers */
	int buffer_size = 0;
	socklen_t len = 0;
	e = getsockopt (sock, SOL_SOCKET, SO_RCVBUF, &buffer_size, &len);
	if (e == 0) {
		printf ("receive buffer set at %i bytes.\n", buffer_size);
	}
	e = getsockopt (sock, SOL_SOCKET, SO_SNDBUF, &buffer_size, &len);
	if (e == 0) {
		printf ("send buffer set at %i bytes.\n", buffer_size);
	}

/* bind */
	struct sockaddr_in addr;
	memset (&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons ((uint16_t)g_udp_port);	/* 0 for the raw socket */

	e = bind (sock, (struct sockaddr*)&addr, sizeof(addr));
	if (e < 0) {
		perror ("on_startup() bind");
		close (sock);
		return FALSE;
	}

/* multicast */
	struct ip_mreq mreq;
	memset (&mreq, 0, sizeof(mreq));
	mreq.imr_interface = g_if_addr;
	printf ("listening on interface %s.\n", inet_ntoa(mreq.imr_interface));
	mreq.imr_multiaddr.s_addr = inet_addr(g_network);
	if (!g_is_multicast) {
		printf ("%s is a unicast address, no group joined.\n", g_network);
		e = 0;
	} else {
		printf ("subscription on multicast address %s.\n", inet_ntoa(mreq.imr_multiaddr));
		e = setsockopt (sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
	}
	if (e < 0) {
		perror ("on_startup() IP_ADD_MEMBERSHIP");
		close (sock);
		return FALSE;
	}

/* multicast loopback */
/* multicast ttl */

/* add socket to event manager */
	g_raw_sock = sock;
	printf ("socket opened.\n");

/* add stdin to event manager */
	g_stdin_fd = fileno (stdin);
	printf ("binding stdin.\n");

/* periodic timer to snapshot statistics, and periodic timer to update
 * the screen, are both handled directly in the poll() loop in main(),
 * see "next_snap"/"next_paint" there -- these used to be
 * g_timeout_add(g_snap_interval, on_snap) and
 * g_timeout_add(g_paint_interval, on_paint). */

	puts ("READY");

	init_ncurses();
	return TRUE;
}

static void
on_paint (void)
{
	paint_ncurses();
}

static struct pgm_hoststat*
host_lookup (
	const pgm_tsi_t*	tsi
	)
{
	for (size_t i = 0; i < g_hosts_count; i++)
		if (pgm_tsi_equal (&g_hosts[i].tsi, tsi))
			return &g_hosts[i];
	return NULL;
}

static struct pgm_hoststat*
host_insert (
	const pgm_tsi_t*	tsi
	)
{
	if (g_hosts_count >= MAX_HOSTS) {
		static int warned = 0;
		if (!warned) {
			pgm_ex_warning ("peer table full (%u entries), dropping new peers", (unsigned)MAX_HOSTS);
			warned = 1;
		}
		return NULL;
	}
	struct pgm_hoststat* hoststat = &g_hosts[g_hosts_count++];
	memset (hoststat, 0, sizeof(*hoststat));
	memcpy (&hoststat->tsi, tsi, sizeof(pgm_tsi_t));
	return hoststat;
}

static struct pgm_netstat*
net_lookup (
	const struct in_addr*	addr
	)
{
	for (size_t i = 0; i < g_nets_count; i++)
		if (g_nets[i].addr.s_addr == addr->s_addr)
			return &g_nets[i];
	return NULL;
}

static struct pgm_netstat*
net_insert (
	const struct in_addr*	addr
	)
{
	if (g_nets_count >= MAX_NETS) {
		static int warned = 0;
		if (!warned) {
			pgm_ex_warning ("corrupt-source table full (%u entries), dropping new entries", (unsigned)MAX_NETS);
			warned = 1;
		}
		return NULL;
	}
	struct pgm_netstat* netstat = &g_nets[g_nets_count++];
	memset (netstat, 0, sizeof(*netstat));
	netstat->addr = *addr;
	return netstat;
}

static void
on_io_data (void)
{
	struct pgm_sk_buff_t* skb = pgm_alloc_skb (4096);
	struct sockaddr_in src;
	socklen_t src_addr_len = sizeof(src);

	skb->len = recvfrom(g_raw_sock, skb->head, 4096, MSG_DONTWAIT, (struct sockaddr*)&src, &src_addr_len);
	on_io_data_skb (skb, &src);
}

#define PGMTOP_IPHDR	20

/* A UDP datagram has no IP header; pgm_parse_raw() wants one, so put a minimal
 * header with a valid checksum in front of the payload. */
static void
on_io_data_udp (void)
{
	struct pgm_sk_buff_t* skb = pgm_alloc_skb (4096);
	unsigned char payload[4096 - PGMTOP_IPHDR];
	struct sockaddr_in addr;
	socklen_t addr_len = sizeof(addr);
	const int len = (int)recvfrom (g_raw_sock, (char*)payload, sizeof(payload), MSG_DONTWAIT, (struct sockaddr*)&addr, &addr_len);
	if (len <= 0) { pgm_free_skb (skb); return; }
	unsigned char* h = (unsigned char*)skb->head;
	memset (h, 0, PGMTOP_IPHDR);
	memcpy (h + PGMTOP_IPHDR, payload, (size_t)len);
	h[0] = 0x45;
	h[2] = (unsigned char)((len + PGMTOP_IPHDR) >> 8);
	h[3] = (unsigned char)(len + PGMTOP_IPHDR);
	h[8] = 1;
	h[9] = IPPROTO_PGM;
	memcpy (h + 12, &addr.sin_addr, 4);
	const struct in_addr dstaddr = { inet_addr (g_network) };
	memcpy (h + 16, &dstaddr, 4);
	const uint16_t sum = pgm_inet_checksum (h, (uint16_t)(len + PGMTOP_IPHDR), 0);
	memcpy (h + 10, &sum, 2);
	skb->len = (uint16_t)(len + PGMTOP_IPHDR);
	on_io_data_skb (skb, &addr);
}

/* parse and account one packet that starts with an IPv4 header */
static void
on_io_data_skb (
	struct pgm_sk_buff_t*	skb,
	struct sockaddr_in*	sin
	)
{
	struct timeval now;
	struct sockaddr_storage dst;

	gettimeofday (&now, NULL);
	g_packets++;

	pgm_error_t* err = NULL;
	bool is_valid = pgm_parse_raw (skb, (struct sockaddr*)&dst, &err);
	if (!is_valid && err && PGM_ERROR_CKSUM == err->code)
	{
/* corrupt packet */
		struct pgm_netstat* netstat = net_lookup (&sin->sin_addr);
		if (netstat == NULL) {
			write_status ("new host publishing corrupt data, local nla %s", inet_ntoa(sin->sin_addr));
			netstat = net_insert (&sin->sin_addr);
		}

		if (netstat)
			netstat->corrupt++;
		pgm_free_skb (skb);
		if (err) pgm_error_free (err);
		return;
	}
	else if (!is_valid)
	{
/* general error */
		if (err) pgm_error_free (err);
		pgm_free_skb (skb);
		return;
	}

/* search for existing session */
	struct pgm_hoststat* hoststat = host_lookup (&skb->tsi);
	if (hoststat == NULL) {
		write_status ("new tsi %s with local nla %s", pgm_tsi_print (&skb->tsi), inet_ntoa(sin->sin_addr));

		hoststat = host_insert (&skb->tsi);
		if (hoststat)
			hoststat->session_start = now;
	}

	if (!hoststat) {
		pgm_free_skb (skb);
		return;
	}

/* increment statistics */
	memcpy (&hoststat->last_addr, &sin->sin_addr, sizeof(sin->sin_addr));
	hoststat->general.count++;
	hoststat->general.bytes += skb->len;
	hoststat->general.last = now;

	skb->data	= (uint8_t*)skb->data + sizeof(struct pgm_header);
	skb->len       -= sizeof(struct pgm_header);

/* repurpose is_valid for PGM subtype */
	is_valid = FALSE;
	switch (skb->pgm_header->pgm_type) {
	case PGM_SPM:
		hoststat->spm.count++;
		hoststat->spm.bytes += skb->len;
		hoststat->spm.last = now;

		is_valid = pgm_verify_spm (skb);
		if (!is_valid) {
			hoststat->spm.invalid++;
			hoststat->spm.last_invalid = now;
		} else {
			const struct pgm_spm* spm = (struct pgm_spm*)skb->data;

			hoststat->nla.s_addr = spm->spm_nla.s_addr;
			if (pgm_uint32_lte (ntohl( spm->spm_sqn ), hoststat->spm_sqn)) {
				hoststat->general.duplicate++;
				break;
			}
			hoststat->spm_sqn = ntohl( spm->spm_sqn );
			hoststat->txw_trail = ntohl( spm->spm_trail );
			hoststat->txw_lead = ntohl( spm->spm_lead );
			hoststat->rxw_trail = hoststat->txw_trail;
			hoststat->window_defined = TRUE;
		}
		break;

	case PGM_ODATA:
		hoststat->odata.count++;
		hoststat->odata.bytes += skb->len;
		hoststat->odata.last = now;

		const struct pgm_data* data = (struct pgm_data*)skb->data;

		if (!hoststat->window_defined) {
			hoststat->rxw_lead = ntohl (data->data_sqn) - 1;
			hoststat->rxw_trail = hoststat->rxw_trail_init = hoststat->rxw_lead + 1;
			hoststat->rxw_constrained = TRUE;
			hoststat->window_defined = TRUE;
		} else {
			if (! pgm_uint32_gte( ntohl (data->data_sqn) , hoststat->rxw_trail ) )
			{
				hoststat->odata.invalid++;
				hoststat->odata.last_invalid = now;
				break;
			}
			hoststat->rxw_trail = ntohl (data->data_trail);
		}

		if (hoststat->rxw_constrained && hoststat->txw_trail > hoststat->rxw_trail_init) {
			hoststat->rxw_constrained = FALSE;
		}

		if ( pgm_uint32_lte ( ntohl (data->data_sqn), hoststat->rxw_lead ) ) {
			hoststat->general.duplicate++;
			break;
		} else {
			hoststat->rxw_lead = ntohl (data->data_sqn);

			hoststat->odata.tsdu += ntohs (skb->pgm_header->pgm_tsdu_length);
		}
		break;

	case PGM_RDATA:
		hoststat->rdata.count++;
		hoststat->rdata.bytes += skb->len;
		hoststat->rdata.last = now;
		break;

	case PGM_POLL:
		hoststat->poll.count++;
		hoststat->poll.bytes += skb->len;
		hoststat->poll.last = now;
		break;

	case PGM_POLR:
		hoststat->polr.count++;
		hoststat->polr.bytes += skb->len;
		hoststat->polr.last = now;
		break;

	case PGM_NAK:
		hoststat->nak.count++;
		hoststat->nak.bytes += skb->len;
		hoststat->nak.last = now;

		is_valid = pgm_verify_nak (skb);
		if (!is_valid) {
			hoststat->nak.invalid++;
			hoststat->nak.last_invalid = now;
		}
		break;

	case PGM_NNAK:
		hoststat->nnak.count++;
		hoststat->nnak.bytes += skb->len;
		hoststat->nnak.last = now;
		break;

	case PGM_NCF:
		hoststat->ncf.count++;
		hoststat->ncf.bytes += skb->len;
		hoststat->ncf.last = now;
		break;

	case PGM_SPMR:
		hoststat->spmr.count++;
		hoststat->spmr.bytes += skb->len;
		hoststat->spmr.last = now;

		is_valid = pgm_verify_spmr (skb);
		if (!is_valid) {
			hoststat->spmr.invalid++;
			hoststat->spmr.last_invalid = now;
		}
		break;

	default:
		break;
	}

	if (!is_valid) {
		hoststat->general.invalid++;
		hoststat->general.last_invalid = now;
	} else {
		hoststat->general.last_valid = now;
	}

	pgm_free_skb (skb);
}

static void
on_io_error (void)
{
	puts ("on_error.");

	close (g_raw_sock);
	g_raw_sock = -1;
}

/* process input commands from stdin/fd
 */

static void
on_stdin_data (void)
{
	int ch = wgetch (g_active->window);
	if (ch == ERR) {
		return;
	}

/* force redraw */
	if (ch == 12) {
		clearok (curscr, TRUE);
		paint_ncurses ();
		return;
	}

	if (ch == 'q') {
		request_quit ();
	}
}

static void
snap_stat (
	struct pgm_hoststat*	hoststat
	)
{
#define SNAP_STAT(name) \
	{ \
		hoststat->name.snap_count = hoststat->name.count; \
		hoststat->name.snap_bytes = hoststat->name.bytes; \
	}

	SNAP_STAT(spm);
	SNAP_STAT(poll);
	SNAP_STAT(polr);
	SNAP_STAT(odata);
	SNAP_STAT(rdata);
	SNAP_STAT(nak);
	SNAP_STAT(nnak);
	SNAP_STAT(ncf);
	SNAP_STAT(spmr);

	SNAP_STAT(general);
}

static void
on_snap (void)
{
	if (!g_hosts_count) return;

	gettimeofday (&g_last_snap, NULL);
	for (size_t i = 0; i < g_hosts_count; i++)
		snap_stat (&g_hosts[i]);
}

/* eof */
