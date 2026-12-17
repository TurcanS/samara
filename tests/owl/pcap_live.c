/* pcap_live: libpcap's live capture and injection path as OWL uses it (daemon/io.c
 * open_nonblocking_device, wlan_send, core.c wlan_device_ready), on an interface that is not
 * a radio (lo in a network namespace of our own), with OWL's allow-list loaded in log mode
 * after the socket is set up. tests/owl/trace.sh traces it: OWL's monitor interface cannot be
 * had without root, but libpcap's code after activation is the same for any packet socket.
 *
 *   pcap_live IFACE SECONDS
 */
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <unistd.h>
#include <pcap/pcap.h>

#include "sandbox.h"

static int seen;

static void on_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *b) {
	(void) user;
	(void) h;
	(void) b;
	seen++;
}

int main(int argc, char **argv) {
	char errbuf[PCAP_ERRBUF_SIZE];
	struct bpf_program filter;
	if (argc < 3) {
		fprintf(stderr, "usage: pcap_live IFACE SECONDS\n");
		return 2;
	}
	pcap_t *h = pcap_create(argv[1], errbuf);
	if (!h) {
		fprintf(stderr, "pcap_create: %s\n", errbuf);
		return 1;
	}
	pcap_set_snaplen(h, 65535);
	pcap_set_promisc(h, 1);
	pcap_set_timeout(h, 1);
	if (pcap_activate(h) < 0) {
		fprintf(stderr, "pcap_activate: %s\n", pcap_geterr(h));
		return 1;
	}
	if (pcap_setnonblock(h, 1, errbuf) || pcap_setdirection(h, PCAP_D_INOUT)) {
		fprintf(stderr, "pcap: %s\n", errbuf);
		return 1;
	}
	if (pcap_compile(h, &filter, "ether proto 0x88b5", 1, PCAP_NETMASK_UNKNOWN) || pcap_setfilter(h, &filter)) {
		fprintf(stderr, "pcap filter: %s\n", pcap_geterr(h));
		return 1;
	}
	pcap_freecode(&filter);
	int fd = pcap_get_selectable_fd(h);
	int bytes = 1 << 20;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &bytes, sizeof(bytes)); /* -W, at init */
	if (sandbox_seccomp(SANDBOX_SECCOMP_LOG) < 0) {
		fprintf(stderr, "seccomp failed\n");
		return 1;
	}

	/* the running daemon: inject, poll, dispatch, as io.c and core.c do */
	unsigned char frame[1514];
	memset(frame, 0, sizeof(frame));
	memset(frame, 0xff, 6);
	frame[6] = 0x02;
	frame[12] = 0x88;
	frame[13] = 0xb5;
	time_t end = time(NULL) + atoi(argv[2]);
	int sent = 0, granted = 0;
	socklen_t len = sizeof(granted);
	getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &granted, &len);
	while (time(NULL) < end) {
		for (int i = 0; i < 64; i++) {
			int err = pcap_inject(h, frame, 60 + (i * 23) % 1400);
			if (err < 0 && errno == EAGAIN) {
				struct pollfd pfd = {.fd = fd, .events = POLLOUT};
				poll(&pfd, 1, 2);
				continue;
			}
			if (err >= 0)
				sent++;
		}
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		poll(&pfd, 1, 10);
		while (pcap_dispatch(h, 1, on_packet, NULL) > 0)
			;
	}
	/* OWL never closes its handle or prints statistics from libpcap: it runs until a signal
	 * ends it. So does this, minus the signal: _exit, no stdio, no pcap_close. */
	char msg[64];
	int n = snprintf(msg, sizeof(msg), "pcap_live: sent %d, seen %d\n", sent, seen);
	if (write(1, msg, (size_t) n) < 0)
		_exit(1);
	_exit(sent > 0 && seen > 0 ? 0 : 1);
}
