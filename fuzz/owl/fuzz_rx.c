/* libFuzzer harness for OWL's receive path: everything a device in radio range can send.
 *
 * One input is a sequence of frames, each a little-endian u16 length and that many bytes
 * (the last one takes what is left). Each frame starts with its radiotap header, as libpcap
 * hands it to awdl_receive_frame (daemon/core.c), and is copied into a buffer of exactly its
 * length so AddressSanitizer sees any read past it. A sequence lets one frame make a peer and
 * the next use it (a MIF, then data or an A-MSDU).
 *
 * After the frames the peer table is used as OWL's timers would: peer cleanup with the
 * election and the master's channel sequence, then a PSF and a MIF built from that state.
 * The daemon state is fresh for every input, so a crash reproduces from its input alone. */
#include <ev.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <pcap/pcap.h>

#include "core.h"
#include "log.h"
#include "peers.h"
#include "rx.h"

static struct ev_loop *loop;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void) argc;
	(void) argv;
	log_set_quiet(1);
	loop = ev_loop_new(EVFLAG_AUTO);
	return 0;
}

static void receive(struct daemon_state *s, const uint8_t *data, size_t len) {
	struct pcap_pkthdr hdr;
	uint8_t *frame = malloc(len ? len : 1);
	memcpy(frame, data, len);
	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = (bpf_u_int32) len;
	hdr.len = (bpf_u_int32) len;
	awdl_receive_frame((uint8_t *) s, &hdr, frame);
	free(frame);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct daemon_state *s = calloc(1, sizeof(*s));
	if (awdl_init(s, "fuzz", "awdl0", CHAN_OPCLASS_149, NULL) < 0)
		abort();
	s->awdl_state.filter_rssi = 0;
	s->ev_state.loop = loop;
	while (size >= 2) {
		size_t len = (size_t) data[0] | (size_t) data[1] << 8;
		data += 2;
		size -= 2;
		if (len > size)
			len = size;
		receive(s, data, len);
		data += len;
		size -= len;
	}
	ev_timer timer;
	ev_timer_init(&timer, awdl_clean_peers, 0, 0);
	timer.data = s;
	awdl_clean_peers(loop, &timer, 0);
	awdl_send_action(s, AWDL_ACTION_PSF);
	awdl_send_action(s, AWDL_ACTION_MIF);
	awdl_peers_free(s->awdl_state.peers.peers);
	awdl_free(s);
	free(s);
	return 0;
}
