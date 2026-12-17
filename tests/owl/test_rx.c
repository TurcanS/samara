/* Regression tests for OWL's receive path, without hardware: crafted frames go through
 * awdl_receive_frame (daemon/core.c) exactly as libpcap would hand them over; stubs.c stands
 * in for the radio, awdl0 and netlink. Built with -fsanitize=address,undefined by run.sh, so a
 * test "passes" only if OWL also did no out-of-bounds, misaligned or overflowing access.
 *
 * Every frame a peer can send is attacker-controlled: any device in radio range can send
 * them, and OWL used to run as root. */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap/pcap.h>

#include "core.h"
#include "election.h"
#include "log.h"
#include "peers.h"
#include "rx.h"
#include "frames.h"
#include "stubs.h"

static int failures, checks;

#define CHECK(cond, ...) \
	do { \
		checks++; \
		if (!(cond)) { \
			failures++; \
			fprintf(stderr, "  FAIL %s:%d: %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__); \
			fprintf(stderr, "\n"); \
		} \
	} while (0)

static struct daemon_state *new_state(void) {
	struct daemon_state *s = calloc(1, sizeof(*s));
	stub_reset();
	if (awdl_init(s, "test.pcap", "awdl0", CHAN_OPCLASS_149, NULL) < 0) {
		fprintf(stderr, "awdl_init failed\n");
		exit(2);
	}
	s->awdl_state.filter_rssi = 0;
	return s;
}

static void free_state(struct daemon_state *s) {
	awdl_peers_free(s->awdl_state.peers.peers);
	awdl_free(s);
	free(s);
}

/* Hand one frame to OWL as libpcap would. */
static void rx(struct daemon_state *s, const struct frame *f) {
	struct pcap_pkthdr hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.caplen = (bpf_u_int32) f->len;
	hdr.len = (bpf_u_int32) f->len;
	awdl_receive_frame((uint8_t *) s, &hdr, f->b);
}

static struct ether_addr mac(const uint8_t *b) {
	struct ether_addr a;
	memcpy(&a, b, 6);
	return a;
}

static struct awdl_peer *peer_of(struct daemon_state *s, const uint8_t *b) {
	struct ether_addr a = mac(b);
	struct awdl_peer *p = NULL;
	if (awdl_peer_get(s->awdl_state.peers.peers, &a, &p) != PEERS_OK)
		return NULL;
	return p;
}

/* A MIF with a version TLV: the peer becomes valid (and gets a neighbour entry). */
static void make_peer(struct daemon_state *s, const uint8_t *from) {
	struct frame f;
	f_action(&f, from, SUBTYPE_MIF);
	f_tlv_version(&f);
	rx(s, &f);
}

/* An AWDL data frame from `from` to us with `ethertype` and `plen` bytes of payload. */
static void data_frame(struct frame *f, const uint8_t *from, uint16_t ethertype, int plen) {
	uint8_t payload[2048];
	for (int i = 0; i < plen; i++)
		payload[i] = (uint8_t) i;
	f_init(f);
	f_radiotap(f, -30, -1);
	f_hdr(f, FC_DATA, MAC_SELF, from);
	f_awdl_data(f, ethertype, payload, plen);
}

/* ---- regression: A-MSDU subframes (stack overflow before 2026-11-30) ---- */

static void test_amsdu_many_subframes(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	f_init(&f);
	f_radiotap(&f, -30, -1);
	f_hdr(&f, FC_QOS_DATA, MAC_SELF, MAC_PEER);
	f_le16(&f, 0x0080); /* QoS control: A-MSDU present */
	for (int i = 0; i < 3 * AWDL_RX_MAX_FRAMES; i++) {
		f_bytes(&f, MAC_SELF, 6);
		f_bytes(&f, MAC_PEER, 6);
		f_be16(&f, 16); /* LLC + AWDL data header, no payload */
		f_awdl_data(&f, 0x86dd, NULL, 0);
		f_zero(&f, 2); /* pad 14 + 16 = 30 to 32 */
	}
	rx(s, &f);
	CHECK(stub.host_sent == 0, "an over-long A-MSDU is refused whole, got %d frames", stub.host_sent);
	free_state(s);
}

static void test_amsdu_truncated(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	/* subframe length beyond the frame; then a header cut short; then a lone padding byte */
	for (int variant = 0; variant < 3; variant++) {
		f_init(&f);
		f_radiotap(&f, -30, -1);
		f_hdr(&f, FC_QOS_DATA, MAC_SELF, MAC_PEER);
		f_le16(&f, 0x0080);
		f_bytes(&f, MAC_SELF, 6);
		f_bytes(&f, MAC_PEER, 6);
		if (variant == 0) {
			f_be16(&f, 0xffff);
			f_awdl_data(&f, 0x86dd, NULL, 0);
		} else if (variant == 1) {
			f_u8(&f, 0);
		} else {
			f_be16(&f, 17);
			f_awdl_data(&f, 0x86dd, (const uint8_t *) "x", 1);
			f_u8(&f, 0);
		}
		rx(s, &f);
	}
	CHECK(stub.host_sent <= 1, "truncated A-MSDUs yield at most the one complete subframe, got %d", stub.host_sent);
	free_state(s);
}

/* ---- regression: data frames go to awdl0 at their own length (1518-byte padding fixed 2026-11-30) ---- */

static void test_data_exact_length(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	data_frame(&f, MAC_PEER, 0x86dd, 72);
	rx(s, &f);
	CHECK(stub.host_sent == 1, "one IPv6 frame reaches awdl0, got %d", stub.host_sent);
	CHECK(stub.host_last_len == 14 + 72, "the Ethernet frame is header + payload, got %d", stub.host_last_len);
	CHECK(!memcmp(stub.host_last, MAC_SELF, 6) && !memcmp(stub.host_last + 6, MAC_PEER, 6) &&
	      stub.host_last[12] == 0x86 && stub.host_last[13] == 0xdd, "Ethernet header: dst, src, IPv6");
	data_frame(&f, MAC_PEER, 0x86dd, 1600);
	rx(s, &f);
	CHECK(stub.host_sent == 1, "a payload larger than an Ethernet frame is refused, got %d", stub.host_sent);
	free_state(s);
}

static void test_data_from_non_peer(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	data_frame(&f, MAC_PEER2, 0x86dd, 40);
	rx(s, &f);
	CHECK(stub.host_sent == 0, "data from a device that is not a peer is dropped, got %d", stub.host_sent);
	free_state(s);
}

/* ---- fix: only IPv6 reaches awdl0 (OWL sends nothing else; AWDL carries nothing else) ---- */

static void test_data_non_ipv6_dropped(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	static const uint16_t types[] = {0x0800 /* IPv4 */, 0x0806 /* ARP */, 0x8100 /* VLAN */, 0x88cc /* LLDP */};
	make_peer(s, MAC_PEER);
	for (unsigned i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
		data_frame(&f, MAC_PEER, types[i], 40);
		rx(s, &f);
	}
	CHECK(stub.host_sent == 0, "non-IPv6 ethertypes never reach awdl0, got %d frames", stub.host_sent);
	free_state(s);
}

/* ---- radiotap ---- */

static void test_radiotap_malformed(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	/* it_len beyond the captured frame */
	f_init(&f);
	f_u8(&f, 0); f_u8(&f, 0); f_le16(&f, 0xffff); f_le32(&f, 0);
	f_zero(&f, 30);
	rx(s, &f);
	/* shorter than a radiotap header */
	for (int n = 0; n < 8; n++) {
		f_init(&f);
		f_zero(&f, n);
		rx(s, &f);
	}
	/* it_len shorter than the header itself, with fields present */
	f_init(&f);
	f_u8(&f, 0); f_u8(&f, 0); f_le16(&f, 4); f_le32(&f, 0x0000002f);
	f_zero(&f, 40);
	rx(s, &f);
	/* extended bitmaps that never end */
	f_init(&f);
	f_u8(&f, 0); f_u8(&f, 0); f_le16(&f, 16);
	f_le32(&f, 0x80000000); f_le32(&f, 0x80000000); f_le32(&f, 0x80000000);
	f_zero(&f, 40);
	rx(s, &f);
	/* a vendor namespace whose length points far past the header */
	f_init(&f);
	f_u8(&f, 0); f_u8(&f, 0); f_le16(&f, 16); f_le32(&f, 1u << 30 | 1u << 5);
	f_u8(&f, 0xc4); /* antenna signal */
	f_u8(&f, 0);
	f_u8(&f, 0x00); f_u8(&f, 0x11); f_u8(&f, 0x22); f_u8(&f, 0); f_le16(&f, 0xfff0); /* OUI, subns, len */
	f_zero(&f, 40);
	rx(s, &f);
	/* the TX flags field (from-self frames) at the very end of the header */
	f_init(&f);
	f_radiotap(&f, -30, 0x0001);
	f_hdr(&f, FC_DATA, MAC_PEER, MAC_SELF);
	rx(s, &f);
	CHECK(stub.host_sent == 0, "malformed radiotap headers yield nothing, got %d", stub.host_sent);
	free_state(s);
}

/* ---- TLVs: lengths that do not fit ---- */

static void test_tlv_lengths(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	uint8_t big[300];
	memset(big, 0x41, sizeof(big));
	make_peer(s, MAC_PEER);
	s->awdl_state.election.sync_addr = mac(MAC_PEER); /* the peer is our sync master: sync params count */

	/* TLV length past the end of the frame */
	f_action(&f, MAC_PEER, SUBTYPE_PSF);
	f_u8(&f, 4); f_le16(&f, 0xffff); f_zero(&f, 10);
	rx(s, &f);
	/* every TLV OWL parses, with every value length from 0 to 48 */
	static const uint8_t types[] = {4, 5, 7, 12, 16, 17, 18, 21, 24, 2, 20};
	for (unsigned t = 0; t < sizeof(types); t++) {
		for (int len = 0; len <= 48; len++) {
			f_action(&f, MAC_PEER, SUBTYPE_MIF);
			f_tlv(&f, types[t], big, (uint16_t) len);
			rx(s, &f);
		}
	}
	/* a host name length byte larger than the TLV and larger than OWL's buffer */
	f_action(&f, MAC_PEER, SUBTYPE_MIF);
	{
		uint8_t arpa[2 + 200];
		arpa[0] = 3;
		arpa[1] = 0xff;
		memset(arpa + 2, 'a', sizeof(arpa) - 2);
		f_tlv(&f, 16, arpa, sizeof(arpa));
	}
	rx(s, &f);
	struct awdl_peer *p = peer_of(s, MAC_PEER);
	CHECK(p && strlen(p->name) <= HOST_NAME_LENGTH_MAX, "host name kept within its buffer");
	/* 802.11 elements inside TLV 0x11 whose lengths overrun the TLV */
	f_action(&f, MAC_PEER, SUBTYPE_MIF);
	{
		uint8_t c[] = {191, 12, 1, 2, 3, 4, 191, 200, 0};
		f_tlv(&f, 17, c, sizeof(c));
	}
	rx(s, &f);
	CHECK(p && !p->has_vht, "a cut VHT element is not taken");
	/* data-path state with every optional field flagged and nothing behind the flags */
	f_action(&f, MAC_PEER, SUBTYPE_MIF);
	{
		uint8_t d[] = {0x17, 0x03};
		f_tlv(&f, 12, d, sizeof(d));
	}
	rx(s, &f);
	CHECK(stub.host_sent == 0, "action frames never reach awdl0");
	free_state(s);
}

/* ---- fix: the country code in data-path state stays a terminated string ---- */

static void test_country_code_terminated(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	f_action(&f, MAC_PEER, SUBTYPE_MIF);
	{
		uint8_t d[] = {0x00, 0x01, 'X', 'Y', 'Z'}; /* flags 0x0100: country code, 3 bytes */
		f_tlv(&f, 12, d, sizeof(d));
	}
	rx(s, &f);
	struct awdl_peer *p = peer_of(s, MAC_PEER);
	CHECK(p && memchr(p->country_code, 0, sizeof(p->country_code)) != NULL,
	      "country_code has a terminating zero within its array");
	CHECK(p && !strncmp(p->country_code, "XYZ", 3), "country code read");
	free_state(s);
}

/* ---- fix: a channel sequence in 1-byte encoding leaves no uninitialised bytes ---- */

static void __attribute__((noinline)) dirty_stack(uint8_t pattern) {
	volatile uint8_t junk[4096];
	for (unsigned i = 0; i < sizeof(junk); i++)
		junk[i] = pattern;
}

static void test_chanseq_simple_encoding(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	f_action(&f, MAC_PEER, SUBTYPE_MIF);
	{
		uint8_t c[6 + 16];
		c[0] = 15; /* count + 1 = 16 */
		c[1] = 0;  /* simple encoding: one byte per channel */
		c[2] = 0;  /* duplicate count */
		c[3] = 3;  /* step count + 1 = presence mode 4 */
		c[4] = 0xff;
		c[5] = 0xff;
		for (int i = 0; i < 16; i++)
			c[6 + i] = (uint8_t) (i < 8 ? 149 : 6);
		f_tlv(&f, 18, c, sizeof(c));
	}
	dirty_stack(0xa5);
	rx(s, &f);
	struct awdl_peer *p = peer_of(s, MAC_PEER);
	int clean = p != NULL;
	for (int i = 0; p && i < 16; i++)
		clean &= p->sequence[i].val[1] == 0;
	CHECK(clean, "the unused second byte of each 1-byte channel is zero, not stack contents");
	CHECK(p && p->has_sequence && awdl_chan_num(p->sequence[0], p->sequence_enc) == 149 &&
	      awdl_chan_num(p->sequence[15], p->sequence_enc) == 6, "sequence read");
	free_state(s);
}

/* ---- fix: an election distance of 0xffffffff no longer wraps past the tree height limit ---- */

static void election_v2(struct frame *f, const uint8_t *from, uint32_t height, uint32_t counter) {
	uint8_t v[40];
	memset(v, 0, sizeof(v));
	memcpy(v, from, 6);     /* master */
	memcpy(v + 6, from, 6); /* sync */
	v[12] = (uint8_t) counter; v[13] = (uint8_t) (counter >> 8);
	v[16] = (uint8_t) height; v[17] = (uint8_t) (height >> 8); v[18] = (uint8_t) (height >> 16);
	v[19] = (uint8_t) (height >> 24);
	v[20] = 100; /* master metric */
	v[24] = 100; /* self metric */
	f_action(f, from, SUBTYPE_MIF);
	f_tlv_version(f);
	f_tlv(f, 24, v, sizeof(v));
}

static void test_election_height_overflow(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	struct ether_addr peer = mac(MAC_PEER), self = mac(MAC_SELF);

	election_v2(&f, MAC_PEER, 3, 1000);
	rx(s, &f);
	awdl_election_run(&s->awdl_state.election, &s->awdl_state.peers);
	CHECK(!compare_ether_addr(&s->awdl_state.election.sync_addr, &peer), "control: a near master is adopted");

	free_state(s);
	s = new_state();
	election_v2(&f, MAC_PEER, 0xffffffff, 1000);
	rx(s, &f);
	awdl_election_run(&s->awdl_state.election, &s->awdl_state.peers);
	CHECK(!compare_ether_addr(&s->awdl_state.election.sync_addr, &self),
	      "a peer claiming distance 0xffffffff is not adopted as sync master");
	CHECK(s->awdl_state.election.height <= AWDL_ELECTION_TREE_MAX_HEIGHT, "our own height stays bounded (%u)",
	      s->awdl_state.election.height);
	free_state(s);
}

/* ---- fix: a followed sequence never makes OWL ask the radio for a channel without a frequency ---- */

static void test_follow_invalid_channel(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	struct ev_loop *loop = ev_default_loop(0);
	struct ether_addr peer = mac(MAC_PEER);
	s->io.wlan_is_file = 0; /* a live radio: channel switches are requested */
	s->ev_state.loop = loop;
	/* a peer that wins the election, with channel 20 (no frequency) in all 16 slots */
	election_v2(&f, MAC_PEER, 0, 1000);
	{
		uint8_t c[6 + 32];
		c[0] = 15;
		c[1] = 3; /* operating-class encoding: channel, class */
		c[2] = 0;
		c[3] = 3;
		c[4] = 0xff;
		c[5] = 0xff;
		for (int i = 0; i < 16; i++) {
			c[6 + 2 * i] = 20;
			c[7 + 2 * i] = 0x80;
		}
		f_tlv(&f, 18, c, sizeof(c));
	}
	rx(s, &f);
	s->ev_state.peer_timer.data = s;
	ev_timer_init(&s->ev_state.peer_timer, awdl_clean_peers, 0, 1);
	awdl_clean_peers(loop, &s->ev_state.peer_timer, 0); /* election, then follow the master */
	CHECK(!compare_ether_addr(&s->awdl_state.election.sync_addr, &peer), "the crafted peer is sync master");
	s->ev_state.chan_timer.data = s;
	ev_timer_init(&s->ev_state.chan_timer, awdl_switch_channel, 0, 0);
	awdl_switch_channel(loop, &s->ev_state.chan_timer, 0);
	CHECK(stub.set_channel_invalid == 0, "set_channel was asked for channel %d", stub.set_channel_last);
	ev_timer_stop(loop, &s->ev_state.chan_timer);
	ev_timer_stop(loop, &s->ev_state.peer_timer);
	free_state(s);
}

/* ---- Block Ack frames of every short length ---- */

static void test_block_ack_short(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	s->awdl_state.accept_addba = 1;
	for (int action = 0; action < 3; action++) {
		for (int len = 0; len <= 10; len++) {
			f_init(&f);
			f_radiotap(&f, -30, -1);
			f_hdr(&f, FC_ACTION, MAC_SELF, MAC_PEER);
			f_u8(&f, 3);
			f_u8(&f, (uint8_t) action);
			f_zero(&f, len);
			rx(s, &f);
		}
	}
	CHECK(stub.wlan_sent >= 1, "a complete ADDBA request is answered (%d sent)", stub.wlan_sent);
	free_state(s);
}

/* ---- regression: a peer's name cannot forge log lines (2026-11-30) ---- */

static void test_name_control_chars(void) {
	struct daemon_state *s = new_state();
	struct frame f;
	make_peer(s, MAC_PEER);
	f_action(&f, MAC_PEER, SUBTYPE_MIF);
	{
		const char *name = "evil\nadd peer 11:22:33:44:55:66 (x)";
		uint8_t a[2 + 64];
		size_t n = strlen(name);
		a[0] = 3;
		a[1] = (uint8_t) n;
		memcpy(a + 2, name, n);
		f_tlv(&f, 16, a, (uint16_t) (2 + n));
	}
	rx(s, &f);
	struct awdl_peer *p = peer_of(s, MAC_PEER);
	CHECK(p && !strchr(p->name, '\n') && strlen(p->name) > 0, "control characters replaced");
	free_state(s);
}

/* ---- random frames: whatever the bytes, nothing out of bounds ---- */

static uint32_t rng = 0x12345678;

static uint32_t next_rand(void) {
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static void test_random_mutations(void) {
	struct daemon_state *s = new_state();
	struct frame base, f;
	make_peer(s, MAC_PEER);
	s->awdl_state.election.sync_addr = mac(MAC_PEER);
	s->awdl_state.accept_addba = 1;
	for (int round = 0; round < 20000; round++) {
		int kind = (int) (next_rand() % 3);
		if (kind == 0) {
			election_v2(&base, MAC_PEER, 1, 5);
			f_tlv_version(&base);
		} else if (kind == 1) {
			data_frame(&base, MAC_PEER, 0x86dd, (int) (next_rand() % 200));
		} else {
			f_init(&base);
			f_radiotap(&base, -30, -1);
			f_hdr(&base, FC_QOS_DATA, MAC_SELF, MAC_PEER);
			f_le16(&base, 0x0080);
			for (int i = 0; i < 3; i++) {
				f_bytes(&base, MAC_SELF, 6);
				f_bytes(&base, MAC_PEER, 6);
				f_be16(&base, 20);
				f_awdl_data(&base, 0x86dd, (const uint8_t *) "abcd", 4);
				f_zero(&base, 2);
			}
		}
		f_init(&f);
		f.len = base.len;
		memcpy(f.b, base.b, (size_t) base.len);
		for (int m = (int) (next_rand() % 6); m >= 0; m--) {
			int at = (int) (next_rand() % (uint32_t) f.len);
			switch (next_rand() % 4) {
				case 0: f.b[at] = (uint8_t) next_rand(); break;
				case 1: f.b[at] ^= (uint8_t) (1u << (next_rand() % 8)); break;
				case 2: f.len = at; break; /* truncate */
				default: f.b[at] = 0xff; break;
			}
			if (f.len == 0)
				break;
		}
		rx(s, &f);
	}
	CHECK(1, "no sanitizer report");
	free_state(s);
}

struct test {
	const char *name;
	void (*fn)(void);
};

static const struct test tests[] = {
	{"amsdu_many_subframes", test_amsdu_many_subframes},
	{"amsdu_truncated", test_amsdu_truncated},
	{"data_exact_length", test_data_exact_length},
	{"data_from_non_peer", test_data_from_non_peer},
	{"data_non_ipv6_dropped", test_data_non_ipv6_dropped},
	{"radiotap_malformed", test_radiotap_malformed},
	{"tlv_lengths", test_tlv_lengths},
	{"country_code_terminated", test_country_code_terminated},
	{"chanseq_simple_encoding", test_chanseq_simple_encoding},
	{"election_height_overflow", test_election_height_overflow},
	{"follow_invalid_channel", test_follow_invalid_channel},
	{"block_ack_short", test_block_ack_short},
	{"name_control_chars", test_name_control_chars},
	{"random_mutations", test_random_mutations},
};

int main(int argc, char **argv) {
	FILE *devnull = fopen("/dev/null", "w");
	/* Every log line is formatted (trace level) but written nowhere: format arguments are
	 * checked too. */
	log_set_level(LOG_TRACE);
	log_set_quiet(1);
	log_set_fp(devnull);
	for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;
		if (argc > 1 && strcmp(argv[1], tests[i].name))
			continue;
		tests[i].fn();
		printf("%-28s %s\n", tests[i].name, failures == before ? "ok" : "FAIL");
	}
	printf("%d checks, %d failed\n", checks, failures);
	fclose(devnull);
	return failures ? 1 : 0;
}
