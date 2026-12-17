/* mkpcap: a radiotap capture of AWDL traffic for OWL to replay (`owl -i FILE`): two peers
 * announcing themselves (MIF with version, election and channel sequence TLVs), IPv6 data
 * from them, a Block Ack request and a few malformed frames. tests/owl/trace.sh runs OWL on it
 * to record the system calls of the receive path.
 *
 *   mkpcap OUT.pcap [ROUNDS]
 */
#include <pcap/pcap.h>

#include "frames.h"

static void put(pcap_dumper_t *d, const struct frame *f, unsigned us) {
	struct pcap_pkthdr h;
	memset(&h, 0, sizeof(h));
	h.ts.tv_sec = 1;
	h.ts.tv_usec = us;
	h.caplen = h.len = (bpf_u_int32) f->len;
	pcap_dump((u_char *) d, &h, f->b);
}

static void announce(struct frame *f, const uint8_t *from) {
	uint8_t e[40], c[6 + 16];
	memset(e, 0, sizeof(e));
	memcpy(e, from, 6);
	memcpy(e + 6, from, 6);
	e[12] = 0xe8; e[13] = 0x03; /* counter 1000 */
	e[20] = 100;
	e[24] = 100;
	c[0] = 15;
	c[1] = 0;
	c[2] = 0;
	c[3] = 3;
	c[4] = 0xff;
	c[5] = 0xff;
	for (int i = 0; i < 16; i++)
		c[6 + i] = (uint8_t) (i < 8 ? 149 : 6);
	f_action(f, from, SUBTYPE_MIF);
	f_tlv_version(f);
	f_tlv(f, 24, e, sizeof(e));
	f_tlv(f, 18, c, sizeof(c));
}

static void data(struct frame *f, const uint8_t *from, int plen) {
	static const uint8_t mcast[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
	uint8_t p[1500];
	memset(p, 0, sizeof(p));
	p[0] = 0x60; /* IPv6 */
	p[4] = (uint8_t) ((plen - 40) >> 8);
	p[5] = (uint8_t) (plen - 40);
	p[6] = 17; /* UDP */
	p[7] = 255;
	p[8] = 0xfe; p[9] = 0x80;
	memcpy(p + 18, from, 6);
	p[24] = 0xff; p[25] = 0x02; p[39] = 1;
	f_init(f);
	f_radiotap(f, -30, -1);
	f_hdr(f, FC_DATA, mcast, from);
	f_awdl_data(f, 0x86dd, p, plen);
}

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: mkpcap OUT.pcap [ROUNDS]\n");
		return 2;
	}
	int rounds = argc > 2 ? atoi(argv[2]) : 50;
	pcap_t *p = pcap_open_dead(DLT_IEEE802_11_RADIO, 65535);
	pcap_dumper_t *d = pcap_dump_open(p, argv[1]);
	if (!d) {
		fprintf(stderr, "mkpcap: %s\n", pcap_geterr(p));
		return 1;
	}
	struct frame f;
	unsigned us = 0;
	for (int r = 0; r < rounds; r++) {
		announce(&f, MAC_PEER);
		put(d, &f, us++);
		announce(&f, MAC_PEER2);
		put(d, &f, us++);
		data(&f, MAC_PEER, 100 + r);
		put(d, &f, us++);
		data(&f, MAC_PEER2, 1400);
		put(d, &f, us++);
		/* ADDBA request to us (a peer's): answered with -A */
		f_init(&f);
		f_radiotap(&f, -30, -1);
		f_hdr(&f, FC_ACTION, MAC_SELF, MAC_PEER);
		{
			uint8_t b[9] = {3, 0, (uint8_t) r, 0x02, 0x10, 0, 0, 0x10, 0};
			f_bytes(&f, b, sizeof(b));
		}
		put(d, &f, us++);
		/* malformed: truncated action frame, a radiotap header that claims too much */
		f_action(&f, MAC_PEER, SUBTYPE_PSF);
		f.len -= 5;
		put(d, &f, us++);
		f_init(&f);
		f_u8(&f, 0);
		f_u8(&f, 0);
		f_le16(&f, 4000);
		f_le32(&f, 0);
		put(d, &f, us++);
	}
	pcap_dump_close(d);
	pcap_close(p);
	return 0;
}
