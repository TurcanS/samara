/* Builders for the frames OWL receives: radiotap + 802.11 + AWDL action/data. Used by the
 * regression tests (test_rx.c) and by mkpcap.c. Every builder appends to a `struct frame`.
 * The frame bytes start at an odd address (`raw + 1`) so UBSan sees any misaligned read. */
#ifndef OWL_TEST_FRAMES_H
#define OWL_TEST_FRAMES_H

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define FRAME_MAX 8192

struct frame {
	uint8_t raw[FRAME_MAX + 1];
	uint8_t *b; /* = raw + 1 */
	int len;
};

static const uint8_t AWDL_BSSID_BYTES[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
static const uint8_t MAC_SELF[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t MAC_PEER[6] = {0x06, 0xaa, 0xbb, 0xcc, 0xdd, 0x01};
static const uint8_t MAC_PEER2[6] = {0x06, 0xaa, 0xbb, 0xcc, 0xdd, 0x02};
static const uint8_t MAC_BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static inline void f_init(struct frame *f) {
	memset(f->raw, 0, sizeof(f->raw));
	f->b = f->raw + 1;
	f->len = 0;
}

static inline void f_bytes(struct frame *f, const void *p, int n) {
	if (f->len + n > FRAME_MAX) {
		fprintf(stderr, "frames.h: frame too long\n");
		abort();
	}
	if (n)
		memcpy(f->b + f->len, p, n);
	f->len += n;
}

static inline void f_u8(struct frame *f, uint8_t v) { f_bytes(f, &v, 1); }

static inline void f_le16(struct frame *f, uint16_t v) {
	uint8_t b[2] = {(uint8_t) v, (uint8_t) (v >> 8)};
	f_bytes(f, b, 2);
}

static inline void f_be16(struct frame *f, uint16_t v) {
	uint8_t b[2] = {(uint8_t) (v >> 8), (uint8_t) v};
	f_bytes(f, b, 2);
}

static inline void f_le32(struct frame *f, uint32_t v) {
	for (int i = 0; i < 4; i++)
		f_u8(f, (uint8_t) (v >> (8 * i)));
}

static inline void f_zero(struct frame *f, int n) {
	for (int i = 0; i < n; i++)
		f_u8(f, 0);
}

/* Radiotap: version 0, the antenna signal field (so the RSSI filter can be exercised) and,
 * when `tx_flags` >= 0, the TX flags field (only mac80211's TX-status copies carry it). */
static inline void f_radiotap(struct frame *f, int8_t rssi, int tx_flags) {
	uint32_t present = 1u << 5; /* dBm antenna signal */
	int len = 8 + 1;
	if (tx_flags >= 0) {
		present |= 1u << 15;
		len += 1 /* pad to 2 */ + 2;
	}
	f_u8(f, 0);
	f_u8(f, 0);
	f_le16(f, (uint16_t) len);
	f_le32(f, present);
	f_u8(f, (uint8_t) rssi);
	if (tx_flags >= 0) {
		f_u8(f, 0);
		f_le16(f, (uint16_t) tx_flags);
	}
}

/* 802.11 header: frame control, duration, addr1 (to), addr2 (from), addr3 (AWDL BSSID), seq. */
static inline void f_hdr(struct frame *f, uint16_t fc, const uint8_t *to, const uint8_t *from) {
	f_le16(f, fc);
	f_le16(f, 0);
	f_bytes(f, to, 6);
	f_bytes(f, from, 6);
	f_bytes(f, AWDL_BSSID_BYTES, 6);
	f_le16(f, 0);
}

#define FC_ACTION 0x00d0
#define FC_DATA 0x0008
#define FC_QOS_DATA 0x0088

#define SUBTYPE_PSF 0
#define SUBTYPE_MIF 3

/* AWDL action header (category 127, Apple OUI, type 8, version 1.0). */
static inline void f_awdl_action(struct frame *f, uint8_t subtype) {
	static const uint8_t oui[3] = {0x00, 0x17, 0xf2};
	f_u8(f, 127);
	f_bytes(f, oui, 3);
	f_u8(f, 8);
	f_u8(f, 0x10);
	f_u8(f, subtype);
	f_u8(f, 0);
	f_le32(f, 0);
	f_le32(f, 0);
}

/* An action frame from `from` up to the TLVs. */
static inline void f_action(struct frame *f, const uint8_t *from, uint8_t subtype) {
	f_init(f);
	f_radiotap(f, -30, -1);
	f_hdr(f, FC_ACTION, MAC_BCAST, from);
	f_awdl_action(f, subtype);
}

static inline void f_tlv(struct frame *f, uint8_t type, const void *val, uint16_t len) {
	f_u8(f, type);
	f_le16(f, len);
	f_bytes(f, val, len);
}

/* Version TLV (21): AWDL 3.4, device class 1 (macOS). With a MIF this makes a peer valid. */
static inline void f_tlv_version(struct frame *f) {
	uint8_t v[2] = {0x34, 0x01};
	f_tlv(f, 21, v, sizeof(v));
}

/* LLC/SNAP + AWDL data header carrying `ethertype`, then `payload`. */
static inline void f_awdl_data(struct frame *f, uint16_t ethertype, const uint8_t *payload, int plen) {
	static const uint8_t llc[8] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00};
	f_bytes(f, llc, sizeof(llc));
	f_le16(f, 0x0403);
	f_le16(f, 0);
	f_le16(f, 0);
	f_be16(f, ethertype);
	f_bytes(f, payload, plen);
}

#endif /* OWL_TEST_FRAMES_H */
