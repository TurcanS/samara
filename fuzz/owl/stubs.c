/* Stand-ins for OWL's daemon/io.c and daemon/netutils.c: no radio, no awdl0, no netlink.
 * Every buffer OWL hands out is read in full, so AddressSanitizer checks its whole length. */
#include <errno.h>
#include <string.h>

#include "io.h"
#include "netutils.h"

static volatile uint8_t sink;

static void touch(const void *p, size_t n) {
	const uint8_t *b = p;
	uint8_t x = 0;
	for (size_t i = 0; i < n; i++)
		x ^= b[i];
	sink ^= x;
}

int io_state_init(struct io_state *state, const char *wlan, const char *host, const struct ether_addr *bssid_filter) {
	static const struct ether_addr self = {{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
	(void) wlan;
	(void) host;
	(void) bssid_filter;
	memset(state, 0, sizeof(*state));
	state->if_ether_addr = self;
	state->wlan_is_file = 1;
	state->host_ifindex = 7;
	state->sta_ifindex = 9; /* -G: peers become stations, so their HT/VHT fields are used */
	return 0;
}

void io_state_free(struct io_state *state) { (void) state; }

int wlan_send(const struct io_state *state, const uint8_t *buf, int len) {
	(void) state;
	if (len > 0)
		touch(buf, (size_t) len);
	return 0;
}

int wlan_send_nowait(const struct io_state *state, const uint8_t *buf, int len) {
	return wlan_send(state, buf, len);
}

int wlan_set_sndbuf(const struct io_state *state, int bytes) {
	(void) state;
	return bytes;
}

int host_send(const struct io_state *state, const uint8_t *buf, int len) {
	return wlan_send(state, buf, len);
}

int host_recv(const struct io_state *state, uint8_t *buf, int *len) {
	(void) state;
	(void) buf;
	(void) len;
	return -EWOULDBLOCK;
}

int netutils_init() { return 0; }
void netutils_cleanup() {}
int set_monitor_mode(int ifindex) { (void) ifindex; return 0; }
int is_channel_available(int ifindex, int channel, bool *is_available) {
	(void) ifindex;
	(void) channel;
	*is_available = true;
	return 0;
}
int set_channel(int ifindex, int channel) { (void) ifindex; (void) channel; return 0; }
int link_up(int ifindex) { (void) ifindex; return 0; }
int link_down(int ifindex) { (void) ifindex; return 0; }
int link_ether_addr_get(const char *ifname, struct ether_addr *addr) { (void) ifname; (void) addr; return 0; }

int get_hostname(char *name, size_t len) {
	strncpy(name, "owl-fuzz", len);
	return 0;
}

int neighbor_add(int ifindex, const struct ether_addr *eth, const struct in6_addr *in6) {
	(void) ifindex;
	touch(eth, sizeof(*eth));
	if (in6)
		touch(in6, sizeof(*in6));
	return 0;
}

int neighbor_remove(int ifindex, const struct in6_addr *in6) {
	(void) ifindex;
	if (in6)
		touch(in6, sizeof(*in6));
	return 0;
}

int neighbor_add_rfc4291(int ifindex, const struct ether_addr *addr) { return neighbor_add(ifindex, addr, NULL); }
int neighbor_remove_rfc4291(int ifindex, const struct ether_addr *addr) { (void) addr; return neighbor_remove(ifindex, NULL); }

int station_add(int ifindex, const struct ether_addr *addr, uint16_t aid, uint16_t ht_cap, uint8_t ht_ampdu,
                const uint8_t ht_mcs[4], const uint8_t *vht_cap) {
	(void) ifindex; (void) aid; (void) ht_cap; (void) ht_ampdu;
	touch(addr, sizeof(*addr));
	touch(ht_mcs, 4);
	if (vht_cap)
		touch(vht_cap, 12);
	return 0;
}

int station_del(int ifindex, const struct ether_addr *addr) {
	(void) ifindex;
	touch(addr, sizeof(*addr));
	return 0;
}

void rfc4291_addr(const struct ether_addr *eth, struct in6_addr *in6) {
	touch(eth, sizeof(*eth));
	memset(in6, 0, sizeof(*in6));
}
