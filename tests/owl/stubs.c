/* Stand-ins for OWL's io.c and netutils.c, so daemon/core.c (awdl_receive_frame) runs without
 * a radio, a tap device or netlink. They record what OWL would have done. */
#include <errno.h>
#include <string.h>

#include "ieee80211.h"
#include "io.h"
#include "netutils.h"
#include "stubs.h"

struct stub_record stub;

void stub_reset(void) {
	memset(&stub, 0, sizeof(stub));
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
	return 0;
}

void io_state_free(struct io_state *state) {
	(void) state;
}

int wlan_send(const struct io_state *state, const uint8_t *buf, int len) {
	(void) state;
	(void) buf;
	stub.wlan_sent++;
	stub.wlan_last_len = len;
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
	(void) state;
	stub.host_sent++;
	stub.host_last_len = len;
	if (len > 0 && len <= (int) sizeof(stub.host_last))
		memcpy(stub.host_last, buf, len);
	return 0;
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
int set_channel(int ifindex, int channel) {
	(void) ifindex;
	stub.set_channel_calls++;
	stub.set_channel_last = channel;
	if (!ieee80211_channel_to_frequency(channel))
		stub.set_channel_invalid++;
	return 0;
}
int link_up(int ifindex) { (void) ifindex; return 0; }
int link_down(int ifindex) { (void) ifindex; return 0; }
int link_ether_addr_get(const char *ifname, struct ether_addr *addr) { (void) ifname; (void) addr; return 0; }

int get_hostname(char *name, size_t len) {
	strncpy(name, "owl-test", len);
	return 0;
}

int neighbor_add(int ifindex, const struct ether_addr *eth, const struct in6_addr *in6) {
	(void) ifindex;
	(void) eth;
	(void) in6;
	stub.neighbors_added++;
	return 0;
}

int neighbor_remove(int ifindex, const struct in6_addr *in6) {
	(void) ifindex;
	(void) in6;
	stub.neighbors_removed++;
	return 0;
}

int neighbor_add_rfc4291(int ifindex, const struct ether_addr *addr) {
	return neighbor_add(ifindex, addr, NULL);
}

int neighbor_remove_rfc4291(int ifindex, const struct ether_addr *addr) {
	(void) addr;
	return neighbor_remove(ifindex, NULL);
}

int station_add(int ifindex, const struct ether_addr *addr, uint16_t aid, uint16_t ht_cap, uint8_t ht_ampdu,
                const uint8_t ht_mcs[4], const uint8_t *vht_cap) {
	(void) ifindex; (void) addr; (void) aid; (void) ht_cap; (void) ht_ampdu; (void) ht_mcs; (void) vht_cap;
	return 0;
}

int station_del(int ifindex, const struct ether_addr *addr) {
	(void) ifindex;
	(void) addr;
	return 0;
}

void rfc4291_addr(const struct ether_addr *eth, struct in6_addr *in6) {
	(void) eth;
	memset(in6, 0, sizeof(*in6));
}
