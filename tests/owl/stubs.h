#ifndef OWL_TEST_STUBS_H
#define OWL_TEST_STUBS_H

#include <stdint.h>

/* What the stand-ins in stubs.c were asked to do since the last stub_reset(). */
struct stub_record {
	int host_sent;       /* frames handed to awdl0 */
	int host_last_len;
	uint8_t host_last[2048];
	int wlan_sent;       /* frames injected */
	int wlan_last_len;
	int set_channel_calls;
	int set_channel_last;
	int set_channel_invalid; /* asked for a channel number without a frequency */
	int neighbors_added;
	int neighbors_removed;
};

extern struct stub_record stub;

void stub_reset(void);

#endif /* OWL_TEST_STUBS_H */
