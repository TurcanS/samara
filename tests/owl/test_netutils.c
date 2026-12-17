/* Regression test for daemon/netutils.c set_channel(): a channel number without a frequency
 * (15..31) went to the cleanup label before the netlink message existed, and the cleanup
 * freed the uninitialised pointer. OWL calls set_channel with the channel of the current slot
 * of the sync master's sequence, which it copies from whichever peer wins the election (any
 * device in range), unless -I narrows it to our own channel (borrow mode) or -F is given.
 * No netlink socket is needed: the bad channel is refused before any is used. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "netutils.h"
#include "log.h"

/* Leave a recognisable non-NULL pattern where set_channel's locals will live. */
static void __attribute__((noinline)) dirty_stack(void) {
	volatile uint8_t junk[4096];
	for (unsigned i = 0; i < sizeof(junk); i++)
		junk[i] = 0xa5;
}

int main(void) {
	static const int bad[] = {15, 20, 31, -1, 0};
	int failures = 0;
	log_set_quiet(1);
	for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		dirty_stack();
		int err = set_channel(1, bad[i]);
		if (err >= 0) {
			printf("FAIL: set_channel(%d) returned %d\n", bad[i], err);
			failures++;
		}
	}
	printf("set_channel_invalid          %s\n", failures ? "FAIL" : "ok");
	return failures ? 1 : 0;
}
