/* Regression test for the peer table's hash map (src/hashmap.c, included here so the test
 * can read the table size). The map hashed peer addresses with SipHash under an all-zero key,
 * so anyone can compute addresses that land in one bucket. Nine of them fill a probe chain
 * (8 slots), and each full chain doubles the table: addresses that agree in their low N hash
 * bits grow it to 2^(N+1) slots (24 bytes each), and every cleanup pass walks all of them,
 * each second. Addresses come from action frames any device in range may send. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hashmap.c" /* from $OWL/src (run.sh -I), the checkout under test */

#define BITS 16
#define WANT 9 /* one more than MAX_CHAIN_LENGTH */

/* Find WANT 6-byte keys whose SipHash under the all-zero key agrees in its low BITS bits. */
static int colliding_keys(uint8_t keys[WANT][6]) {
	static uint8_t found[1 << BITS][WANT][6];
	static uint8_t count[1 << BITS];
	unsigned char zero[siphash24_KEYBYTES] = {0};
	for (uint32_t i = 0; i < (1u << 26); i++) {
		uint8_t k[6] = {0x02, 0x00, (uint8_t) (i >> 24), (uint8_t) (i >> 16), (uint8_t) (i >> 8), (uint8_t) i};
		uint64_t h;
		siphash24((unsigned char *) &h, k, sizeof(k), zero);
		uint32_t b = (uint32_t) h & ((1u << BITS) - 1);
		memcpy(found[b][count[b]], k, 6);
		if (++count[b] == WANT) {
			memcpy(keys, found[b], sizeof(found[b]));
			return 0;
		}
	}
	return -1;
}

int main(void) {
	uint8_t keys[WANT][6];
	int failures = 0;
	if (colliding_keys(keys) < 0) {
		printf("could not find colliding keys\n");
		return 2;
	}
	hashmap_map *m = (hashmap_map *) hashmap_new(6);
	for (int i = 0; i < WANT; i++)
		hashmap_put(m, keys[i], keys[i]);
	printf("table size after %d precomputed addresses: %d slots\n", WANT, m->table_size);
	if (m->table_size > 4096) {
		printf("FAIL: chosen addresses grow the table (seed not random)\n");
		failures++;
	}
	for (int i = 0; i < WANT; i++) {
		any_t v = NULL;
		if (hashmap_get(m, keys[i], &v, 0) != MAP_OK || v != keys[i]) {
			printf("FAIL: key %d not found\n", i);
			failures++;
		}
	}
	hashmap_free(m);
	/* Two maps hash the same key differently (each has its own random key). */
	hashmap_map *a = (hashmap_map *) hashmap_new(6), *b = (hashmap_map *) hashmap_new(6);
	if (!memcmp(a->seed, b->seed, sizeof(a->seed))) {
		printf("FAIL: two maps share a SipHash key\n");
		failures++;
	}
	hashmap_free(a);
	hashmap_free(b);
	printf("hashmap_seed                 %s\n", failures ? "FAIL" : "ok");
	return failures ? 1 : 0;
}
