/* lol_order_test.c -- event assembly order and scaling tests */
/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "config.h"
#include <assert.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "common.h"
#include "libaudit.h"

time_t start_time;
time_t end_time;
static unsigned long last_record_calls;

/*
 * audit_strsplit - split audit fields at spaces for the parser test fixture
 * @s: string to begin splitting, or NULL to continue
 *
 * Returns: The next field, or NULL at the end of the string.
 */
char *audit_strsplit(char *s)
{
	static char *next;
	char *field;

	if (s)
		next = s;
	if (next == NULL)
		return NULL;
	while (*next == ' ')
		next++;
	if (*next == '\0') {
		next = NULL;
		return NULL;
	}
	field = next;
	next = strchr(next, ' ');
	if (next)
		*next++ = '\0';
	return field;
}

/*
 * audit_name_to_msg_type - map the record names this fixture uses
 * @name: audit record type name
 *
 * Returns: The record type.
 */
int audit_name_to_msg_type(const char *name)
{
	if (strcmp(name, "PATH") == 0)
		return AUDIT_PATH;
	if (strcmp(name, "EOE") == 0)
		return AUDIT_EOE;
	if (strcmp(name, "USER") == 0)
		return AUDIT_USER;
	return AUDIT_SYSCALL;
}

/*
 * counted_is_last_record - USER and EOE end an event; count the calls
 * @type: audit record type
 *
 * common.h declares audit_is_last_record() const, so the calls made by
 * ausearch-lol.c are renamed to this function, which may count them.
 *
 * Returns: Non-zero for AUDIT_USER and AUDIT_EOE.
 */
static int counted_is_last_record(int type)
{
	last_record_calls++;
	return type == AUDIT_USER || type == AUDIT_EOE;
}

#define audit_is_last_record counted_is_last_record
#include "../ausearch-string.c"
#include "../ausearch-avc.c"
#include "../ausearch-llist.c"
#include "../ausearch-lol.c"
#undef audit_is_last_record

/*
 * drain - take every ready event, the way ausearch does after each record
 * @lo: table to drain
 * @out: buffer receiving "<serial><node>-<records>" per event
 * @size: size of out
 */
static void drain(lol *lo, char *out, size_t size)
{
	llist *l;

	while ((l = get_ready_event(lo))) {
		size_t len = strlen(out);

		snprintf(out + len, size - len, "%s%lu%s-%u", len ? " " : "",
			 l->e.serial, l->e.node ? l->e.node : "", l->cnt);
		list_clear(l);
		free(l);
	}
}

/*
 * test_order - interleaved, late, out of order and per-node records
 *
 * The expected string is what the linear scan implementation produced.
 * " /" marks where complete_all_events, as used for checkpoints, stops
 * and terminate_all_events takes over.
 *
 * Returns: None. Failures abort through assert().
 */
static void test_order(void)
{
	static const char *input[] = {
		// one record event, nothing older, comes out at once
		"type=USER msg=audit(50.000:100): a",
		"type=SYSCALL msg=audit(100.000:1): a",
		"type=SYSCALL msg=audit(100.000:2): a",
		"type=PATH msg=audit(100.000:1): a",
		// one record event, has to wait for the older ones
		"type=USER msg=audit(100.500:3): a",
		"type=PATH msg=audit(100.000:2): a",
		// EOE without an event is dropped
		"type=EOE msg=audit(100.000:9): ",
		// same time stamp on another node is another event
		"node=b type=SYSCALL msg=audit(100.000:1): a",
		// older than every open event
		"type=SYSCALL msg=audit(99.000:4): a",
		// times out every event of second 100 and before
		"type=SYSCALL msg=audit(102.000:5): a",
		// event 1 is gone, this starts a new one
		"type=PATH msg=audit(100.000:1): a",
		"type=EOE msg=audit(102.000:5): ",
		"type=SYSCALL msg=audit(105.000:6): a",
		"type=EOE msg=audit(105.000:6): ",
		// no EOE, so only terminate_all_events completes it
		"type=SYSCALL msg=audit(105.000:7): a",
	};
	char out[256] = "";
	char buf[128];
	unsigned int i;
	lol lo;

	lol_create(&lo);
	lol_set_eoe_timeout(2);
	for (i = 0; i < sizeof(input) / sizeof(input[0]); i++) {
		snprintf(buf, sizeof(buf), "%s\n", input[i]);
		if (lol_add_record(&lo, buf))
			drain(&lo, out, sizeof(out));
		if (i == 0)
			assert(strcmp(out, "100-1") == 0);
	}
	assert(strcmp(out, "100-1 4-1 1-2 1b-1 2-2 3-1 1-1 5-2") == 0);
	complete_all_events(&lo);
	drain(&lo, out, sizeof(out));
	strncat(out, " /", sizeof(out) - strlen(out) - 1);
	terminate_all_events(&lo);
	drain(&lo, out, sizeof(out));
	lol_clear(&lo);

	if (strcmp(out, "100-1 4-1 1-2 1b-1 2-2 3-1 1-1 5-2 6-2 / 7-1")) {
		fprintf(stderr, "order: %s\n", out);
		assert(0);
	}
}

/*
 * test_scale - many events in flight at once
 *
 * Every event stays open, as on a busy system within the end of event
 * timeout. Adding an event must not look at every open event again,
 * which used to make this quadratic. The second records come in another
 * order and the events must still come out whole and sorted by time.
 *
 * Returns: None. Failures abort through assert().
 */
static void test_scale(void)
{
	enum { N = 20000 };
	char buf[128];
	unsigned int i, out = 0;
	event prev = { 0 };
	llist *l;
	lol lo;

	lol_create(&lo);
	lol_set_eoe_timeout(2);
	last_record_calls = 0;
	for (i = 0; i < N; i++) {
		snprintf(buf, sizeof(buf),
			 "type=SYSCALL msg=audit(%u.%03u:%u): a\n",
			 1000 + i % 2, (i * 7919) % 1000, i + 1);
		assert(lol_add_record(&lo, buf) == 1);
		assert(get_ready_event(&lo) == NULL);
	}
	if (last_record_calls < N || last_record_calls > 2 * N) {
		fprintf(stderr, "audit_is_last_record called %lu times for %d "
			"events\n", last_record_calls, N);
		assert(0);
	}
	for (i = 0; i < N; i++) {
		unsigned int k = (i * 7919) % N;

		snprintf(buf, sizeof(buf),
			 "type=PATH msg=audit(%u.%03u:%u): a\n",
			 1000 + k % 2, (k * 7919) % 1000, k + 1);
		assert(lol_add_record(&lo, buf) == 1);
	}
	terminate_all_events(&lo);
	while ((l = get_ready_event(&lo))) {
		assert(l->cnt == 2);
		if (out)
			assert(compare_event_time(&prev, &l->e) < 0);
		prev = l->e;
		out++;
		list_clear(l);
		free(l);
	}
	assert(out == N);
	lol_clear(&lo);
}

int main(void)
{
	test_order();
	test_scale();
	return 0;
}
