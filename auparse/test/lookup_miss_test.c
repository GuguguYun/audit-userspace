/* lookup_miss_test.c -- auparse uid/gid lookup miss caching tests */
/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"
#include <assert.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include "auparse.h"

static unsigned int pw_calls, gr_calls;

/* Every uid and gid is unknown. Count how often auparse asks. */
struct passwd *__wrap_getpwuid(uid_t uid)
{
	(void)uid;
	pw_calls++;
	return NULL;
}

int __wrap_getpwuid_r(uid_t uid, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	(void)uid; (void)pwd; (void)buf; (void)buflen;
	pw_calls++;
	*result = NULL;
	return 0;
}

int __wrap_getgrgid_r(gid_t gid, struct group *grp, char *buf,
		      size_t buflen, struct group **result)
{
	(void)gid; (void)grp; (void)buf; (void)buflen;
	gr_calls++;
	*result = NULL;
	return 0;
}

/*
 * main - interpret several events that repeat one unknown uid and gid
 *
 * Each id must go to NSS once and still read as unknown(<id>).
 * Returns 0 on success or aborts through assert().
 */
int main(void)
{
	static const char input[] =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=2 "
		"success=yes exit=3 a0=0 a1=0 a2=0 a3=0 items=1 ppid=1 "
		"pid=2 auid=4242 uid=4242 gid=4343 euid=4242 suid=4242 "
		"fsuid=4242 egid=4343 sgid=4343 fsgid=4343 tty=(none) "
		"ses=1 comm=\"x\" exe=\"/x\" key=(null)\n"
		"type=PATH msg=audit(1.001:1): item=0 name=\"/x\" "
		"inode=1 dev=08:01 mode=0100644 ouid=4242 ogid=4343 "
		"rdev=00:00 nametype=NORMAL\n"
		"type=SYSCALL msg=audit(1.002:2): arch=c000003e syscall=2 "
		"success=yes exit=3 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 "
		"pid=2 auid=4242 uid=4242 gid=4343 euid=4242 suid=4242 "
		"fsuid=4242 egid=4343 sgid=4343 fsgid=4343 tty=(none) "
		"ses=1 comm=\"x\" exe=\"/x\" key=(null)\n";
	unsigned int uids = 0, gids = 0;
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, input);

	assert(au != NULL);
	while (auparse_next_event(au) > 0) {
		do {
			if (auparse_first_field(au) <= 0)
				continue;
			do {
				const char *val = auparse_interpret_field(au);
				int type = auparse_get_field_type(au);

				if (type == AUPARSE_TYPE_UID) {
					assert(strcmp(val, "unknown(4242)") == 0);
					uids++;
				} else if (type == AUPARSE_TYPE_GID) {
					assert(strcmp(val, "unknown(4343)") == 0);
					gids++;
				}
			} while (auparse_next_field(au) > 0);
		} while (auparse_next_record(au) > 0);
	}
	auparse_destroy(au);

	assert(uids == 11 && gids == 9);
	if (pw_calls != 1 || gr_calls != 1) {
		fprintf(stderr, "uid lookups %u, gid lookups %u, want 1 each\n",
			pw_calls, gr_calls);
		return 1;
	}
	return 0;
}
