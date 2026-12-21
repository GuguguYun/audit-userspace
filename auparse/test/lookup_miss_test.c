/* lookup_miss_test.c -- auparse uid/gid lookup miss caching tests */
/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "config.h"
#include <assert.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include "internal.h"
#include "auparse.h"

/* uid 4444 fails with EIO, every other uid and gid has no account */
#define ERROR_UID 4444
static unsigned int pw_calls, pw_error_calls, gr_calls, name_calls;

static int pw_lookup(uid_t uid)
{
	if (uid == ERROR_UID) {
		pw_error_calls++;
		return EIO;
	}
	pw_calls++;
	return 0;
}

struct passwd *__wrap_getpwuid(uid_t uid)
{
	errno = pw_lookup(uid);
	return NULL;
}

int __wrap_getpwuid_r(uid_t uid, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	(void)pwd; (void)buf; (void)buflen;
	*result = NULL;
	return pw_lookup(uid);
}

/* No user names exist either */
int __wrap_getpwnam_r(const char *name, struct passwd *pwd, char *buf,
		      size_t buflen, struct passwd **result)
{
	(void)name; (void)pwd; (void)buf; (void)buflen;
	name_calls++;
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
 * Each id without an account must go to NSS once and still read as
 * unknown(<id>). A lookup error must not be cached, and the cached miss
 * must not make "unknown(<id>)" resolve as a user name.
 * Returns 0 on success, 1 when lookups are repeated, or aborts through
 * assert().
 */
int main(void)
{
	static const char input[] =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=2 "
		"success=yes exit=3 a0=0 a1=0 a2=0 a3=0 items=1 ppid=1 "
		"pid=2 auid=4444 uid=4242 gid=4343 euid=4242 suid=4242 "
		"fsuid=4242 egid=4343 sgid=4343 fsgid=4343 tty=(none) "
		"ses=1 comm=\"x\" exe=\"/x\" key=(null)\n"
		"type=PATH msg=audit(1.001:1): item=0 name=\"/x\" "
		"inode=1 dev=08:01 mode=0100644 ouid=4242 ogid=4343 "
		"rdev=00:00 nametype=NORMAL\n"
		"type=SYSCALL msg=audit(1.002:2): arch=c000003e syscall=2 "
		"success=yes exit=3 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 "
		"pid=2 auid=4444 uid=4242 gid=4343 euid=4242 suid=4242 "
		"fsuid=4242 egid=4343 sgid=4343 fsgid=4343 tty=(none) "
		"ses=1 comm=\"x\" exe=\"/x\" key=(null)\n";
	unsigned int uids = 0, errs = 0, gids = 0;
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, input);

	assert(au != NULL);
	while (auparse_next_event(au) > 0) {
		do {
			if (auparse_first_field(au) <= 0)
				continue;
			do {
				int type = auparse_get_field_type(au);
				const char *raw = auparse_get_field_str(au);
				const char *val = auparse_interpret_field(au);
				char want[32];

				if (type != AUPARSE_TYPE_UID &&
				    type != AUPARSE_TYPE_GID)
					continue;
				assert(raw != NULL && val != NULL);
				snprintf(want, sizeof(want), "unknown(%s)", raw);
				assert(strcmp(val, want) == 0);
				if (type == AUPARSE_TYPE_GID)
					gids++;
				else if (strcmp(raw, "4444") == 0)
					errs++;
				else
					uids++;
			} while (auparse_next_field(au) > 0);
		} while (auparse_next_record(au) > 0);
	}
	assert(uids == 9 && errs == 2 && gids == 9);
	// Asked of NSS, not answered from the cached miss
	assert(lookup_uid_from_name(au, "unknown(4242)") == (uid_t)-1);
	assert(name_calls == 1);
	auparse_destroy(au);

	if (pw_calls != 1 || gr_calls != 1 || pw_error_calls != 2) {
		fprintf(stderr, "uid lookups %u, gid lookups %u, want 1 each; "
			"failing uid lookups %u, want 2\n",
			pw_calls, gr_calls, pw_error_calls);
		return 1;
	}
	return 0;
}
