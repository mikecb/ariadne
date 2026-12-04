// The protocol of the symmetric probe test programs (symlibs_test.go): each
// says "ready" and waits for a line on stdin; then sets up a known number
// of ciphers through continuously probed functions (continuous) and says
// "done"; then, told again, spends about three seconds in functions only
// probed in sampling windows (sampled) and says "done"; then waits for
// stdin to close.
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static void check(int ok, const char *what) {
	if (!ok) {
		fprintf(stderr, "%s failed\n", what);
		exit(1);
	}
}

static void wait_line(void) {
	char line[64];
	if (!fgets(line, sizeof(line), stdin))
		exit(1);
}

static void say(const char *s) {
	printf("%s\n", s);
	fflush(stdout);
}

static void setup(void);
static void continuous(void);
static void sampled(void);

int main(void) {
	setup();
	say("ready");
	wait_line();
	continuous();
	say("done");
	wait_line();
	time_t end = time(NULL) + 3;
	while (time(NULL) < end) {
		sampled();
		struct timespec ts = {0, 5 * 1000 * 1000};
		nanosleep(&ts, NULL);
	}
	say("done");
	wait_line();
	return 0;
}
