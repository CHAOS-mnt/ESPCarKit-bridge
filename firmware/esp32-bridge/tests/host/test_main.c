/* Unit test runner: codec, queues, bridge_manager, host sessions, carriers, BLE transport,
 * LE receive credit accounting (components/bluetooth/src/le_rx_acct.c). */
#include <stdlib.h>

#include "host_platform.h"
#include "test_util.h"

int g_test_checks;
int g_test_failures;
const char *g_test_name = "";
static int s_tests;
static int s_failed_tests;

void test_run(const char *name, test_fn_t fn)
{
    int before = g_test_failures;
    int checks = g_test_checks;
    g_test_name = name;
    fn();
    s_tests++;
    if (g_test_failures != before) {
        s_failed_tests++;
        fprintf(stderr, "FAIL %s\n", name);
    } else if (getenv("TEST_VERBOSE")) {
        fprintf(stderr, "ok   %s (%d checks)\n", name, g_test_checks - checks);
    }
}

size_t test_hex(const char *hex, unsigned char *out, size_t cap)
{
    size_t n = 0;
    int hi = -1;
    for (const char *p = hex; *p; p++) {
        int v;
        if (*p >= '0' && *p <= '9') {
            v = *p - '0';
        } else if (*p >= 'a' && *p <= 'f') {
            v = *p - 'a' + 10;
        } else if (*p >= 'A' && *p <= 'F') {
            v = *p - 'A' + 10;
        } else {
            continue;
        }
        if (hi < 0) {
            hi = v;
        } else {
            if (n < cap) {
                out[n] = (unsigned char)(hi << 4 | v);
            }
            n++;
            hi = -1;
        }
    }
    return n;
}

int main(void)
{
    const char *lv = getenv("BRIDGE_LOG");
    g_host_log_level = lv ? atoi(lv) : 0;   /* quiet unless asked */
    suite_proto();
    suite_queue();
    suite_manager();
    suite_session();
    suite_carriers();
    suite_enc();
    suite_le_rx_acct();
    suite_pairing();  /* before suite_ble: see its note on bridge_init() */
    suite_ble();   /* last: its final test calls bridge_init(), which may run once per process */
    printf("unit tests: %d tests, %d checks, %d failed checks, %d failed tests\n", s_tests, g_test_checks,
           g_test_failures, s_failed_tests);
    return g_test_failures ? 1 : 0;
}
