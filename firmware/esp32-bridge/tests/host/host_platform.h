/* Knobs of the Linux implementation of bridge_platform.h (tests / sim). */
#ifndef HOST_PLATFORM_H
#define HOST_PLATFORM_H

#include <stdint.h>

#include "bridge_platform.h"

/* Messages above this level are not printed (default INFO). */
extern volatile int g_host_log_level;
/* Values returned by the heap / RSSI functions. */
extern volatile uint32_t g_host_free_heap;
extern volatile uint32_t g_host_min_free_heap;
extern volatile int8_t g_host_wifi_rssi;

/* Unit-test seam: when non-NULL, called by bplat_mutex_unlock() after the
   mutex is released, i.e. at every point where another thread could take
   the lock.  The single-threaded unit tests use it to run "net thread"
   steps between two critical sections of the code under test (deterministic
   interleaving).  Never set in bridge_sim. */
extern void (*volatile g_host_unlock_hook)(void);

/* Unit-test seam: when non-NULL, bplat_now_ms() returns its value (an
   injected clock for code that reads the time itself, e.g. the BLE
   transport).  Never set in bridge_sim. */
extern uint64_t (*volatile g_host_now_hook)(void);

/* Unit-test seam: non-zero makes bplat_chachapoly_seal() fail (platform AEAD
   failure, §4.6).  Never set in bridge_sim. */
extern volatile int g_host_aead_fail;

#endif
