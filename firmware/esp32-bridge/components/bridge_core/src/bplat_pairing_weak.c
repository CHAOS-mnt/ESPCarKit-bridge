/*
 * bplat_pairing_weak.c - weak default implementations of the pairing hooks
 * of bridge_platform.h: "this platform does not support Host pairing".
 * A platform that supports pairing overrides all four with strong
 * definitions (see the linking note in bridge_platform.h).  With these
 * defaults bridge_init() reports pairing as unavailable (if it was enabled
 * in the config) and the bridge behaves exactly as without the feature.
 */
#include "bridge_platform.h"

__attribute__((weak)) bool bplat_pairing_available(void)
{
    return false;
}

__attribute__((weak)) int bplat_x25519_start(const uint8_t peer_pub[32], uint32_t op)
{
    (void)peer_pub;
    (void)op;
    return -1;
}

__attribute__((weak)) int bplat_pairing_store(const char *psk, size_t psk_len, bool bound)
{
    (void)psk;
    (void)psk_len;
    (void)bound;
    return -1;
}

__attribute__((weak)) void bplat_pairing_state_changed(void)
{
}
