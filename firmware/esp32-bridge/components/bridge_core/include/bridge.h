/*
 * bridge.h - public entry point of bridge_core (RFCOMM <-> Host (BLE, optionally TCP) bridge).
 *
 * Typical use from app_main (which becomes the BT thread):
 *
 *     bridge_config_t cfg;
 *     bridge_config_set_defaults(&cfg);
 *     cfg.psk = token;                 // from NVS / Kconfig
 *     ... btstack_init() / bt_port backend init (must not start the stack yet)
 *     bridge_init(&cfg);               // registers the bt_port callbacks
 *     ... start Wi-Fi / esp_netif
 *     bridge_start_network();          // starts the net thread
 *     ... power on the stack, btstack_run_loop_execute()
 *
 * Threads (docs/FIRMWARE_ARCHITECTURE.md section 3):
 *   BT thread  - runs the Bluetooth stack's run loop; every bt_port callback
 *                and therefore all of bridge_manager runs here.
 *   net thread - created by bridge_start_network(); owns every socket.
 *
 * Memory: bridge_init() allocates every buffer once with malloc (about
 * b2h_capacity + h2b_capacity + cmd_queue_len * 44 + 2 * 5248 bytes with
 * the defaults, ~27 KiB; with ble_enable another 5248 + ble_rx_buffer =
 * 6784 bytes); nothing is allocated afterwards.
 *
 * BLE carrier (ble_enable): it runs entirely on the BT thread; bridge_init()
 * registers it and calls bt_le_port_start() (may precede the backend's
 * initialisation).  It works without the net thread, i.e. without Wi-Fi.
 */
#ifndef BRIDGE_H
#define BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What to do with a pairing confirmation when HOST_CONFIRMS is set but no
   host session can answer it (BRIDGE_PROTOCOL.md §5.6). */
typedef enum {
    BRIDGE_NOHOST_ACCEPT_IN_PAIRING_MODE = 0,  /* default: accept iff pairing mode is on */
    BRIDGE_NOHOST_REJECT = 1,
    BRIDGE_NOHOST_ACCEPT = 2
} bridge_nohost_policy_t;

/* bridge_config_t.rfcomm_tx_max_chunk: default, and the smallest non-zero
   value (the RFCOMM minimum frame size N1). */
#define BRIDGE_RFCOMM_TX_MAX_CHUNK_DEFAULT 358u
#define BRIDGE_RFCOMM_TX_MAX_CHUNK_MIN     23u

/* bridge_config_t.ble_rx_buffer: default and range.  The minimum is
   BT_LE_PORT_RX_MTU + BT_LE_PORT_RX_CREDIT_BYTES - 1 = 492 + 247 - 1: up to
   one largest SDU minus a byte can be received but not yet delivered, and
   the peer must still be able to get one more credit to finish it, however
   finely it segments (bt_le_port.h; checked at compile time in
   ble_transport.c).  The maximum only bounds the RAM. */
#define BRIDGE_BLE_RX_BUFFER_DEFAULT 1536u
#define BRIDGE_BLE_RX_BUFFER_MIN     738u
#define BRIDGE_BLE_RX_BUFFER_MAX     16384u

/* Pairing mode at boot (FIRMWARE_ARCHITECTURE.md §6). */
typedef enum {
    BRIDGE_BOOT_PAIRING_NEVER = 0,
    BRIDGE_BOOT_PAIRING_IF_NO_BONDS = 1,  /* default */
    BRIDGE_BOOT_PAIRING_ALWAYS = 2
} bridge_boot_pairing_t;

typedef struct {
    /* ---- TCP server (net thread) ---- */
    uint16_t tcp_port;                 /* 7654 */
    uint32_t bind_ipv4;                /* host byte order; 0 = INADDR_ANY */
    const char *psk;                   /* access token (UTF-8), copied at init; max 128 bytes */
    bool auth_required;                /* true; false only for explicit dev builds */
    /* ---- Session encryption (BRIDGE_PROTOCOL.md §4.6; both carriers) ----
       encryption_enable: a session is encrypted iff the host's HELLO asks for
       it (flags bit0) and this is true; HELLO_ACK then carries ENCRYPTED.
       Hosts that do not ask get a plaintext session exactly as before.
       encryption_required: HELLOs without the request bit are refused with
       ERROR(ENCRYPTION_REQUIRED).  Rules (fail closed): encryption_required
       without encryption_enable, or without auth_required, is invalid
       (bridge_config_validate() fails).  Without authentication there is no
       PSK, hence no encryption: with auth_required == false and
       encryption_required == false, bridge_init() quietly turns
       encryption_enable off (sessions stay plaintext). */
    bool encryption_enable;            /* true */
    bool encryption_required;          /* false */
    uint16_t idle_timeout_s;           /* 15; 0 = disabled (sent in HELLO_ACK) */
    uint32_t handshake_timeout_ms;     /* 5000 */
    uint32_t write_stall_timeout_ms;   /* 10000: pending TX but no byte written */
    uint32_t close_linger_ms;          /* 1000: drain time after a fatal ERROR */
    uint32_t net_task_stack;           /* 6144 bytes */
    int net_task_priority;             /* 5 (FreeRTOS); 0 = platform default */
    uint32_t tcp_sndbuf;               /* 0 = stack default; SO_SNDBUF for host connections (tests) */
    uint32_t tcp_rcvbuf;               /* 0 = stack default; SO_RCVBUF for host connections (tests) */
    uint16_t tcp_write_chunk;          /* 0 = no limit; max bytes per send() (tests: exercise reassembly) */

    /* ---- BLE carrier (BRIDGE_PROTOCOL.md §14; ble_transport.c, BT thread) ----
       Host sessions over one LE L2CAP channel, same handshake / auth /
       timeouts as TCP.  Needs a backend built with BLE support (device:
       CONFIG_BRIDGE_BLE_ENABLE); bridge_init() starts it via bt_le_port_start().
       Never together with auth_required == false (BRIDGE_PROTOCOL.md §14.5):
       bridge_config_validate() accepts the combination, but bridge_init()
       then logs an error and runs without the BLE carrier (TCP unaffected). */
    bool ble_enable;                   /* false */
    /* 1536: bytes of the channel's stream held while the session pauses
       reading (backpressure); the receive window reported to the backend is
       the free part of it.  BRIDGE_BLE_RX_BUFFER_MIN..MAX. */
    uint16_t ble_rx_buffer;

    /* ---- Buffers (allocated once in bridge_init) ----
       Capacities are at most 65535 bytes: the Status Body reports them as u16
       (BRIDGE_PROTOCOL.md §7).  The fields are wider than that only so that
       bridge_init() can reject a too-large value instead of it wrapping. */
    uint32_t b2h_capacity;             /* 8192: Bridge->Host frame queue, <= 65535 */
    uint32_t b2h_event_reserve;        /* 1024: part of b2h that DATA may not use */
    uint32_t h2b_capacity;             /* 8192: Host->Bridge DATA ring, <= 65535 */
    uint8_t cmd_queue_len;             /* 8 entries */

    /* ---- RFCOMM channel parameters of the Bluetooth backend ----
       Must equal what the backend actually uses (on the device: the
       rfcomm_initial_credits / rfcomm_max_frame_size of bt_backend_config_t).
       The backend grants the initial credits by itself while the channel is
       set up, outside bridge_manager's credit formula, so their b2h space is
       reserved before a channel is accepted or a connect is started
       (FIRMWARE_ARCHITECTURE.md §4).  bridge_init() requires
       rfcomm_initial_credits * (8 + rfcomm_max_frame) <= b2h_capacity - b2h_event_reserve
       (one DATA frame per credit while rfcomm_max_frame <= 1024). */
    uint8_t rfcomm_initial_credits;    /* 4 */
    uint16_t rfcomm_max_frame;         /* 1012: upper bound of the RFCOMM MTU (frame size) */
    /* 358: largest RFCOMM frame payload the bridge SENDS (host -> phone): each
       bt_port_rfcomm_send() carries at most min(negotiated MTU, this) bytes.
       0 = no limit beyond the MTU; otherwise >= 23 (RFCOMM minimum frame
       size).  Only the transmit direction is affected: received frames,
       credits and the MTU reported to the host (Status Body rfcomm_mtu) are
       unchanged.  Default 358 because on the ESP32 RFCOMM frames with more
       than 358 data bytes (anything needing a baseband packet larger than
       2-DH3) were observed never to be acknowledged on air, wedging the link. */
    uint16_t rfcomm_tx_max_chunk;

    /* ---- BT policy (bridge_manager, BT thread) ---- */
    uint32_t connect_guard_ms;         /* 30000: outgoing RFCOMM connect guard */
    /* 10000: the net thread has stopped reading TCP because h2b is full and no
       byte was sent to RFCOMM for this long -> RFCOMM_CLOSED(TX_STALL).  Must
       be smaller than idle_timeout_s (when that is non-zero), BRIDGE_PROTOCOL.md §8.4. */
    uint32_t tx_stall_timeout_ms;
    uint32_t pairing_confirm_timeout_ms; /* 25000: HOST_CONFIRMS auto-reject */
    uint32_t rfcomm_close_guard_ms;    /* 10000: backend must confirm a close within this */
    uint32_t stats_log_interval_ms;    /* 30000; 0 = no periodic stats log */
    uint8_t boot_pairing;              /* bridge_boot_pairing_t, default IF_NO_BONDS */
    uint16_t boot_pairing_timeout_s;   /* 300 */
    bool boot_connectable;             /* true: page scan on at start */
    uint8_t nohost_policy;             /* bridge_nohost_policy_t */

    /* ---- Identity ---- */
    const char *bridge_name;           /* NULL = bt_port_get_local_name() at init; copied */
    uint8_t fw_version[3];             /* major, minor, patch (HELLO_ACK) */

    /* ---- Host pairing (BRIDGE_PROTOCOL.md §4.5; bridge_pairing_* below) ----
       Pairing is supported only if pairing_enable, auth_required and
       bplat_pairing_available() are all true (bridge_init() logs why not);
       otherwise HELLO_ACK carries neither pairing flag and PAIR_REQUEST is an
       unknown handshake frame (UNEXPECTED_MESSAGE), exactly as before.
       `psk` above stays the PSK in effect at start; a pairing or
       bridge_pairing_clear_binding() replaces it at run time (after
       bplat_pairing_store() persisted the new one; the core then wipes its
       own copy of the old token - the caller's string is its own). */
    bool pairing_enable;               /* false */
    /* The bridge is bound (§4.5 "已绑定"): some host has authenticated on it
       successfully before - by pairing or by a normal AUTH with `psk` - or
       the token was configured at build time.  Pass the "bound" mark the
       platform last stored through bplat_pairing_store() (OR "token
       configured at build time").  Decides the auto-open below.  At run time
       the core sets it on a pairing commit AND on the first successful
       normal AUTH of an unbound bridge (persisted first with
       bplat_pairing_store(psk unchanged, bound = true)), and clears it in
       bridge_pairing_clear_binding(). */
    bool pairing_bound;                /* false */
    /* Window opened by bridge_init() on an UNBOUND bridge with pairing
       supported (§4.5: default 5 min); 0 = none.  This automatic window
       closes as soon as the bridge becomes bound (a pairing, or the first
       successful normal AUTH); windows opened later through
       bridge_pairing_open_window() / _clear_binding() are not affected by a
       normal AUTH. */
    uint32_t pairing_auto_open_ms;     /* 300000 */
} bridge_config_t;

/* Fill cfg with the documented defaults (psk = NULL, auth_required = true).
   Any thread. */
void bridge_config_set_defaults(bridge_config_t *cfg);

/* Check cfg the way bridge_init() does (logs the reason on failure).
   Returns 0 if valid, -1 otherwise.  Any thread; no side effects. */
int bridge_config_validate(const bridge_config_t *cfg);

/* Allocate and initialise everything (shared link, manager state, transport
   state), copy the strings from cfg and register the bt_port callbacks.
   Thread: the BT thread, before the Bluetooth stack starts delivering
   callbacks; call exactly once.  Returns 0 on success, -1 on invalid
   configuration (logged, see bridge_config_validate()), -2 on allocation /
   platform failure.
   With auth_required and no PSK the call fails (-1). */
int bridge_init(const bridge_config_t *cfg);

/* Start the net thread (listening socket, select loop).  Thread: any, after
   bridge_init() succeeded and once lwIP / the socket layer is initialised
   (Wi-Fi does not need to be associated: the socket binds INADDR_ANY and
   keeps working across Wi-Fi reconnects).  Call once.  Returns 0 on
   success. */
int bridge_start_network(void);

/* Snapshot of a few counters for diagnostics (LED, console).  Any thread. */
typedef struct {
    bool host_attached;      /* a host session is READY */
    uint16_t session_id;     /* current RFCOMM session, 0 = none */
    uint32_t rx_bytes;       /* RFCOMM -> host */
    uint32_t tx_bytes;       /* host -> RFCOMM */
    uint32_t dropped_bytes;  /* host DATA dropped for a stale session id */
    uint32_t b2h_used;
    uint32_t h2b_used;
    uint32_t host_sessions;  /* host sessions that reached READY since boot */
} bridge_stats_t;

void bridge_get_stats(bridge_stats_t *out);

/* ------------------------------------------------------------------------ */
/* Host pairing (BRIDGE_PROTOCOL.md §4.5)                                   */
/* ------------------------------------------------------------------------ */
/*
 * The pairing state (window, bound mark, the PSK in effect, the one pairing
 * in progress) lives in the core, under the bridge mutex; both carriers and
 * these functions see one truth.  Every function here may be called from ANY
 * thread after bridge_init() succeeded (before: no-ops / errors), never from
 * inside a bplat_* hook except bridge_pairing_get_state() (allowed in
 * bplat_pairing_state_changed()) and bridge_pairing_x25519_done() (allowed in
 * bplat_x25519_start()).  None of them blocks, except
 * bridge_pairing_clear_binding() (bplat_pairing_store()).  Every change of
 * window / bound is announced through bplat_pairing_state_changed()
 * (in_progress: see below).  Platform hooks: bridge_platform.h.
 */

typedef struct {
    bool supported;            /* pairing_enable && auth_required && platform hooks present */
    /* §4.5 "已绑定": true once any host authenticated successfully (pairing
       commit, or the first normal AUTH - after its bplat_pairing_store()
       succeeded), or from bridge_config_t.pairing_bound; false after
       bridge_pairing_clear_binding().  A normal AUTH changes the window only
       when it binds the bridge while the automatic window of bridge_init()
       is open: that window closes (bridge_config_t.pairing_auto_open_ms). */
    bool bound;
    bool window_open;          /* PAIR_REQUEST is accepted now (HELLO_ACK PAIRING_OPEN, mDNS pair=1, BLE flag) */
    uint32_t window_remaining_ms; /* 0 when closed */
    /* The single pairing slot is unavailable right now, for any reason: a
       pairing holds it (PAIR_REQUEST accepted, not yet ended), the platform
       X25519 computation of a pairing whose connection already closed has
       not reported back yet (bridge_pairing_x25519_done(); at most 10 s), or
       a PSK store is running.  While true a PAIR_REQUEST is refused even with
       the window open.  Changes of this flag alone are NOT announced through
       bplat_pairing_state_changed(). */
    bool in_progress;
} bridge_pairing_state_t;

/* Snapshot of the pairing state (all false / 0 before bridge_init()). */
void bridge_pairing_get_state(bridge_pairing_state_t *out);

/* Open the window for duration_ms (> 0) from now, replacing the deadline of
   a window that is already open (short press: 60000).  Returns 0, or -1 if
   pairing is not supported or duration_ms is 0.  Expiry is the core's job:
   the window closes at the deadline (PAIR_REQUEST is refused from then on)
   and bplat_pairing_state_changed() follows within one manager tick. */
int bridge_pairing_open_window(uint32_t duration_ms);

/* Close the window now (no-op if closed).  A pairing already accepted (its
   PAIR_REQUEST came while the window was open) is not aborted: it is bounded
   by the 5 s handshake timeout. */
void bridge_pairing_close_window(void);

/* Long press (§4.5 "清除绑定"): make new_psk (the fresh random token the
   platform generated, NUL-terminated, 1..128 bytes) the PSK, mark the bridge
   unbound, open the window for window_ms (0 = leave it as it is), abort a
   pairing in progress, and end the READY host session with
   ERROR(AUTH_FAILED) (its PSK is revoked; any reconnect with it gets
   AUTH_FAILED as well).  Persists through bplat_pairing_store(new_psk, false)
   on the calling thread BEFORE anything changes.  Returns 0 on success;
   -1: pairing not supported / bad token; -2: another PSK store is running
   right now (a pairing commit, or the bound mark of the first successful
   AUTH) - nothing changed, call again shortly (one flash write); -3: the
   store failed - nothing changed except that a pairing in progress was
   aborted.  A handshake that verified its AUTH against the old PSK but has
   not become the host session yet ends with ERROR(AUTH_FAILED). */
int bridge_pairing_clear_binding(const char *new_psk, uint32_t window_ms);

/* Completion of bplat_x25519_start(op): rc 0 = own_pub / shared valid (both
   32 bytes, copied before return; the caller wipes its copies), otherwise
   failure (pointers may be NULL).  ANY thread, including from inside
   bplat_x25519_start().  It only records the result and wakes the carrier
   that owns the pairing; the session continues on its own thread.  A result
   for an op the core no longer waits for (session closed / timed out /
   aborted) is ignored. */
void bridge_pairing_x25519_done(uint32_t op, int rc, const uint8_t *own_pub, const uint8_t *shared);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_H */
