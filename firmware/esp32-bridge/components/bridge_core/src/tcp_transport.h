/*
 * tcp_transport.h - the net thread: TCP carrier of the host sessions
 * (BRIDGE_PROTOCOL.md §2, §4, §8, §9).  Socket handling lives here; the
 * handshake, authentication, framing and session logic is host_session.c.
 *
 * The net thread is the only thread that touches sockets.  It talks to the
 * BT thread exclusively through bridge_link (see bridge_link.h) plus
 * bt_port_post() (net -> BT) and the wake fd (BT -> net).
 */
#ifndef TCP_TRANSPORT_H
#define TCP_TRANSPORT_H

#include <stdint.h>

#include "bridge_link.h"
#include "host_session.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TCPT_MAX_CONNS   2u     /* READY session + one handshaking / closing connection */
#define TCPT_RX_BUF      HS_RX_BUF
#define TCPT_TX_BUF      HS_TX_BUF

/* Bytes tcpt_init() needs for connection buffers. */
#define TCPT_BUF_BYTES   (TCPT_MAX_CONNS * (TCPT_RX_BUF + TCPT_TX_BUF))

/* Initialise transport state.  bufs must be TCPT_BUF_BYTES long and live
   forever.  Called by bridge_init() (BT thread) before the net thread runs. */
void tcpt_init(bridge_link_t *link, const bridge_rtcfg_t *cfg, uint8_t *bufs);

/* Net thread entry point (never returns). */
void tcpt_thread_main(void *arg);

#ifdef __cplusplus
}
#endif

#endif /* TCP_TRANSPORT_H */
