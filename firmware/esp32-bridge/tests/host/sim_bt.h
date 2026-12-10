/* Simulated Bluetooth backend (bt_port.h) with one simulated phone, for
   bridge_sim.  Mirrors the phone model of tools/mock_bridge.py. */
#ifndef SIM_BT_H
#define SIM_BT_H

#include <stdbool.h>
#include <stdint.h>

#define SIM_MAX_SERVICES 8

enum { SIM_ECHO = 0, SIM_SINK = 1, SIM_SOURCE = 2 };
enum { SIM_FAIL_NONE = 0, SIM_FAIL_PAGE_TIMEOUT, SIM_FAIL_AUTH, SIM_FAIL_SDP_NOT_FOUND,
       SIM_FAIL_RFCOMM_REFUSED, SIM_FAIL_HANG };

typedef struct {
    char name[249];
    uint8_t local_addr[6];
    uint8_t server_channel;
    uint16_t mtu;
    uint8_t initial_credits;
    double connect_delay_s;
    bool connectable;
    /* phone */
    uint8_t phone_addr[6];
    char phone_name[64];
    int phone_mode;
    double phone_rx_rate;        /* < 0 = unlimited, 0 = stalled */
    double phone_tx_rate;
    uint32_t phone_buffer;
    int nservices;
    uint8_t service_uuid[SIM_MAX_SERVICES][16];
    uint8_t service_channel[SIM_MAX_SERVICES];
    uint32_t phone_numeric;
    bool phone_show_numeric;
    double phone_auto_connect_s; /* < 0 = off */
    bool phone_bonded;           /* start with the phone in the bond list */
    int fail_next;               /* failure injected into the next RFCOMM_CONNECT */
    int fail_count;              /* ...for this many connects (-1 = all) */
} sim_cfg_t;

void sim_cfg_defaults(sim_cfg_t *c);
/* Before bridge_init (it registers the callbacks with this backend). */
void sim_bt_init(const sim_cfg_t *c);
/* The BT thread: never returns unless "quit" was entered (returns then). */
void sim_bt_run(void);
/* Any thread: queue a console command for the BT thread. */
void sim_bt_command(const char *line);

int sim_parse_failure(const char *s);
bool sim_parse_addr(const char *s, uint8_t out[6]);
bool sim_parse_uuid(const char *s, uint8_t out[16]);

#endif
