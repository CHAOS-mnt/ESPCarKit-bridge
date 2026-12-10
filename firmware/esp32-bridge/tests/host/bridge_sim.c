/*
 * bridge_sim - the real bridge_core (tcp_transport + bridge_manager) on Linux
 * with a simulated Bluetooth backend (sim_bt.c).  Option names follow
 * tools/mock_bridge.py so that tools/host_test.py runs identically against
 * both.  The main thread is the BT thread (like app_main on the device).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bridge.h"
#include "bridge_platform.h"
#include "host_platform.h"
#include "sim_bt.h"

static const char *USAGE =
    "usage: bridge_sim [options]\n"
    "Runs bridge_core (the firmware's TCP transport and bridge manager) against a\n"
    "simulated Bluetooth controller with one phone.  Options mirror tools/mock_bridge.py.\n"
    "\n"
    "network:\n"
    "  --bind ADDR               listen address (default 0.0.0.0)\n"
    "  --port N                  TCP port (default 7654)\n"
    "  --tcp-sndbuf N            SO_SNDBUF for host connections (makes backpressure visible sooner)\n"
    "  --tcp-rcvbuf N            SO_RCVBUF for host connections\n"
    "  --write-chunk N           send at most N bytes per TCP write (exercises client reassembly)\n"
    "authentication:\n"
    "  --psk TOKEN               access token (default: env EBRIDGE_PSK, else a random one is printed)\n"
    "  --no-auth                 development mode: AUTH_REQUIRED = 0\n"
    "  --no-encryption           never encrypt sessions (HELLO_ACK never sets ENCRYPTED; protocol 4.6)\n"
    "  --require-encryption      refuse HELLOs without the ENCRYPTION request (ERROR ENCRYPTION_REQUIRED)\n"
    "bridge:\n"
    "  --name NAME               bridge / Bluetooth name (default \"ESP32 Bridge\")\n"
    "  --local-addr ADDR         the bridge's BD_ADDR (default 24:0A:C4:00:00:01)\n"
    "  --fw-version X.Y.Z        reported in HELLO_ACK (default 0.1.0)\n"
    "  --server-channel N        RFCOMM server channel (0 = none, default 1)\n"
    "  --idle-timeout S          idle timeout in s (0 = off, default 15)\n"
    "  --handshake-timeout S     (default 5)\n"
    "  --write-stall-timeout S   (default 10)\n"
    "  --tx-stall-timeout S      (default 10; must be < --idle-timeout unless that is 0)\n"
    "  --confirm-timeout S       HOST_CONFIRMS auto-reject (default 25)\n"
    "  --connect-guard-timeout S RFCOMM_CONNECT guard (default 30)\n"
    "  --close-guard-timeout S   backend close confirmation guard (default 10)\n"
    "  --connect-delay S         simulated duration of each connection stage (default 0.05)\n"
    "  --b2h-buffer N            Bridge->Host buffer (default 8192, max 65535)\n"
    "  --h2b-buffer N            Host->Bridge buffer (default 8192, max 65535)\n"
    "  --event-reserve N         part of the B->H buffer only events may use (default 1024)\n"
    "  --cmd-queue N             command queue entries (default 8)\n"
    "  --close-linger S          how long a connection drains after a fatal ERROR (default 1)\n"
    "  --mtu N                   simulated RFCOMM MTU (default 990); also the bridge's rfcomm_max_frame\n"
    "  --tx-max-chunk N          max bytes per RFCOMM frame the bridge sends (default 358; 0 = up to the\n"
    "                            MTU; 1..22 are rejected)\n"
    "  --initial-credits N       credits granted when a channel opens (default 1); also the bridge's\n"
    "                            rfcomm_initial_credits (N x (8 + mtu) must fit the B->H data space)\n"
    "  --not-connectable         start with page scan disabled\n"
    "  --no-host-pairing accept|reject   HOST_CONFIRMS policy without host (default accept)\n"
    "  --boot-pairing never|if-no-bonds|always  (default never: like the mock)\n"
    "  --wifi-rssi N             fake wifi_rssi (default -55)\n"
    "  --bonds-file PATH         accepted for CLI compatibility, ignored (bonds in memory)\n"
    "simulated phone:\n"
    "  --phone-addr ADDR         (default AA:BB:CC:DD:EE:FF)\n"
    "  --phone-name NAME\n"
    "  --phone-mode echo|sink|source   (default echo)\n"
    "  --phone-rx-rate B/s       bytes/s the phone accepts (0 = stalled; default unlimited)\n"
    "  --phone-tx-rate B/s       bytes/s the phone sends (default unlimited)\n"
    "  --phone-buffer N          echo backlog limit (default 8192)\n"
    "  --phone-service UUID=CH   SDP record of the phone (repeatable; default iAP2=1)\n"
    "  --phone-numeric N         numeric comparison value (default 123456)\n"
    "  --phone-just-works        SHOW_NUMERIC = 0\n"
    "  --phone-auto-connect S    phone connects S seconds after each host becomes READY\n"
    "  --phone-bonded            start with the phone bonded (the mock uses --bonds-file for this);\n"
    "                            an unbonded phone cannot connect while pairing mode is off\n"
    "  --connect-fail KIND[:N]   inject page_timeout|auth_failure|sdp_not_found|rfcomm_refused|hang\n"
    "                            into the next N (default 1, -1 = all) RFCOMM_CONNECTs\n"
    "misc:\n"
    "  --no-console              do not read commands from stdin\n"
    "  --log-level N             1 error .. 5 verbose (default 3)\n"
    "  -v, --verbose             --log-level 4\n"
    "\n"
    "Console (stdin): status | phone connect|disconnect|pair | phone send HEX |\n"
    "  phone mode M | phone rate rx|tx B/s|off | acl drop [reason] | bt off|init|working|error |\n"
    "  fail KIND|none | bonds [clear] | quit\n"
    "\n"
    "Known differences from tools/mock_bridge.py: no 'kick' console command; --bonds-file is\n"
    "ignored (bonds live in memory); --port 0 is not supported; pairing is always numeric\n"
    "comparison through bt_port (bridge_manager decides), RFCOMM credits are real credits.\n";

enum {
    O_BIND = 256, O_PORT, O_SNDBUF, O_RCVBUF, O_WCHUNK, O_PSK, O_NOAUTH, O_NAME, O_LOCAL, O_FW, O_SCH,
    O_IDLE, O_HS, O_WSTALL, O_TXSTALL, O_CONFIRM, O_GUARD, O_CLOSEGUARD, O_DELAY, O_B2H, O_H2B, O_RES,
    O_CMDQ, O_LINGER, O_MTU, O_TXCHUNK, O_CRED, O_NOTCONN, O_NOHOST, O_BOOTPAIR, O_RSSI, O_BONDS, O_PADDR, O_PNAME, O_PMODE,
    O_PRX, O_PTX, O_PBUF, O_PSVC, O_PNUM, O_PJW, O_PAUTO, O_PBONDED, O_FAIL, O_NOCONSOLE, O_LOG, O_HELP,
    O_NOENC, O_REQENC
};

static const struct option OPTS[] = {
    { "bind", required_argument, 0, O_BIND }, { "port", required_argument, 0, O_PORT },
    { "tcp-sndbuf", required_argument, 0, O_SNDBUF }, { "tcp-rcvbuf", required_argument, 0, O_RCVBUF },
    { "write-chunk", required_argument, 0, O_WCHUNK }, { "psk", required_argument, 0, O_PSK },
    { "no-auth", no_argument, 0, O_NOAUTH }, { "name", required_argument, 0, O_NAME },
    { "no-encryption", no_argument, 0, O_NOENC }, { "require-encryption", no_argument, 0, O_REQENC },
    { "local-addr", required_argument, 0, O_LOCAL }, { "fw-version", required_argument, 0, O_FW },
    { "server-channel", required_argument, 0, O_SCH }, { "idle-timeout", required_argument, 0, O_IDLE },
    { "handshake-timeout", required_argument, 0, O_HS }, { "write-stall-timeout", required_argument, 0, O_WSTALL },
    { "tx-stall-timeout", required_argument, 0, O_TXSTALL }, { "confirm-timeout", required_argument, 0, O_CONFIRM },
    { "connect-guard-timeout", required_argument, 0, O_GUARD },
    { "close-guard-timeout", required_argument, 0, O_CLOSEGUARD },
    { "connect-delay", required_argument, 0, O_DELAY }, { "b2h-buffer", required_argument, 0, O_B2H },
    { "h2b-buffer", required_argument, 0, O_H2B }, { "event-reserve", required_argument, 0, O_RES },
    { "cmd-queue", required_argument, 0, O_CMDQ }, { "close-linger", required_argument, 0, O_LINGER },
    { "mtu", required_argument, 0, O_MTU }, { "tx-max-chunk", required_argument, 0, O_TXCHUNK },
    { "initial-credits", required_argument, 0, O_CRED }, { "not-connectable", no_argument, 0, O_NOTCONN },
    { "no-host-pairing", required_argument, 0, O_NOHOST }, { "boot-pairing", required_argument, 0, O_BOOTPAIR },
    { "wifi-rssi", required_argument, 0, O_RSSI }, { "bonds-file", required_argument, 0, O_BONDS },
    { "phone-addr", required_argument, 0, O_PADDR }, { "phone-name", required_argument, 0, O_PNAME },
    { "phone-mode", required_argument, 0, O_PMODE }, { "phone-rx-rate", required_argument, 0, O_PRX },
    { "phone-tx-rate", required_argument, 0, O_PTX }, { "phone-buffer", required_argument, 0, O_PBUF },
    { "phone-service", required_argument, 0, O_PSVC }, { "phone-numeric", required_argument, 0, O_PNUM },
    { "phone-just-works", no_argument, 0, O_PJW }, { "phone-auto-connect", required_argument, 0, O_PAUTO },
    { "phone-bonded", no_argument, 0, O_PBONDED },
    { "connect-fail", required_argument, 0, O_FAIL }, { "no-console", no_argument, 0, O_NOCONSOLE },
    { "log-level", required_argument, 0, O_LOG }, { "verbose", no_argument, 0, 'v' },
    { "help", no_argument, 0, 'h' }, { 0, 0, 0, 0 }
};

static uint32_t sec_to_ms(const char *s) { return (uint32_t)(atof(s) * 1000.0 + 0.5); }

static void die(const char *msg, const char *arg)
{
    fprintf(stderr, "error: %s%s%s\n", msg, arg ? ": " : "", arg ? arg : "");
    exit(2);
}

/* Buffer size: no silent truncation (bridge_init rejects > 65535). */
static uint32_t parse_size(const char *s)
{
    char *end;
    unsigned long long v = strtoull(s, &end, 0);
    if (end == s || *end != '\0' || s[0] == '-') {
        die("bad size", s);
    }
    return v > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)v;
}

static void *console_thread(void *arg)
{
    (void)arg;
    char line[256];
    while (fgets(line, sizeof(line), stdin)) {   /* EOF leaves the simulator running */
        sim_bt_command(line);
        if (!strncmp(line, "quit", 4) || !strncmp(line, "exit", 4)) {
            break;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    bridge_config_t cfg;
    sim_cfg_t sim;
    bridge_config_set_defaults(&cfg);
    sim_cfg_defaults(&sim);
    cfg.boot_pairing = BRIDGE_BOOT_PAIRING_NEVER;   /* the mock starts with pairing mode off */
    cfg.fw_version[0] = 0;
    cfg.fw_version[1] = 1;
    cfg.fw_version[2] = 0;
    const char *bind_addr = "0.0.0.0";
    const char *psk = NULL;
    bool no_auth = false, console = true, custom_services = false, no_enc = false, req_enc = false;
    static char psk_buf[64];
    int c;

    while ((c = getopt_long(argc, argv, "vh", OPTS, NULL)) != -1) {
        switch (c) {
        case O_BIND: bind_addr = optarg; break;
        case O_PORT: cfg.tcp_port = (uint16_t)atoi(optarg); break;
        case O_SNDBUF: cfg.tcp_sndbuf = (uint32_t)atoi(optarg); break;
        case O_RCVBUF: cfg.tcp_rcvbuf = (uint32_t)atoi(optarg); break;
        case O_WCHUNK: cfg.tcp_write_chunk = (uint16_t)atoi(optarg); break;
        case O_BONDS:
            fprintf(stderr, "bridge_sim: --bonds-file ignored (bonds are kept in memory)\n");
            break;
        case O_PSK: psk = optarg; break;
        case O_NOAUTH: no_auth = true; break;
        case O_NOENC: no_enc = true; break;
        case O_REQENC: req_enc = true; break;
        case O_NAME: snprintf(sim.name, sizeof(sim.name), "%s", optarg); break;
        case O_LOCAL:
            if (!sim_parse_addr(optarg, sim.local_addr)) die("bad --local-addr", optarg);
            break;
        case O_FW: {
            unsigned a, b, d;
            if (sscanf(optarg, "%u.%u.%u", &a, &b, &d) != 3) die("bad --fw-version", optarg);
            cfg.fw_version[0] = (uint8_t)a;
            cfg.fw_version[1] = (uint8_t)b;
            cfg.fw_version[2] = (uint8_t)d;
            break;
        }
        case O_SCH: sim.server_channel = (uint8_t)atoi(optarg); break;
        case O_IDLE: cfg.idle_timeout_s = (uint16_t)atoi(optarg); break;
        case O_HS: cfg.handshake_timeout_ms = sec_to_ms(optarg); break;
        case O_WSTALL: cfg.write_stall_timeout_ms = sec_to_ms(optarg); break;
        case O_TXSTALL: cfg.tx_stall_timeout_ms = sec_to_ms(optarg); break;
        case O_CONFIRM: cfg.pairing_confirm_timeout_ms = sec_to_ms(optarg); break;
        case O_GUARD: cfg.connect_guard_ms = sec_to_ms(optarg); break;
        case O_CLOSEGUARD: cfg.rfcomm_close_guard_ms = sec_to_ms(optarg); break;
        case O_DELAY: sim.connect_delay_s = atof(optarg); break;
        case O_B2H: cfg.b2h_capacity = parse_size(optarg); break;
        case O_H2B: cfg.h2b_capacity = parse_size(optarg); break;
        case O_RES: cfg.b2h_event_reserve = parse_size(optarg); break;
        case O_CMDQ: cfg.cmd_queue_len = (uint8_t)atoi(optarg); break;
        case O_LINGER: cfg.close_linger_ms = sec_to_ms(optarg); break;
        case O_MTU: sim.mtu = (uint16_t)atoi(optarg); break;
        case O_TXCHUNK: {
            uint32_t v = parse_size(optarg);
            if (v > 0xFFFFu) die("--tx-max-chunk must be 0..65535", optarg);
            cfg.rfcomm_tx_max_chunk = (uint16_t)v;   /* bridge_init rejects 1..22 */
            break;
        }
        case O_CRED: sim.initial_credits = (uint8_t)atoi(optarg); break;
        case O_NOTCONN: cfg.boot_connectable = false; break;
        case O_NOHOST:
            if (!strcmp(optarg, "accept")) cfg.nohost_policy = BRIDGE_NOHOST_ACCEPT_IN_PAIRING_MODE;
            else if (!strcmp(optarg, "reject")) cfg.nohost_policy = BRIDGE_NOHOST_REJECT;
            else die("--no-host-pairing must be accept or reject", optarg);
            break;
        case O_BOOTPAIR:
            if (!strcmp(optarg, "never")) cfg.boot_pairing = BRIDGE_BOOT_PAIRING_NEVER;
            else if (!strcmp(optarg, "if-no-bonds")) cfg.boot_pairing = BRIDGE_BOOT_PAIRING_IF_NO_BONDS;
            else if (!strcmp(optarg, "always")) cfg.boot_pairing = BRIDGE_BOOT_PAIRING_ALWAYS;
            else die("bad --boot-pairing", optarg);
            break;
        case O_RSSI: g_host_wifi_rssi = (int8_t)atoi(optarg); break;
        case O_PADDR:
            if (!sim_parse_addr(optarg, sim.phone_addr)) die("bad --phone-addr", optarg);
            break;
        case O_PNAME: snprintf(sim.phone_name, sizeof(sim.phone_name), "%s", optarg); break;
        case O_PMODE:
            if (!strcmp(optarg, "echo")) sim.phone_mode = SIM_ECHO;
            else if (!strcmp(optarg, "sink")) sim.phone_mode = SIM_SINK;
            else if (!strcmp(optarg, "source")) sim.phone_mode = SIM_SOURCE;
            else die("--phone-mode must be echo, sink or source", optarg);
            break;
        case O_PRX: sim.phone_rx_rate = atof(optarg); break;
        case O_PTX: sim.phone_tx_rate = atof(optarg); break;
        case O_PBUF: sim.phone_buffer = (uint32_t)atoi(optarg); break;
        case O_PSVC: {
            char tmp[80];
            snprintf(tmp, sizeof(tmp), "%s", optarg);
            char *eq = strrchr(tmp, '=');
            if (!eq) die("--phone-service expects UUID=CHANNEL", optarg);
            *eq = '\0';
            if (!custom_services) {
                sim.nservices = 0;
                custom_services = true;
            }
            if (sim.nservices >= SIM_MAX_SERVICES || !sim_parse_uuid(tmp, sim.service_uuid[sim.nservices])) {
                die("bad --phone-service", optarg);
            }
            sim.service_channel[sim.nservices++] = (uint8_t)atoi(eq + 1);
            break;
        }
        case O_PNUM: sim.phone_numeric = (uint32_t)atoi(optarg); break;
        case O_PJW: sim.phone_show_numeric = false; break;
        case O_PAUTO: sim.phone_auto_connect_s = atof(optarg); break;
        case O_PBONDED: sim.phone_bonded = true; break;
        case O_FAIL: {
            char tmp[40];
            snprintf(tmp, sizeof(tmp), "%s", optarg);
            char *colon = strchr(tmp, ':');
            sim.fail_count = 1;
            if (colon) {
                *colon = '\0';
                sim.fail_count = atoi(colon + 1);
            }
            sim.fail_next = sim_parse_failure(tmp);
            if (sim.fail_next == 0) die("bad --connect-fail", optarg);
            break;
        }
        case O_NOCONSOLE: console = false; break;
        case O_LOG: g_host_log_level = atoi(optarg); break;
        case 'v': g_host_log_level = BPLAT_LOG_DEBUG; break;
        case 'h': fputs(USAGE, stdout); return 0;
        default: fputs(USAGE, stderr); return 2;
        }
    }
    if (optind < argc) {
        die("unexpected argument", argv[optind]);
    }
    if (cfg.tcp_port == 0) {
        die("--port 0 is not supported", NULL);
    }
    struct in_addr ia;
    if (inet_pton(AF_INET, bind_addr, &ia) != 1) {
        die("bad --bind", bind_addr);
    }
    cfg.bind_ipv4 = ntohl(ia.s_addr);
    cfg.connect_guard_ms = cfg.connect_guard_ms ? cfg.connect_guard_ms : 1;
    if (no_enc && req_enc) {
        die("--no-encryption and --require-encryption exclude each other", NULL);
    }
    if (no_auth && req_enc) {
        die("--no-auth and --require-encryption exclude each other (no PSK, no encryption)", NULL);
    }
    cfg.encryption_enable = !no_enc;    /* default on (on request of the host) */
    cfg.encryption_required = req_enc;
    if (no_auth) {
        cfg.auth_required = false;
        cfg.psk = NULL;
    } else {
        if (!psk) {
            psk = getenv("EBRIDGE_PSK");
        }
        if (!psk || !*psk) {
            uint8_t r[9];
            bplat_random(r, sizeof(r));
            for (size_t i = 0; i < sizeof(r); i++) {
                snprintf(psk_buf + 2 * i, 3, "%02x", r[i]);
            }
            psk = psk_buf;
            printf("*** no PSK configured: generated access token %s\n", psk);
        }
        cfg.psk = psk;
    }
    cfg.bridge_name = sim.name;
    cfg.stats_log_interval_ms = 30000;
    /* What the simulated backend grants / negotiates (bt_port contract). */
    cfg.rfcomm_initial_credits = sim.initial_credits;
    cfg.rfcomm_max_frame = sim.mtu;

    signal(SIGPIPE, SIG_IGN);   /* belt and braces; the transport uses MSG_NOSIGNAL */
    setvbuf(stdout, NULL, _IOLBF, 0);

    sim_bt_init(&sim);
    if (bridge_init(&cfg) != 0) {
        fprintf(stderr, "error: bridge_init failed (see log)\n");
        return 2;
    }
    if (bridge_start_network() != 0) {
        fprintf(stderr, "error: bridge_start_network failed\n");
        return 2;
    }
    char pa[18];
    snprintf(pa, sizeof(pa), "%02X:%02X:%02X:%02X:%02X:%02X", sim.phone_addr[0], sim.phone_addr[1],
             sim.phone_addr[2], sim.phone_addr[3], sim.phone_addr[4], sim.phone_addr[5]);
    printf("bridge_sim listening on %s:%u  (phone %s, mode %s)  type 'help' for commands\n", bind_addr,
           cfg.tcp_port, pa, sim.phone_mode == SIM_ECHO ? "echo" : (sim.phone_mode == SIM_SINK ? "sink" : "source"));
    if (console) {
        pthread_t t;
        pthread_create(&t, NULL, console_thread, NULL);
        pthread_detach(t);
    }
    sim_bt_run();   /* the BT thread */
    return 0;
}
