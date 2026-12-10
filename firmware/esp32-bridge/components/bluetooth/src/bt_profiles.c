/*
 * bt_profiles.c - the two RFCOMM server profiles and their SDP records.
 *
 * For each enabled profile the same channel value (bt_backend_profile_config_t.rfcomm_channel)
 * is passed to rfcomm_register_service_with_initial_credits() and substituted for
 * SDP_RFCOMM_CHANNEL() in the record, so the advertised and the listening channel cannot
 * diverge.
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "bluetooth_sdp.h"
#include "btstack_util.h"
#include "classic/rfcomm.h"

#include "bt_internal.h"
#include "bt_sdp.h"

#define TAG BT_TAG_SDP

#define PROFILE_NAME_MAX 64

/* Run-time values referenced by the const tables below (filled before compiling). */
static uint8_t s_test_uuid[16];
static char s_test_name[PROFILE_NAME_MAX + 1];
static uint8_t s_acc_uuid[16];
static char s_acc_name[PROFILE_NAME_MAX + 1];

/* ---- shared building blocks ---------------------------------------------------------------- */

static const bt_sdp_element_t s_proto_l2cap[] = { SDP_UUID16(BLUETOOTH_PROTOCOL_L2CAP) };
static const bt_sdp_element_t s_proto_rfcomm[] = { SDP_UUID16(BLUETOOTH_PROTOCOL_RFCOMM), SDP_RFCOMM_CHANNEL() };
/* ProtocolDescriptorList: ((L2CAP), (RFCOMM, channel)) */
static const bt_sdp_element_t s_protocol_list[] = { SDP_SEQ(s_proto_l2cap), SDP_SEQ(s_proto_rfcomm) };
static const bt_sdp_element_t s_browse_public[] = { SDP_UUID16(BLUETOOTH_ATTRIBUTE_PUBLIC_BROWSE_ROOT) };
/* LanguageBaseAttributeIDList: English ("en" = 0x656e), UTF-8 (MIBenum 106 = 0x006a), base 0x0100 */
static const bt_sdp_element_t s_language_base[] = { SDP_U16(0x656e), SDP_U16(0x006a), SDP_U16(0x0100) };

#define ATTR_SERVICE_NAME 0x0100 /* language base 0x0100 + SDP_Offset_ServiceName */

/* ---- (a) Generic RFCOMM Test Profile --------------------------------------------------------
 * A vendor-specific 128-bit service class (Kconfig) followed by SerialPort (0x1101), so BlueZ
 * (sdptool search SP / browse, rfcomm connect) and phone serial-terminal apps that look for the
 * SPP UUID find the service. */
static const bt_sdp_element_t s_test_class_ids[] = {
    SDP_UUID128(s_test_uuid),
    SDP_UUID16(BLUETOOTH_SERVICE_CLASS_SERIAL_PORT),
};
static const bt_sdp_element_t s_spp_profile[] = { SDP_UUID16(BLUETOOTH_SERVICE_CLASS_SERIAL_PORT), SDP_U16(0x0102) };
static const bt_sdp_element_t s_spp_profile_list[] = { SDP_SEQ(s_spp_profile) };

static const bt_sdp_attribute_t s_test_attrs[] = {
    { BLUETOOTH_ATTRIBUTE_SERVICE_CLASS_ID_LIST,              SDP_SEQ(s_test_class_ids) },
    { BLUETOOTH_ATTRIBUTE_PROTOCOL_DESCRIPTOR_LIST,           SDP_SEQ(s_protocol_list) },
    { BLUETOOTH_ATTRIBUTE_BROWSE_GROUP_LIST,                  SDP_SEQ(s_browse_public) },
    { BLUETOOTH_ATTRIBUTE_LANGUAGE_BASE_ATTRIBUTE_ID_LIST,    SDP_SEQ(s_language_base) },
    { BLUETOOTH_ATTRIBUTE_BLUETOOTH_PROFILE_DESCRIPTOR_LIST,  SDP_SEQ(s_spp_profile_list) }, /* SPP 1.2 */
    { ATTR_SERVICE_NAME,                                      SDP_STRING(s_test_name) },
};

static const bt_sdp_record_desc_t s_test_record = {
    .label = "test profile",
    .attributes = s_test_attrs,
    .count = BT_SDP_ARRAY_LEN(s_test_attrs),
};

/* ---- (b) Configurable Accessory Profile -----------------------------------------------------
 * UNVERIFIED ASSUMPTION - every value in this table is a guess.
 * Neither PlayPort nor TDS Car Kit / CarWithin contain the SDP record an iPhone expects from a
 * wireless CarPlay / iAP2 accessory (docs/FIRMWARE_ARCHITECTURE.md section 9). The defaults
 * reflect public knowledge only: service class UUID 00000000-deca-fade-deca-deafdecacaff,
 * service name "Wireless iAP", RFCOMM, public browse group (UUID, name and channel come from
 * Kconfig). Change, add or remove attributes here; the compiler sorts them, adds the
 * ServiceRecordHandle and substitutes the RFCOMM channel. Whether a BluetoothProfileDescriptorList
 * or other attributes are required is unknown. */
static const bt_sdp_element_t s_acc_class_ids[] = {
    SDP_UUID128(s_acc_uuid),
};

static const bt_sdp_attribute_t s_acc_attrs[] = {
    { BLUETOOTH_ATTRIBUTE_SERVICE_CLASS_ID_LIST,              SDP_SEQ(s_acc_class_ids) },
    { BLUETOOTH_ATTRIBUTE_PROTOCOL_DESCRIPTOR_LIST,           SDP_SEQ(s_protocol_list) },
    { BLUETOOTH_ATTRIBUTE_BROWSE_GROUP_LIST,                  SDP_SEQ(s_browse_public) },
    { BLUETOOTH_ATTRIBUTE_LANGUAGE_BASE_ATTRIBUTE_ID_LIST,    SDP_SEQ(s_language_base) },
    { ATTR_SERVICE_NAME,                                      SDP_STRING(s_acc_name) },
};

static const bt_sdp_record_desc_t s_acc_record = {
    .label = "accessory profile",
    .attributes = s_acc_attrs,
    .count = BT_SDP_ARRAY_LEN(s_acc_attrs),
};

/* ---- registration ---------------------------------------------------------------------------- */

typedef struct {
    bool registered;
    uint8_t channel;
    int sdp_slot;
} profile_state_t;

static profile_state_t s_test;
static profile_state_t s_acc;

static void copy_name(char *dst, const char *src)
{
    size_t len = (src != NULL) ? strlen(src) : 0;
    if (len > PROFILE_NAME_MAX) {
        ESP_LOGW(TAG, "service name truncated to %d bytes", PROFILE_NAME_MAX);
        len = PROFILE_NAME_MAX;
    }
    if (len > 0) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static bool register_profile(const bt_backend_profile_config_t *pcfg, const bt_sdp_record_desc_t *desc,
                             uint8_t *uuid_buf, char *name_buf, profile_state_t *st)
{
    memset(st, 0, sizeof(*st));
    st->sdp_slot = -1;
    if (!pcfg->enabled) {
        ESP_LOGI(TAG, "%s disabled", desc->label);
        return false;
    }
    memcpy(uuid_buf, pcfg->service_uuid128, 16);
    copy_name(name_buf, pcfg->service_name);

    /* RFCOMM server first, then the record that advertises it - same channel variable */
    if (!bt_rfcomm_register_server(pcfg->rfcomm_channel)) {
        return false;
    }
    st->sdp_slot = bt_sdp_register(desc, pcfg->rfcomm_channel);
    if (st->sdp_slot < 0) {
        ESP_LOGE(TAG, "%s: SDP record not registered", desc->label);
        rfcomm_unregister_service(pcfg->rfcomm_channel);
        return false;
    }
    st->registered = true;
    st->channel = pcfg->rfcomm_channel;
    ESP_LOGI(TAG, "%s: \"%s\" %s on RFCOMM channel %u", desc->label, name_buf, uuid128_to_str(uuid_buf),
             st->channel);
    return true;
}

bool bt_profiles_register(const bt_backend_config_t *cfg)
{
    bool any = false;
    any |= register_profile(&cfg->test_profile, &s_test_record, s_test_uuid, s_test_name, &s_test);
    any |= register_profile(&cfg->accessory_profile, &s_acc_record, s_acc_uuid, s_acc_name, &s_acc);
    return any;
}

int bt_profiles_uuid16_list(uint16_t *out, int max)
{
    int n = 0;
    if (s_test.registered && n < max) {
        out[n++] = BLUETOOTH_SERVICE_CLASS_SERIAL_PORT;
    }
    return n;
}

int bt_profiles_uuid128_list(uint8_t (*out)[16], int max)
{
    int n = 0;
    if (s_test.registered && n < max) {
        memcpy(out[n++], s_test_uuid, 16);
    }
    if (s_acc.registered && n < max) {
        memcpy(out[n++], s_acc_uuid, 16);
    }
    return n;
}

/* bt_port_get_server_channel(): the accessory profile is the one the bridge exists for; the
 * test profile's channel is reported when it is the only one. */
uint8_t bt_profiles_primary_channel(void)
{
    if (s_acc.registered) {
        return s_acc.channel;
    }
    if (s_test.registered) {
        return s_test.channel;
    }
    return 0;
}
