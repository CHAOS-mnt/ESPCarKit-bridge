/*
 * bt_sdp.c - compiles declarative SDP record descriptions (bt_sdp.h) with BTstack's de_*
 * helpers and registers them with the BTstack SDP server.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf:
 * - The de_* writers (sdp_util.c:184-281) do no bounds checking, so the exact encoded size is
 *   computed first (elem_size(), mirroring the encodings below) and checked against the buffer.
 * - de_push_sequence / de_pop_sequence / de_add_* assert that the container is a DES with a
 *   16-bit length (de_assert_des_16bit, sdp_util.c:208). An ALTERNATIVE (DEA) is therefore built
 *   as a DES and its type byte is patched to DEA once complete; the header layout (type byte +
 *   16-bit length) is identical and de_pop_sequence() only reads the child's length.
 * - de_add_data() uses an 8-bit length up to 255 bytes, otherwise 16-bit (sdp_util.c:256-273).
 * - sdp_register_service() requires the ServiceRecordHandle as the first attribute, encoded as
 *   UINT32, > 0xFFFF and unused (sdp_server.c:104-111, 147-153); it keeps only the pointer to
 *   the record (sdp_server.c:161), so the buffer must stay untouched until
 *   sdp_unregister_service(). Attribute IDs must be ascending (sdp_server.h:76).
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "bluetooth.h"
#include "bluetooth_sdp.h"
#include "classic/sdp_server.h"
#include "classic/sdp_util.h"

#include "bt_internal.h"
#include "bt_sdp.h"

#define TAG BT_TAG_SDP

#define MAX_ATTRIBUTES 24
#define MAX_DEPTH      8

typedef struct {
    bool in_use;
    uint32_t handle;
    uint8_t buf[BT_SDP_RECORD_BUF_SIZE];
} sdp_slot_t;

static sdp_slot_t s_slots[BT_SDP_MAX_RECORDS];

/* ------------------------------------------------------------------------------------------ */
/* Size computation (must mirror add_element)                                                 */

/* returns 0 on invalid element */
static uint32_t elem_size(const bt_sdp_element_t *e, int depth)
{
    if (depth > MAX_DEPTH) {
        return 0;
    }
    switch (e->type) {
    case BT_SDP_NIL:
        return 1;
    case BT_SDP_UINT8:
    case BT_SDP_INT8:
    case BT_SDP_BOOL:
    case BT_SDP_RFCOMM_CHANNEL:
        return 2;
    case BT_SDP_UINT16:
    case BT_SDP_INT16:
    case BT_SDP_UUID16:
        return 3;
    case BT_SDP_UINT32:
    case BT_SDP_INT32:
    case BT_SDP_UUID32:
        return 5;
    case BT_SDP_UUID128:
        return e->v.bytes != NULL ? 17 : 0;
    case BT_SDP_STRING:
    case BT_SDP_URL: {
        if (e->v.str == NULL) {
            return 0;
        }
        size_t len = strlen(e->v.str);
        if (len > 0xffff) {
            return 0;
        }
        return (uint32_t)len + (len > 0xff ? 3u : 2u);
    }
    case BT_SDP_SEQUENCE:
    case BT_SDP_ALTERNATIVE: {
        if (e->v.list.count > 0 && e->v.list.items == NULL) {
            return 0;
        }
        uint32_t total = 3; /* DES/DEA header with 16-bit length (de_push_sequence) */
        for (uint8_t i = 0; i < e->v.list.count; i++) {
            uint32_t s = elem_size(&e->v.list.items[i], depth + 1);
            if (s == 0) {
                return 0;
            }
            total += s;
        }
        if (total - 3 > 0xffff) {
            return 0;
        }
        return total;
    }
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------------------------------ */
/* Encoding                                                                                   */

static void add_element(uint8_t *seq, const bt_sdp_element_t *e, uint8_t rfcomm_channel)
{
    switch (e->type) {
    case BT_SDP_NIL:
        de_add_number(seq, DE_NIL, DE_SIZE_8, 0);
        break;
    case BT_SDP_UINT8:
        de_add_number(seq, DE_UINT, DE_SIZE_8, e->v.u);
        break;
    case BT_SDP_UINT16:
        de_add_number(seq, DE_UINT, DE_SIZE_16, e->v.u);
        break;
    case BT_SDP_UINT32:
        de_add_number(seq, DE_UINT, DE_SIZE_32, e->v.u);
        break;
    case BT_SDP_INT8:
        de_add_number(seq, DE_INT, DE_SIZE_8, (uint32_t)e->v.i);
        break;
    case BT_SDP_INT16:
        de_add_number(seq, DE_INT, DE_SIZE_16, (uint32_t)e->v.i);
        break;
    case BT_SDP_INT32:
        de_add_number(seq, DE_INT, DE_SIZE_32, (uint32_t)e->v.i);
        break;
    case BT_SDP_BOOL:
        de_add_number(seq, DE_BOOL, DE_SIZE_8, e->v.u ? 1u : 0u);
        break;
    case BT_SDP_UUID16:
        de_add_number(seq, DE_UUID, DE_SIZE_16, e->v.u);
        break;
    case BT_SDP_UUID32:
        de_add_number(seq, DE_UUID, DE_SIZE_32, e->v.u);
        break;
    case BT_SDP_UUID128:
        /* de_add_uuid128 only memcpy()s from the pointer (sdp_util.c:275-281) */
        de_add_uuid128(seq, (uint8_t *)(uintptr_t)e->v.bytes);
        break;
    case BT_SDP_STRING:
        de_add_data(seq, DE_STRING, (uint16_t)strlen(e->v.str), (uint8_t *)(uintptr_t)e->v.str);
        break;
    case BT_SDP_URL:
        de_add_data(seq, DE_URL, (uint16_t)strlen(e->v.str), (uint8_t *)(uintptr_t)e->v.str);
        break;
    case BT_SDP_RFCOMM_CHANNEL:
        de_add_number(seq, DE_UINT, DE_SIZE_8, rfcomm_channel);
        break;
    case BT_SDP_SEQUENCE:
    case BT_SDP_ALTERNATIVE: {
        uint8_t *child = de_push_sequence(seq);
        for (uint8_t i = 0; i < e->v.list.count; i++) {
            add_element(child, &e->v.list.items[i], rfcomm_channel);
        }
        de_pop_sequence(seq, child);
        if (e->type == BT_SDP_ALTERNATIVE) {
            de_store_descriptor_with_len(child, DE_DEA, DE_SIZE_VAR_16, de_get_data_size(child));
        }
        break;
    }
    default:
        break; /* rejected by elem_size() */
    }
}

uint16_t bt_sdp_compile(const bt_sdp_record_desc_t *desc, uint32_t record_handle,
                        uint8_t rfcomm_channel, uint8_t *buf, uint16_t buf_size)
{
    const char *label = (desc != NULL && desc->label != NULL) ? desc->label : "?";
    if (desc == NULL || buf == NULL || desc->count > MAX_ATTRIBUTES ||
        (desc->count > 0 && desc->attributes == NULL)) {
        ESP_LOGE(TAG, "%s: invalid description", label);
        return 0;
    }

    /* sort attribute indices by ID (insertion sort, n <= MAX_ATTRIBUTES), reject duplicates
     * and the reserved ServiceRecordHandle */
    uint8_t order[MAX_ATTRIBUTES];
    for (uint8_t i = 0; i < desc->count; i++) {
        uint8_t j = i;
        while (j > 0 && desc->attributes[order[j - 1]].id > desc->attributes[i].id) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = i;
    }
    uint32_t total = 3 + 3 + 5; /* record DES header + handle attribute (UINT16 id, UINT32 value) */
    for (uint8_t k = 0; k < desc->count; k++) {
        const bt_sdp_attribute_t *a = &desc->attributes[order[k]];
        if (a->id == BLUETOOTH_ATTRIBUTE_SERVICE_RECORD_HANDLE) {
            ESP_LOGE(TAG, "%s: attribute 0x0000 is reserved (added automatically)", label);
            return 0;
        }
        if (k > 0 && desc->attributes[order[k - 1]].id == a->id) {
            ESP_LOGE(TAG, "%s: duplicate attribute 0x%04x", label, a->id);
            return 0;
        }
        uint32_t s = elem_size(&a->value, 0);
        if (s == 0) {
            ESP_LOGE(TAG, "%s: invalid value for attribute 0x%04x", label, a->id);
            return 0;
        }
        total += 3 + s;
    }
    if (total > buf_size || total - 3 > 0xffff) {
        ESP_LOGE(TAG, "%s: record needs %lu bytes, buffer has %u", label, (unsigned long)total, buf_size);
        return 0;
    }

    de_create_sequence(buf);
    de_add_number(buf, DE_UINT, DE_SIZE_16, BLUETOOTH_ATTRIBUTE_SERVICE_RECORD_HANDLE);
    de_add_number(buf, DE_UINT, DE_SIZE_32, record_handle);
    for (uint8_t k = 0; k < desc->count; k++) {
        const bt_sdp_attribute_t *a = &desc->attributes[order[k]];
        de_add_number(buf, DE_UINT, DE_SIZE_16, a->id);
        add_element(buf, &a->value, rfcomm_channel);
    }

    uint32_t len = de_get_len(buf);
    if (len != total) { /* encoder and size computation disagree: never register such a record */
        ESP_LOGE(TAG, "%s: internal size mismatch (%lu != %lu)", label, (unsigned long)len, (unsigned long)total);
        return 0;
    }
    return (uint16_t)len;
}

int bt_sdp_register(const bt_sdp_record_desc_t *desc, uint8_t rfcomm_channel)
{
    const char *label = (desc != NULL && desc->label != NULL) ? desc->label : "?";
    int slot = -1;
    for (int i = 0; i < BT_SDP_MAX_RECORDS; i++) {
        if (!s_slots[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        ESP_LOGE(TAG, "%s: no free record slot", label);
        return -1;
    }
    sdp_slot_t *s = &s_slots[slot];
    uint32_t handle = sdp_create_service_record_handle();
    uint16_t len = bt_sdp_compile(desc, handle, rfcomm_channel, s->buf, sizeof(s->buf));
    if (len == 0) {
        return -1;
    }
    uint8_t status = sdp_register_service(s->buf);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "%s: sdp_register_service failed 0x%02x", label, status);
        return -1;
    }
    s->in_use = true;
    s->handle = handle;
    ESP_LOGI(TAG, "%s: record 0x%08lx registered (%u bytes, RFCOMM channel %u)", label,
             (unsigned long)handle, len, rfcomm_channel);
    return slot;
}

void bt_sdp_unregister(int slot)
{
    if (slot < 0 || slot >= BT_SDP_MAX_RECORDS || !s_slots[slot].in_use) {
        return;
    }
    sdp_unregister_service(s_slots[slot].handle);
    ESP_LOGI(TAG, "record 0x%08lx unregistered", (unsigned long)s_slots[slot].handle);
    /* BTstack no longer references the buffer (sdp_server.c:172-177) */
    s_slots[slot].in_use = false;
    s_slots[slot].handle = 0;
}

uint32_t bt_sdp_record_handle(int slot)
{
    if (slot < 0 || slot >= BT_SDP_MAX_RECORDS || !s_slots[slot].in_use) {
        return 0;
    }
    return s_slots[slot].handle;
}
