/*
 * bt_sdp.h - declarative SDP service records.
 *
 * A record is described as a list of (attribute ID, data element) pairs; data elements nest
 * through SEQUENCE / ALTERNATIVE. bt_sdp_compile() turns the description into the binary
 * record BTstack expects, using the de_* helpers of BTstack's src/classic/sdp_util.h. The
 * ServiceRecordHandle attribute (0x0000) is always added by the compiler and must not be
 * part of the description; attributes may be listed in any order (they are sorted).
 *
 * BT_SDP_RFCOMM_CHANNEL is a placeholder: it is encoded as a uint8 whose value is the RFCOMM
 * channel passed to bt_sdp_register() / bt_sdp_compile(), i.e. the same value the caller
 * registers with RFCOMM.
 *
 * Descriptions may live in const storage and may point at buffers that are filled at
 * run time (UUIDs, names): only the pointer must be constant, the contents are read when
 * the record is compiled.
 *
 * BT thread only.
 */
#ifndef BT_SDP_H
#define BT_SDP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    BT_SDP_NIL = 0,
    BT_SDP_UINT8,
    BT_SDP_UINT16,
    BT_SDP_UINT32,
    BT_SDP_INT8,
    BT_SDP_INT16,
    BT_SDP_INT32,
    BT_SDP_UUID16,
    BT_SDP_UUID32,
    BT_SDP_UUID128,        /* v.bytes: 16 bytes, written (big-endian) order */
    BT_SDP_STRING,         /* v.str: NUL-terminated UTF-8 */
    BT_SDP_URL,            /* v.str */
    BT_SDP_BOOL,
    BT_SDP_SEQUENCE,       /* v.list */
    BT_SDP_ALTERNATIVE,    /* v.list */
    BT_SDP_RFCOMM_CHANNEL, /* uint8 placeholder, see above */
} bt_sdp_type_t;

typedef struct bt_sdp_element bt_sdp_element_t;

struct bt_sdp_element {
    bt_sdp_type_t type;
    union {
        uint32_t u;               /* UINT*, UUID16, UUID32, BOOL */
        int32_t i;                /* INT* */
        const uint8_t *bytes;     /* UUID128 */
        const char *str;          /* STRING, URL */
        struct {
            const bt_sdp_element_t *items;
            uint8_t count;
        } list;                   /* SEQUENCE, ALTERNATIVE */
    } v;
};

typedef struct {
    uint16_t id;
    bt_sdp_element_t value;
} bt_sdp_attribute_t;

typedef struct {
    const char *label;            /* for logs */
    const bt_sdp_attribute_t *attributes;
    uint8_t count;
} bt_sdp_record_desc_t;

/* Initialiser helpers */
#define BT_SDP_ARRAY_LEN(a) ((uint8_t)(sizeof(a) / sizeof((a)[0])))
#define SDP_NIL()            { .type = BT_SDP_NIL, .v = { .u = 0 } }
#define SDP_U8(x)            { .type = BT_SDP_UINT8, .v = { .u = (x) } }
#define SDP_U16(x)           { .type = BT_SDP_UINT16, .v = { .u = (x) } }
#define SDP_U32(x)           { .type = BT_SDP_UINT32, .v = { .u = (x) } }
#define SDP_I8(x)            { .type = BT_SDP_INT8, .v = { .i = (x) } }
#define SDP_I16(x)           { .type = BT_SDP_INT16, .v = { .i = (x) } }
#define SDP_I32(x)           { .type = BT_SDP_INT32, .v = { .i = (x) } }
#define SDP_UUID16(x)        { .type = BT_SDP_UUID16, .v = { .u = (x) } }
#define SDP_UUID32(x)        { .type = BT_SDP_UUID32, .v = { .u = (x) } }
#define SDP_UUID128(p)       { .type = BT_SDP_UUID128, .v = { .bytes = (p) } }
#define SDP_STRING(s)        { .type = BT_SDP_STRING, .v = { .str = (s) } }
#define SDP_URL(s)           { .type = BT_SDP_URL, .v = { .str = (s) } }
#define SDP_BOOL(x)          { .type = BT_SDP_BOOL, .v = { .u = (x) } }
#define SDP_SEQ(arr)         { .type = BT_SDP_SEQUENCE, .v = { .list = { (arr), BT_SDP_ARRAY_LEN(arr) } } }
#define SDP_ALT(arr)         { .type = BT_SDP_ALTERNATIVE, .v = { .list = { (arr), BT_SDP_ARRAY_LEN(arr) } } }
#define SDP_RFCOMM_CHANNEL() { .type = BT_SDP_RFCOMM_CHANNEL, .v = { .u = 0 } }

/* Maximum number of simultaneously registered records and the size of each record buffer. */
#define BT_SDP_MAX_RECORDS     4
#define BT_SDP_RECORD_BUF_SIZE 320

/*
 * Encode desc into buf (ServiceRecordHandle = record_handle first, other attributes sorted).
 * Returns the encoded length, or 0 if the description is invalid or does not fit.
 */
uint16_t bt_sdp_compile(const bt_sdp_record_desc_t *desc, uint32_t record_handle,
                        uint8_t rfcomm_channel, uint8_t *buf, uint16_t buf_size);

/*
 * Compile into an internal static buffer and register with the BTstack SDP server.
 * Returns a slot id >= 0, or -1 on error. The buffer stays reserved until
 * bt_sdp_unregister() (BTstack's sdp_register_service() keeps only the pointer).
 */
int bt_sdp_register(const bt_sdp_record_desc_t *desc, uint8_t rfcomm_channel);

/* Unregister and release the slot. */
void bt_sdp_unregister(int slot);

/* ServiceRecordHandle of a registered slot (0 if the slot is not in use). */
uint32_t bt_sdp_record_handle(int slot);

#ifdef __cplusplus
}
#endif

#endif /* BT_SDP_H */
