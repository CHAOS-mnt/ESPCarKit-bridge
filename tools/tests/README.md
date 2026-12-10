# tools/tests

Run from the repository root (Python 3.9+ standard library only, Windows or Linux):

```text
python -m unittest discover -s tools/tests -v
```

`test_codec.py` is pure and self-contained: it needs only `tools/bridge_protocol.py`,
`tools/tests/vectors.json` and `docs/BRIDGE_PROTOCOL.md` (the §11 tests skip if the document is
missing).  It does not import `helpers.py`, the mock bridge or the client.

All other test files use `helpers.py` and an in-process mock bridge (`mock_bridge.py`,
`bridge_client.py`), started per test on an ephemeral port with short timeouts; no fixed ports,
no hardware.  `test_cli.py` additionally runs `host_test.py`, `mock_bridge.py` and
`bluez_rfcomm_peer.py` as subprocesses (including `host_test.py test all` end to end against the mock).

| file | covers |
|---|---|
| `test_codec.py` | (no mock) `vectors.json`, the hex examples of `docs/BRIDGE_PROTOCOL.md` §11 (parsed from the document), MACs, framing, helpers |
| `test_session.py` | (mock + client) handshake, auth, versions, handshake / idle timeouts, keepalive, single-host pre-emption, reconnect helpers |
| `test_commands.py` | (mock + client) every command and its error paths, RFCOMM connection state machine, pairing flows, bonds |
| `test_data.py` | (mock + client) DATA integrity, backpressure in both directions, TX stall, write stall, SLOW_CONSUMER, §9.3 lifecycle, ordering |
| `test_cli.py` | (mock + client + subprocesses) `host_test.py`, `mock_bridge.py` and `bluez_rfcomm_peer.py` command lines, mock console |
| `test_inquiry.py` | (mock + client + `host_test.py scan`) INQUIRY_START / CANCEL / RESULT / COMPLETE: flow, cancel, error codes, BUSY both ways, session end / controller loss, mock options |
| `test_encryption.py` | Session encryption (§4.6): ChaCha20 / Poly1305 / AEAD against RFC 8439 (§2.1.1 via the scalar reference, §2.3.2, §2.4.2, §2.5.2, §2.6.2, §2.8.2, A.1 #1, A.3 #1, A.5) and against an independent scalar ChaCha20; key derivation against a written-out HKDF; frame sealing / opening and every tampering case; the `encryption` vectors; codec flags; mock HELLO handling and DECRYPT_FAILED paths on raw sockets; client policy × mock variant × auth matrix; encrypted sessions end to end (4080 boundary, no plaintext on the wire via a recording relay, tampered handshake flags, pairing + encryption, pre-emption, discarded frames take no counter, Host ERROR); client against a scripted bridge; `host_test.py` / `mock_bridge.py` options |
| `gen_encryption_vectors.py` | not a test: regenerates the `encryption` key of `vectors.json` (`--check` compares) |
| `test_pairing.py` | Host pairing (§4.5): X25519 against RFC 7748 §5.2 / §6.1, HKDF against RFC 5869 cases 1-3, the `pairing` KDF vector; client against a scripted bridge (error paths); client + mock for every §4.5 rule (window, flags, malformed / duplicate / misplaced PAIR_REQUEST, all-zero secret, PSK replaced only after AUTH, pre-emption, long press, old firmware, auth disabled); `host_test.py pair` and the mock's pairing options |

## `vectors.json` format (schema_version 1)

Shared by the Python implementation and the firmware's C tests.  All hex strings are
lower case without separators.

Top level:

| key | content |
|---|---|
| `schema_version`, `protocol_version` | integers (1, 1) |
| `auth` | fixed handshake parameters of §11 and both MACs (below) |
| `frames` | one entry per example frame (below); every message type has at least one |
| `trailing_bytes` | frames whose body has extra trailing bytes; decoding must give `fields` (§2 forward compatibility) |
| `short_bodies` | `{name, type, min_length, payload, reason}`: `payload` must be rejected (command -> `INVALID_PARAM`, event -> ignore) either because it is shorter than `min_length` (`"reason": "too_short"`) or because a length-prefixed field (string or bond list) overruns the end of the payload (`"reason": "field_overrun"`; here the payload may be as long as or longer than `min_length`).  `body_type: "BOND_LIST"` marks a RESPONSE whose LIST_BONDS body is truncated |
| `invalid_streams` | `{name, bytes, error, error_code, frames_before_error?}`: byte streams the frame parser must reject with `BAD_MAGIC` / `FRAME_TOO_LARGE`, after `frames_before_error` (default 0) good frames |
| `streams` | `{name, bytes, frames:[{type,id,payload}]}`: concatenated frames; parsing the whole buffer and parsing it 1 byte at a time must both give `frames` |
| `pairing` | one complete §4.5 key derivation (below) |
| `encryption` | §4.6 session encryption cases (below) |

`auth` keys: `psk` (text), `psk_hex` (its UTF-8 bytes), `client_nonce`, `server_nonce`,
`label_host` / `label_bridge` (ASCII labels), `mac_host`, `mac_bridge`
(HMAC-SHA256 as in §4.3), `auth_frame`, `auth_ok_frame` (complete frames).

`frames` entries:

| key | content |
|---|---|
| `name` | unique identifier |
| `source` | `"11.x"` = example from that section of the document, `"generated"` = additional vector |
| `direction` | `H2B`, `B2H` or `both` (who sends it, i.e. which side must encode it), or `none`: no side may send this frame (e.g. an empty DATA frame, §8.1); it is a decode-only vector that receivers must parse and ignore |
| `type`, `type_name`, `id` | header fields (`flags` is always 0) |
| `frame` | the complete frame: 8-byte header + payload |
| `fields` | decoded payload, see below |
| `body_type`, `body_fields` | only for RESPONSE vectors with a structured body: `STATUS_BODY` (§7) or `BOND_LIST` (§5.9), and that body decoded |

`fields` uses the field names of the document's tables with these encodings:

* integers (including flags, status and error codes) -> JSON numbers; `wifi_rssi` is signed;
* BD_ADDR -> `"AA:BB:CC:DD:EE:FF"` (upper case, written order);
* UUID128 -> canonical upper-case string `"00000000-DECA-FADE-DECA-DEAFDECACAFE"`;
* strings (`name`, `msg`) -> JSON strings; the 1-byte length prefix is implied;
* raw bytes (`client_nonce`, `server_nonce`, `mac`, `payload` of PING / PONG / DATA, RESPONSE `body`,
  `public_key` of PAIR_REQUEST / PAIR_RESPONSE) -> hex;
* `fw_version` -> `[major, minor, patch]`; `bonds` -> `[{"addr": ..., "link_key_type": n}]`;
* reserved bytes are not listed (encoders write 0, decoders ignore them);
* message types without a body have `"fields": {}`.

`hello_ack_reserved_flags` has `direction: "none"`: a Bridge never sets reserved HELLO_ACK flag bits, but a
receiver must decode them unchanged and ignore them (§4.2).  The `short_bodies` entries `pair_request_short` /
`pair_response_short` are 31-byte keys.  Note that the Bridge requires a PAIR_REQUEST payload of *exactly* 32
bytes (§4.5); the codec itself, like every decoder here, ignores trailing bytes.

`pairing` keys (all hex lower case; the private keys are the public RFC 7748 §6.1 test keys, Alice = Host,
Bob = Bridge; the nonces are the fixed §11 parameters, i.e. the frames `hello` and `hello_ack_pairing_open`):

| key | content |
|---|---|
| `description` | text |
| `host_private_key`, `host_public_key`, `bridge_private_key`, `bridge_public_key` | X25519 keys (32 bytes, RFC 7748 encoding) |
| `client_nonce`, `server_nonce` | the handshake nonces |
| `shared_secret` | X25519(host private, bridge public) = X25519(bridge private, host public) |
| `label_pair` | `"EBRG1 pair"` (ASCII) |
| `hkdf_salt`, `hkdf_info` | client_nonce \|\| server_nonce (32 bytes); label \|\| host_pub \|\| bridge_pub (74 bytes) |
| `hkdf_prk` | intermediate HKDF-Extract value (debugging aid) |
| `okm`, `psk` | the 32-byte HKDF output as hex = the PSK text (64 characters; the two are identical by definition) |
| `psk_hex` | the PSK's UTF-8 bytes (the HMAC key of §4.3) |
| `mac_host`, `mac_bridge` | §4.3 MACs with that PSK and the same nonces |
| `pair_request_frame`, `pair_response_frame`, `auth_frame`, `auth_ok_frame` | the complete frames of the exchange |
| `zero_shared_public_keys` | public keys (low-order points, some non-canonical) for which X25519 with any private key gives the all-zero shared secret; a Bridge must answer them with `ERROR(UNEXPECTED_MESSAGE)` |

`encryption` is a list of cases (§4.6).  Hex is lower case without separators; byte values in hex fields are
exactly the bytes on the wire.  Each case:

| key | content |
|---|---|
| `name` | unique identifier |
| `psk` | the PSK token text; its UTF-8 bytes are the HKDF IKM |
| `client_nonce_hex`, `server_nonce_hex` | HELLO / HELLO_ACK nonces (16 bytes each); salt = client \|\| server |
| `hello_flags`, `hello_ack_flags` | integers: HELLO payload byte 6 and HELLO_ACK payload byte 1 as on the wire (may include bits the receiver does not know) |
| `prk_hex` | HKDF-Extract(salt, IKM = PSK) (32 bytes, shared by both directions) |
| `info_h2b_hex`, `info_b2h_hex` | the 15-byte HKDF info: `"EBRG1 enc h2b"` / `"EBRG1 enc b2h"` \|\| hello_flags \|\| hello_ack_flags |
| `key_h2b_hex`, `key_b2h_hex` | HKDF-Expand(prk, info, 32): Host -> Bridge and Bridge -> Host keys |
| `psk_from_pairing_vector` | only in the case whose PSK comes from a pairing: the top-level key of that vector (`"pairing"`); its `psk`, `client_nonce`, `server_nonce` are this case's, so pairing -> PSK -> session keys is one chain |
| `frames` | the frames of one session in sending order (both directions interleaved), below |
| `negative` | wire frames that must be rejected with `DECRYPT_FAILED`, below; they are not part of `frames` |

`frames` entries: `dir` (`"h2b"` or `"b2h"`), `counter` (the frame counter of that direction, 0, 1, 2, ... in
order), `plain_hex` (the complete plaintext frame: 8-byte header with `length = n`, then `n` payload bytes),
`wire_hex` (the complete sealed frame H' \|\| C \|\| T), `nonce_hex` (12 bytes: 4 zero bytes \|\| counter as 64-bit
big endian), `aad_hex` (= the first 8 bytes of `wire_hex`: the plaintext header with `length = n + 16`), `tag_hex`
(= the last 16 bytes of `wire_hex`).  To check an implementation: seal `plain_hex` with the direction's key at
`counter` and compare with `wire_hex`; open `wire_hex` and compare with `plain_hex`.

`negative` entries: `name`, `dir`, `counter` (the receiver's expected counter when `wire_hex` arrives), `wire_hex`
(a complete frame that passes §2 framing), `reason`: `"tag_mismatch"` (bit flips in the tag, the ciphertext or the
header / AAD; sealed with another key, e.g. the other direction's, keys derived from tampered flags or from the
PSK before pairing), `"too_short"` (wire length < 16), `"wrong_counter"` (a genuine frame of this direction
presented at another position: replay, skipped frame).  Opening must fail for every entry, and a receiver's
counter must not advance.

Content: `psk64_session` (64-hex-character PSK; both directions with counters 0..4, an empty-payload GET_STATUS
(wire length 16), DATA frames including one with exactly 4080 plaintext bytes (wire length 4096), PING / PONG, a
Host ERROR and a Bridge ERROR), `short_psk` (`"test-psk"`), `paired_psk` (PSK from the `pairing` vector, flags
with PAIRING_OPEN) and `reserved_flag_bits` (unknown bit 0x80 in both flags bytes, same PSK and nonces as
`psk64_session`, so only the flags differ).

These values are **self-generated** by `gen_encryption_vectors.py` with `tools/bridge_crypto.py`; they are not
from an independent source.  What anchors them: the ChaCha20, Poly1305 and AEAD primitives pass the RFC 8439 test
vectors and a separate scalar ChaCha20 written from the RFC text (`test_encryption.py`), HKDF passes RFC 5869
(`test_pairing.py`), and `test_encryption.py` re-derives every key with a written-out HMAC computation.  The
§4.6 construction on top (info layout, nonce, AAD, framing) is this implementation's reading of the spec.
`test_encryption.py` fails if the file and the generator disagree.

`test_codec.py` maps the ```` ```text ```` blocks of §11 to vectors by position (`BLOCK_VECTORS`); new §11 examples
are only ever appended, after 11.14: 11.15 `hello_ack_pairing_open`, 11.16 `pair_request` and `pair_response`,
11.17 the `pairing` values (checked line by line), 11.18 `error_pairing_not_allowed`.

The `generated` vectors were produced by an independent struct-based builder written from
the field tables (not by `bridge_protocol.py`); `test_codec.py` checks the codec against them in
both directions and checks that the §11 hex in the document still matches this file.

## Shared test pattern

The mock phone in `source` mode, `bluez_rfcomm_peer.py --mode source` and `host_test.py test
stream` use the same byte stream: 32-bit big-endian counters 0, 1, 2, ... concatenated
(`00 00 00 00 00 00 00 01 00 00 00 02 ...`), see `bridge_protocol.pattern_bytes`.

## Mock behaviour

Differences from the real firmware and the behaviours the protocol document leaves open
are printed by `python tools/mock_bridge.py --help` ("Known differences" and
"Behavioural choices").
