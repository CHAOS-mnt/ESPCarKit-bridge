# Host (Linux) build of bridge_core: unit tests and the bridge simulator.
#
#   make            build build/unit_tests and build/bridge_sim
#   make test       build and run the unit tests
#   make asan       same with -fsanitize=address,undefined (build/asan/...)
#   make test-asan  run the sanitizer build of the unit tests
#   make stack      per-function stack usage of bridge_core (-fstack-usage)
#   make clean
#
# Everything is written below build/ (git-ignored).  Needs only gcc, make and
# python3 (to turn tools/tests/vectors.json into a C header).

CORE      := ../../components/bridge_core
BT        := ../../components/bluetooth
VECTORS   := ../../../../tools/tests/vectors.json
BUILD     := build
CC        := gcc
PYTHON    := python3

WARN      := -Wall -Wextra -Werror -Wshadow -Wpointer-arith -Wstrict-prototypes -Wmissing-prototypes \
             -Wno-missing-field-initializers
COMMON    := -std=c11 $(WARN) -g -D_DEFAULT_SOURCE -I$(CORE)/include -I$(CORE)/src -I$(BT)/src -I. -I$(BUILD)
CFLAGS    := $(COMMON) -O1
ASANFLAGS := $(COMMON) -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
LDLIBS    := -lpthread

CORE_SRC  := $(CORE)/src/bridge.c $(CORE)/src/bridge_manager.c $(CORE)/src/bridge_proto.c \
             $(CORE)/src/frame_queue.c $(CORE)/src/host_session.c $(CORE)/src/tcp_transport.c \
             $(CORE)/src/ble_transport.c $(CORE)/src/bridge_pairing.c $(CORE)/src/bplat_pairing_weak.c \
             $(CORE)/src/bridge_enc.c
PLAT_SRC  := platform_linux.c sha256.c pairing_linux.c x25519.c chachapoly.c
UNIT_SRC  := test_main.c test_proto.c test_queue.c test_manager.c test_session.c test_carriers.c test_ble.c \
             test_pairing.c test_enc.c enc_host.c fake_bt.c fake_ble.c test_le_rx_acct.c
SIM_SRC   := bridge_sim.c sim_bt.c
HDRS      := $(wildcard $(CORE)/include/*.h $(CORE)/src/*.h *.h) $(BT)/src/le_rx_acct.h

# The unit tests link the whole core but never call bridge_init(): they build
# the shared link themselves and drive bmgr_init() / the callbacks (and the
# host sessions, test_session.c) directly.  They also link the BTstack-free
# LE receive credit accounting of the bluetooth component (test_le_rx_acct.c).
UNIT_CORE := $(CORE_SRC) $(BT)/src/le_rx_acct.c

.PHONY: all test asan test-asan stack clean

all: $(BUILD)/unit_tests $(BUILD)/bridge_sim

$(BUILD)/vectors.h: gen_vectors.py $(wildcard $(VECTORS))
	@mkdir -p $(BUILD)
	$(PYTHON) -I gen_vectors.py $(VECTORS) $@

$(BUILD)/unit_tests: $(UNIT_SRC) $(UNIT_CORE) $(PLAT_SRC) $(HDRS) $(BUILD)/vectors.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(UNIT_SRC) $(UNIT_CORE) $(PLAT_SRC) $(LDLIBS)

$(BUILD)/bridge_sim: $(SIM_SRC) $(CORE_SRC) $(PLAT_SRC) $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(SIM_SRC) $(CORE_SRC) $(PLAT_SRC) $(LDLIBS)

asan: $(BUILD)/asan/unit_tests $(BUILD)/asan/bridge_sim

$(BUILD)/asan/unit_tests: $(UNIT_SRC) $(UNIT_CORE) $(PLAT_SRC) $(HDRS) $(BUILD)/vectors.h
	@mkdir -p $(BUILD)/asan
	$(CC) $(ASANFLAGS) -o $@ $(UNIT_SRC) $(UNIT_CORE) $(PLAT_SRC) $(LDLIBS)

$(BUILD)/asan/bridge_sim: $(SIM_SRC) $(CORE_SRC) $(PLAT_SRC) $(HDRS)
	@mkdir -p $(BUILD)/asan
	$(CC) $(ASANFLAGS) -o $@ $(SIM_SRC) $(CORE_SRC) $(PLAT_SRC) $(LDLIBS)

test: $(BUILD)/unit_tests
	$(BUILD)/unit_tests

test-asan: $(BUILD)/asan/unit_tests
	$(BUILD)/asan/unit_tests

# Stack usage of the core at -Os (closest to the ESP-IDF default), largest first.
stack:
	@mkdir -p $(BUILD)/stack
	@for f in $(CORE_SRC); do \
	  $(CC) $(COMMON) -Os -fstack-usage -c $$f -o $(BUILD)/stack/$$(basename $$f .c).o || exit 1; \
	done
	@cat $(BUILD)/stack/*.su | sort -k2,2 -n -r | head -25

clean:
	rm -rf $(BUILD)
