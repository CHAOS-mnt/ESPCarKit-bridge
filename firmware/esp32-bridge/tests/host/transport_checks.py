#!/usr/bin/env python3
"""Integration checks of bridge_core's transport and policies through bridge_sim.

Covers what tools/host_test.py does not: handshake / idle / write-stall /
TX-stall timeouts, the one-handshake-at-a-time rule, SLOW_CONSUMER, the
no-host and HOST_CONFIRMS pairing policies, incoming RFCOMM rejection without
a host, phone auto-connect, connect failure kinds and ACL loss ordering,
pairing authorised by RFCOMM_CONNECT, the host half-close (FIN) and the
RFCOMM transmit chunk limit.
Each check starts its own bridge_sim (shortened timeouts) on 127.0.0.1.

Usage: python3 transport_checks.py [--sim PATH] [--base-port N] [name ...]
Python 3 standard library + tools/bridge_client.py (read-only).
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
import bridge_protocol as P  # noqa: E402
from bridge_client import BridgeClient  # noqa: E402

PSK = "check-psk"
PHONE = "AA:BB:CC:DD:EE:FF"
T = P.MsgType
E = P.ErrorCode


class CheckFailed(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise CheckFailed(msg)


class Sim:
    def __init__(self, sim_path, port, *args):
        self.sim_path, self.port, self.args = sim_path, port, list(args)
        self.lines = []
        self.cond = threading.Condition()
        self.clients = []

    def __enter__(self):
        os.makedirs(os.path.join(HERE, "build"), exist_ok=True)
        self.log = open(os.path.join(HERE, "build", "check_sim.%d.log" % self.port), "w")
        cmd = [self.sim_path, "--bind", "127.0.0.1", "--port", str(self.port), "--psk", PSK,
               "--log-level", "4"] + self.args
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                                     text=True, bufsize=1)
        threading.Thread(target=self._reader, daemon=True).start()
        deadline = time.monotonic() + 5
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                break
            except OSError:
                if time.monotonic() > deadline or self.proc.poll() is not None:
                    raise CheckFailed("bridge_sim did not start")
                time.sleep(0.05)
        time.sleep(0.1)   # let the probe connection's slot be released
        return self

    def _reader(self):
        for line in self.proc.stdout:
            with self.cond:
                self.lines.append(line.rstrip("\n"))
                self.cond.notify_all()

    def __exit__(self, *exc):
        for c in self.clients:
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            self.console("quit")
            self.proc.wait(3)
        except Exception:  # noqa: BLE001
            self.proc.kill()
            self.proc.wait(3)
        self.log.close()

    def console(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def wait_line(self, pred, timeout=3.0, start=0):
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                for i in range(start, len(self.lines)):
                    if pred(self.lines[i]):
                        return i, self.lines[i]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None, None
                self.cond.wait(remaining)

    def status(self):
        with self.cond:
            start = len(self.lines)
        self.console("status")
        _, line = self.wait_line(lambda s: s.startswith("{"), 3, start)
        check(line is not None, "no status from bridge_sim")
        return json.loads(line)

    def wait_status(self, pred, timeout=4.0):
        deadline = time.monotonic() + timeout
        while True:
            st = self.status()
            if pred(st):
                return st
            if time.monotonic() > deadline:
                raise CheckFailed("simulator condition not reached; last status %r" % st)
            time.sleep(0.05)

    def client(self, **kw):
        kw.setdefault("encryption", ENCRYPTION)
        c = BridgeClient("127.0.0.1", self.port, PSK, name="transport_checks", **kw)
        self.clients.append(c)
        return c

    def connect(self, **kw):
        c = self.client(**kw)
        c.connect()
        return c


def raw_frames(sock, timeout):
    """Read until EOF / reset / timeout; return (frames, eof_seen)."""
    parser = P.FrameParser()
    frames = []
    sock.settimeout(timeout)
    try:
        while True:
            data = sock.recv(65536)
            if not data:
                return frames, True
            frames += parser.feed(data)
    except socket.timeout:
        return frames, False
    except OSError:
        return frames, True


def errors_in(frames):
    return [P.ErrorMsg.decode(f.payload) for f in frames if f.type == T.ERROR]


# ---------------------------------------------------------------------------

def c_handshake_timeout(sim_path, port):
    with Sim(sim_path, port, "--handshake-timeout", "0.5"):
        s = socket.create_connection(("127.0.0.1", port))
        t0 = time.monotonic()
        frames, eof = raw_frames(s, 4)
        dt = time.monotonic() - t0
        s.close()
        errs = errors_in(frames)
        check(eof, "connection not closed")
        check(errs and errs[0].code == E.HANDSHAKE_TIMEOUT, "expected ERROR HANDSHAKE_TIMEOUT, got %r" % errs)
        check(0.4 <= dt <= 2.5, "closed after %.2f s" % dt)
        return "ERROR(HANDSHAKE_TIMEOUT) + close after %.2f s" % dt


def c_one_handshake(sim_path, port):
    with Sim(sim_path, port):
        a = socket.create_connection(("127.0.0.1", port))
        time.sleep(0.2)
        b = socket.create_connection(("127.0.0.1", port))
        frames, eof = raw_frames(b, 2)
        b.close()
        check(eof and not frames, "second connection during a handshake was not closed directly")
        a.sendall(P.Hello(1, 1, os.urandom(16), "a").frame())
        frames, _ = raw_frames(a, 0.5)
        a.close()
        check(frames and frames[0].type == T.HELLO_ACK, "first connection not served")
        return "2nd connection closed directly, 1st still gets HELLO_ACK"


def c_idle_timeout(sim_path, port):
    # bridge_init requires tx-stall-timeout < idle-timeout (BRIDGE_PROTOCOL.md §8.4)
    with Sim(sim_path, port, "--idle-timeout", "1", "--tx-stall-timeout", "0.5") as sim:
        c = sim.connect(keepalive=False, dead_timeout=0)
        t0 = time.monotonic()
        check(c.wait_closed(4), "no idle timeout")
        dt = time.monotonic() - t0
        check(c.error is not None and c.error.code == E.IDLE_TIMEOUT, "expected IDLE_TIMEOUT, got %r" % c.error)
        check(0.8 <= dt <= 2.5, "idle timeout after %.2f s" % dt)
        c2 = sim.connect(keepalive=True)
        time.sleep(3)
        check(not c2.closed.is_set(), "keepalive PINGs did not prevent the idle timeout")
        c2.ping()
        return "IDLE_TIMEOUT after %.2f s; PING keepalive keeps the session" % dt


def c_tx_stall(sim_path, port):
    # Note: do not force a tiny SO_RCVBUF on the bridge side here: Linux
    # loopback (MSS ~64 KiB) then withholds the window update after the pause
    # until the client's backed-off zero-window probe, i.e. for > 1 s.
    #
    # bridge_init requires tx-stall-timeout < idle-timeout (§8.4), so a pause
    # ended by TX_STALL alone is never longer than the idle timeout.  To show
    # that paused reads do not count as idle, the phone first trickles (one
    # 64-byte packet every ~1.6 s at 40 B/s: the reads stay paused, but every
    # send restarts the 2.5 s stall timer) for longer than the 3 s idle
    # timeout; then it stops completely and TX_STALL must follow.
    with Sim(sim_path, port, "--idle-timeout", "3", "--tx-stall-timeout", "2.5", "--phone-rx-rate", "40",
             "--mtu", "64", "--h2b-buffer", "2048") as sim:
        c = sim.connect(keepalive=False, dead_timeout=0, sndbuf=8192, rcvbuf=8192)
        opened = c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        errors = []

        def sender():
            try:
                c.send_data(os.urandom(200_000))
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        ev = c.wait_event(T.RFCOMM_CLOSED, 5)
        check(ev is None, "session closed while the phone was still accepting data: %r" % ev)
        check(not c.closed.is_set(), "host session ended while reads were paused: %r" % c.error)
        st = sim.status()
        check(st["h2b_used"] > 0 and st["phone"]["rx_count"] > 0, "no trickle: %r" % st)
        sim.console("phone rate rx 0")
        t0 = time.monotonic()
        ev = c.wait_event(T.RFCOMM_CLOSED, 8)
        dt = time.monotonic() - t0
        check(ev is not None, "no RFCOMM_CLOSED")
        check(ev.reason == P.CloseReason.TX_STALL and ev.session_id == opened.session_id,
              "expected TX_STALL, got %r" % ev)
        check(0.5 <= dt <= 4.0, "TX_STALL %.2f s after the phone stopped (timeout 2.5 s)" % dt)
        t.join(5)
        check(not errors, "sender failed: %r" % errors)
        c.ping()       # no IDLE_TIMEOUT although reads were paused for longer than 3 s
        st = c.get_status()
        check(st.session_id == 0 and st.dropped_bytes > 0, "status after TX_STALL: %r" % st)
        return ("paused > idle timeout while trickling without IDLE_TIMEOUT; TX_STALL %.2f s after the phone "
                "stopped, rest dropped (%d bytes)" % (dt, st.dropped_bytes))


def c_write_stall(sim_path, port):
    with Sim(sim_path, port, "--write-stall-timeout", "0.8", "--phone-mode", "source", "--tcp-sndbuf", "4096",
             "--idle-timeout", "0") as sim:
        c = sim.connect(keepalive=False, dead_timeout=0, sndbuf=4096, rcvbuf=4096)
        c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        c.pause_reading()
        t0 = time.monotonic()
        st = sim.wait_status(lambda s: not s["host_attached"], 5)
        dt = time.monotonic() - t0
        check(st["rfcomm"] == "none", "RFCOMM not closed with the host session: %r" % st)
        check(st["acl_up"], "ACL should stay up")
        c.resume_reading()
        check(c.wait_closed(5), "client did not see the connection end")
        c2 = sim.connect()
        check(c2.ready.session_id == 0, "new host inherited a session")
        return "host dropped %.2f s after it stopped reading; RFCOMM closed, ACL kept" % dt


def c_slow_consumer(sim_path, port):
    with Sim(sim_path, port, "--phone-mode", "source", "--event-reserve", "400", "--tcp-sndbuf", "4096",
             "--close-linger", "10", "--idle-timeout", "0", "--write-stall-timeout", "30") as sim:
        c = sim.connect(keepalive=False, dead_timeout=0, sndbuf=4096, rcvbuf=4096)
        c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        c.pause_reading()
        time.sleep(0.5)
        # PAIRING_COMPLETE(0x18) events (pairing mode is off) until the queue
        # overflows; the kernel socket buffers absorb some first.
        events = 0
        while events < 2000:
            for _ in range(10):
                sim.console("phone pair")
                time.sleep(0.003)
            events += 10
            if not sim.status()["host_attached"]:
                break
        sim.wait_status(lambda s: not s["host_attached"], 5)
        c.resume_reading()
        check(c.wait_closed(5), "connection not closed")
        check(c.error is not None and c.error.code == E.SLOW_CONSUMER,
              "expected ERROR SLOW_CONSUMER, got %r (%s)" % (c.error, c.close_reason))
        c2 = sim.connect()
        check(c2.ready.session_id == 0, "new host inherited a session")
        return "%d events overflowed the queue -> ERROR(SLOW_CONSUMER) delivered behind the queued data" % events


def c_pairing_policies(sim_path, port):
    with Sim(sim_path, port, "--phone-auto-connect", "1.0") as sim:
        c = sim.connect()
        check(c.set_pairing_mode(True).ok, "SET_PAIRING_MODE failed")
        ev = c.wait_event(T.RFCOMM_OPENED, 5)
        check(ev is not None and ev.direction == P.DIRECTION_INCOMING, "no incoming session: %r" % ev)
        pcs = [m for m in c.events() if isinstance(m, P.PairingComplete)]
        check(any(p.status == 0 and p.bonded for p in pcs), "no successful PAIRING_COMPLETE: %r" % pcs)
        check(any(b.addr == PHONE for b in c.list_bonds()), "phone not bonded")
        c.close()
        # no host: incoming RFCOMM is rejected, ACL and bond unaffected
        sim.wait_status(lambda s: not s["host_attached"] and s["rfcomm"] == "none")
        start = len(sim.lines)
        sim.console("phone connect")
        i, _ = sim.wait_line(lambda s: "rejected by the bridge" in s, 3, start)
        check(i is not None, "incoming RFCOMM without host was not rejected")
        # HOST_CONFIRMS
        sim.console("bonds clear")
        c = sim.connect()
        check(c.set_pairing_mode(True, host_confirms=True, timeout_s=60).ok, "SET_PAIRING_MODE failed")
        sim.console("phone pair")
        req = c.wait_event(T.PAIRING_CONFIRM_REQUEST, 3)
        check(req is not None and req.numeric_value == 123456 and req.show_numeric, "confirm request: %r" % req)
        check(c.pairing_reply(PHONE, True).ok, "PAIRING_REPLY failed")
        pc = c.wait_event(T.PAIRING_COMPLETE, 3)
        check(pc is not None and pc.status == 0 and pc.bonded == 1, "pairing complete: %r" % pc)
        return "auto-connect + Just-Works auto-accept, no-host incoming rejected, HOST_CONFIRMS accept"


def c_connect_failures(sim_path, port):
    with Sim(sim_path, port, "--connect-fail", "page_timeout:1", "--connect-guard-timeout", "1") as sim:
        c = sim.connect()
        results = []
        for kind, expect in (("page_timeout", (E.BT_ERROR, 0x04, P.STAGE_SDP)),
                             ("sdp_not_found", (E.NOT_FOUND, 0, P.STAGE_SDP)),
                             ("rfcomm_refused", (E.BT_ERROR, 0x0D, P.STAGE_RFCOMM)),
                             ("hang", (E.TIMEOUT, 0, P.STAGE_SDP))):
            if kind != "page_timeout":
                sim.console("fail " + kind)
                time.sleep(0.1)
            t0 = time.monotonic()
            check(c.rfcomm_connect(PHONE, uuid=P.IAP2_DEVICE_UUID).ok, "RFCOMM_CONNECT refused")
            ev = c.wait_event(T.RFCOMM_CONNECT_FAILED, 5)
            dt = time.monotonic() - t0
            check(ev is not None, "%s: no RFCOMM_CONNECT_FAILED" % kind)
            check((ev.error, ev.bt_status, ev.stage) == expect, "%s: got %r" % (kind, ev))
            results.append("%s->%s" % (kind, P.error_name(ev.error)))
        check(dt >= 0.9, "guard timeout fired after %.2f s" % dt)
        # success, then BT_DISCONNECT: RESPONSE, RFCOMM_CLOSED(HOST_REQUEST), ACL_DISCONNECTED(0x16)
        opened = c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        check(c.bt_disconnect().ok, "BT_DISCONNECT failed")
        closed = c.wait_event(T.RFCOMM_CLOSED, 3)
        acl = c.wait_event(T.ACL_DISCONNECTED, 3)
        check(closed is not None and closed.session_id == opened.session_id and
              closed.reason == P.CloseReason.HOST_REQUEST, "closed: %r" % closed)
        check(acl is not None and acl.hci_reason == 0x16, "acl: %r" % acl)
        # ACL loss with a session: RFCOMM_CLOSED(ACL_LOST) before ACL_DISCONNECTED
        opened = c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        sim.console("acl drop 0x08")
        closed = c.wait_event(T.RFCOMM_CLOSED, 3)
        acl = c.wait_event(T.ACL_DISCONNECTED, 3)
        check(closed is not None and closed.reason == P.CloseReason.ACL_LOST and closed.hci_reason == 8,
              "closed: %r" % closed)
        check(acl is not None and acl.hci_reason == 8, "acl: %r" % acl)
        return ", ".join(results) + "; BT_DISCONNECT and ACL loss ordering ok"


def c_bt_state(sim_path, port):
    with Sim(sim_path, port) as sim:
        c = sim.connect()
        sim.console("bt off")
        ev = c.wait_event(T.BT_STATE, 3)
        check(ev is not None and ev.bt_state == P.BtState.OFF and ev.local_addr == P.ZERO_ADDR, "%r" % ev)
        r = c.rfcomm_connect(PHONE, channel=1)
        check(r.status == E.BT_NOT_READY, "RFCOMM_CONNECT while OFF: %s" % r.status_name)
        sim.console("bt working")
        ev = c.wait_event(T.BT_STATE, 3)
        check(ev is not None and ev.bt_state == P.BtState.WORKING and ev.flags & P.StatusFlag.CONNECTABLE, "%r" % ev)
        return "BT_STATE OFF/WORKING, BT_NOT_READY while off"


def c_outgoing_pairing(sim_path, port):
    # BRIDGE_PROTOCOL.md §5.3: RFCOMM_CONNECT authorises pairing with its target; even with HOST_CONFIRMS
    # on (and pairing mode off) no PAIRING_CONFIRM_REQUEST is sent, the bridge accepts by itself.
    with Sim(sim_path, port) as sim:
        c = sim.connect()
        check(c.set_pairing_mode(False, host_confirms=True).ok, "SET_PAIRING_MODE failed")
        check(not c.list_bonds(), "phone unexpectedly bonded")
        t0 = time.monotonic()
        opened = c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID, timeout=5)
        dt = time.monotonic() - t0
        evs = c.events()
        reqs = [m for m in evs if isinstance(m, P.PairingConfirmRequest)]
        check(not reqs, "PAIRING_CONFIRM_REQUEST sent for the connect target: %r" % reqs)
        pcs = [m for m in evs if isinstance(m, P.PairingComplete)]
        check(any(p.addr == PHONE and p.status == 0 and p.bonded for p in pcs), "no PAIRING_COMPLETE: %r" % pcs)
        check(any(b.addr == PHONE for b in c.list_bonds()), "phone not bonded")
        check(opened.direction == P.DIRECTION_OUTGOING, "%r" % opened)
        return "HOST_CONFIRMS on, unbonded target: paired without a confirm request, session open in %.2f s" % dt


def c_half_close(sim_path, port):
    # BRIDGE_PROTOCOL.md §9: a host that half-closes (FIN) right after its requests still gets every
    # reply; the bridge closes as soon as everything is delivered (close linger 5 s here), then detaches.
    with Sim(sim_path, port, "--close-linger", "5") as sim:
        c = sim.connect(keepalive=False, dead_timeout=0)
        c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        pend = []
        for _ in range(4):
            p = c.alloc_request(T.GET_STATUS)
            c.send_frame(T.GET_STATUS, p.id)
            pend.append(p)
        p = c.alloc_request(T.LIST_BONDS)
        c.send_frame(T.LIST_BONDS, p.id)
        pend.append(p)
        c.sock.shutdown(socket.SHUT_WR)
        t0 = time.monotonic()
        for p in pend:
            r = c.wait_pending(p, 3)
            check(r.ok, "request %d failed: %r" % (p.id, r))
        check(c.wait_closed(4), "bridge did not close after the half-close")
        dt = time.monotonic() - t0
        check(dt < 2.0, "closed %.2f s after the FIN: waited for the linger time instead of the replies" % dt)
        st = sim.wait_status(lambda s: not s["host_attached"] and s["rfcomm"] == "none", 3)
        check(st["acl_up"], "ACL should stay up")
    # output that cannot be delivered (the host stopped reading, the phone streams): closed when the
    # linger time is over
    with Sim(sim_path, port, "--close-linger", "1", "--phone-mode", "source", "--tcp-sndbuf", "4096") as sim:
        c = sim.connect(keepalive=False, dead_timeout=0, sndbuf=4096, rcvbuf=4096)
        c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
        check(len(c.read_exact(4096, 3)) == 4096, "no data from the phone")
        c.pause_reading()
        time.sleep(0.5)
        c.sock.shutdown(socket.SHUT_WR)
        t1 = time.monotonic()
        sim.wait_status(lambda s: not s["host_attached"], 4)
        dt2 = time.monotonic() - t1
        check(0.8 <= dt2 <= 2.5, "undeliverable output: closed %.2f s after the FIN (linger 1 s)" % dt2)
        c.resume_reading()
        check(c.wait_closed(4), "client did not see the connection end")
        sim.wait_status(lambda s: s["rfcomm"] == "none", 3)
        return ("5 replies delivered after the FIN, closed after %.2f s; undeliverable output: closed at the "
                "linger time (%.2f s)" % (dt, dt2))


def c_tx_max_chunk(sim_path, port):
    # RFCOMM frames sent by the bridge carry at most rfcomm_tx_max_chunk (default 358) bytes; 0 = the MTU.
    out = []
    for args, expect in (((), 358), (("--tx-max-chunk", "0"), 990)):
        with Sim(sim_path, port, *args) as sim:
            c = sim.connect()
            opened = c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID)
            check(opened.mtu == 990, "reported MTU changed: %r" % opened)
            data = os.urandom(2048)
            c.send_data(data)
            back = c.read_exact(len(data), 5)
            check(back == data, "echo differs (%d bytes)" % len(back))
            st = sim.status()
            check(st["phone"]["rx_count"] == 2048, "phone received %r bytes" % st["phone"]["rx_count"])
            check(st["phone"]["max_rx_packet"] == expect,
                  "largest RFCOMM frame %d, expected %d (%s)" % (st["phone"]["max_rx_packet"], expect, args))
            out.append("%s -> %d" % (" ".join(args) or "default", st["phone"]["max_rx_packet"]))
    return "2048-byte echo byte-exact; largest frame: " + ", ".join(out)


ENCRYPTION = "auto"

CHECKS = [
    ("handshake-timeout", c_handshake_timeout),
    ("one-handshake", c_one_handshake),
    ("idle-timeout", c_idle_timeout),
    ("tx-stall", c_tx_stall),
    ("write-stall", c_write_stall),
    ("slow-consumer", c_slow_consumer),
    ("pairing-policies", c_pairing_policies),
    ("connect-failures", c_connect_failures),
    ("bt-state", c_bt_state),
    ("outgoing-pairing", c_outgoing_pairing),
    ("half-close", c_half_close),
    ("tx-max-chunk", c_tx_max_chunk),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sim", default=os.path.join(HERE, "build", "bridge_sim"))
    ap.add_argument("--base-port", type=int, default=17700)
    ap.add_argument("--encryption", choices=("auto", "off"), default="auto",
                    help="client policy (section 4.6); off exercises the plaintext Host path")
    ap.add_argument("names", nargs="*")
    a = ap.parse_args()
    global ENCRYPTION
    ENCRYPTION = a.encryption
    failures = 0
    names = a.names or [n for n, _ in CHECKS]
    for i, (name, fn) in enumerate(CHECKS):
        if name not in names:
            continue
        t0 = time.monotonic()
        try:
            detail = fn(a.sim, a.base_port + i)
            print("PASS %-18s %s (%.1f s)" % (name, detail, time.monotonic() - t0), flush=True)
        except Exception as e:  # noqa: BLE001
            failures += 1
            print("FAIL %-18s %s: %s" % (name, type(e).__name__, e), flush=True)
    print("%d check(s), %d failed" % (len(names), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
