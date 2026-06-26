#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# ///
"""Peer-to-peer chat over UDP with NAT hole punching.

No server, no install, NO dependencies -- pure Python standard library.
Runs on plain `python3 p2p.py`, or via `uvx --from git+<repo-url> connect`.

Both machines run the same command:

    python3 p2p.py connect

Each prints a short token (your public ip:port, discovered via STUN). Swap
tokens, paste the other machine's, and you're connected. Type a line and press
Enter to send it. Progress logs are written to stderr (silence with P2P_QUIET=1).

LAN / testing: set P2P_ADDR=host:port to skip STUN and advertise that address
(e.g. your LAN ip, or 127.0.0.1:9001 for a local test).

Note: this is plaintext and best-effort (UDP). For encryption use the
dist-udp-secure variant; for reliability/browser interop use dist-webrtc.
"""
import base64
import os
import socket
import struct
import sys
import threading
import time

STUN_HOST, STUN_PORT = "stun.l.google.com", 19302
STUN_MAGIC = 0x2112A442
CTRL, DATA = b"\x00", b"\x01"  # packet type prefixes

_T0 = time.monotonic()
_QUIET = os.environ.get("P2P_QUIET")


def log(*parts):
    if not _QUIET:
        print(f"[{time.monotonic() - _T0:6.2f}s] [p2p]", *parts, file=sys.stderr, flush=True)


def stun_request(sock):
    """Send a STUN Binding Request; return (public_ip, public_port)."""
    txid = os.urandom(12)
    req = struct.pack(">HHI12s", 0x0001, 0, STUN_MAGIC, txid)
    ip = socket.gethostbyname(STUN_HOST)
    log(f"STUN: querying {STUN_HOST} ({ip}:{STUN_PORT}) for our public address")
    addr = (ip, STUN_PORT)
    sock.settimeout(1.0)
    for attempt in range(1, 6):
        sock.sendto(req, addr)
        try:
            data, _ = sock.recvfrom(2048)
        except socket.timeout:
            log(f"STUN: no reply (attempt {attempt}/5), retrying")
            continue
        got = _parse_stun(data, txid)
        if got:
            sock.settimeout(None)
            return got
    raise RuntimeError("no STUN response (is outbound UDP blocked?)")


def _parse_stun(data, txid):
    if len(data) < 20:
        return None
    _, mlen, magic, rtxid = struct.unpack(">HHI12s", data[:20])
    if magic != STUN_MAGIC or rtxid != txid:
        return None
    i, end = 20, 20 + mlen
    while i + 4 <= end:
        atype, alen = struct.unpack(">HH", data[i:i + 4])
        val = data[i + 4:i + 4 + alen]
        i += 4 + alen + ((4 - alen % 4) % 4)
        if atype in (0x0020, 0x0001) and len(val) >= 8:  # (XOR-)MAPPED-ADDRESS
            port = struct.unpack(">H", val[2:4])[0]
            ip_raw = val[4:8]
            if atype == 0x0020:  # XOR-MAPPED-ADDRESS
                port ^= STUN_MAGIC >> 16
                ip_raw = bytes(b ^ m for b, m in zip(ip_raw, struct.pack(">I", STUN_MAGIC)))
            return socket.inet_ntoa(ip_raw), port
    return None


def enc_token(ip, port):
    return base64.urlsafe_b64encode(f"{ip}:{port}".encode()).decode()


def dec_token(blob):
    ip, port = base64.urlsafe_b64decode(blob.strip()).decode().rsplit(":", 1)
    return ip, int(port)


def setup_socket():
    """Bind a UDP socket and return (sock, (advertised_ip, advertised_port))."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    override = os.environ.get("P2P_ADDR")
    if override:  # LAN / test: skip STUN, advertise+bind this address
        host, port = override.rsplit(":", 1)
        sock.bind((host, int(port)))
        log(f"LAN mode: bound and advertising {host}:{port} (STUN skipped)")
        return sock, (host, int(port))
    sock.bind(("", 0))
    log(f"bound local UDP socket on port {sock.getsockname()[1]}")
    return sock, stun_request(sock)


def read_token(prompt):
    print(prompt, flush=True)
    line = sys.stdin.readline()
    return None if line == "" else line.strip()


def run_session(sock, peer, timeout=30):
    """Hole punch and chat. Probe every 0.5s until a packet arrives (path open),
    then drop to a 15s keepalive. A sender that stops too early would leave the
    other side waiting, so keepalives continue for the whole session."""
    stop = threading.Event()
    connected = threading.Event()

    def sender():
        log(f"hole punching: probing {peer[0]}:{peer[1]} every 0.5s until connected")
        while not stop.is_set():
            try:
                sock.sendto(CTRL + b"ka", peer)
            except OSError:
                break
            if connected.is_set():
                log("send: keepalive -> peer")
            stop.wait(0.5 if not connected.is_set() else 15)

    def receiver():
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                pkt, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if not connected.is_set():
                log(f"got first packet from {addr[0]}:{addr[1]} -> path open")
                connected.set()
            if pkt[:1] == DATA:
                log(f"recv: {len(pkt) - 1} bytes of chat from peer")
                sys.stdout.write("< " + pkt[1:].decode("utf-8", "replace") + "\n")
                sys.stdout.flush()
            else:
                log("recv: keepalive/probe from peer")

    threading.Thread(target=sender, daemon=True).start()
    threading.Thread(target=receiver, daemon=True).start()

    if not connected.wait(timeout):
        stop.set()
        raise RuntimeError("could not reach peer (symmetric NAT/firewall? would need a relay)")
    print("[connected] type a message and press Enter to send\n", flush=True)
    try:
        for line in sys.stdin:
            payload = line.rstrip("\n").encode()
            sock.sendto(DATA + payload, peer)
            log(f"send: {len(payload)} bytes of chat -> peer")
    finally:
        stop.set()


def connect():
    log("starting (mode: plaintext UDP hole punch)")
    sock, (ip, port) = setup_socket()
    log(f"our endpoint is {ip}:{port}")
    token = enc_token(ip, port)
    print("\n----- TOKEN (send this to the other machine) -----", flush=True)
    print(token, flush=True)
    print("----- end TOKEN -----\n", flush=True)
    blob = read_token("Paste the other machine's token, then Enter:")
    if not blob:
        sys.exit("No token given.")
    peer = dec_token(blob)
    log(f"peer endpoint decoded: {peer[0]}:{peer[1]}")
    run_session(sock, peer)


def connect_cmd():
    try:
        connect()
    except KeyboardInterrupt:
        sys.exit(130)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "connect"
    if cmd == "connect":
        connect_cmd()
    else:
        sys.exit("usage: p2p connect")


if __name__ == "__main__":
    main()
