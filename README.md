# p2p-udp

Peer-to-peer chat over UDP with NAT hole punching. **No server, no install, no
dependencies** — one file of pure Python standard library.

## Use it

Runs on plain Python 3.10+ (`python3 p2p.py connect`), or with no clone via
[uv](https://docs.astral.sh/uv/):

**Both machines run the same command:**
```
uvx --from git+https://github.com/debugwatch/p2p-udp connect
```
or just:
```
python3 p2p.py connect
```

1. Each side prints a short **token** (your public `ip:port`, found via STUN).
2. Swap tokens (any chat/email) and paste the other machine's when asked.
3. Both print `[connected]` — type a line, press Enter, it appears on the other side.

## Run straight from the URL (no clone)

`uv run` executes the single file directly from its raw URL:
```
uv run https://raw.githubusercontent.com/debugwatch/p2p-udp/main/p2p.py connect
```
No `uv`? This file is pure stdlib, so pipe it into Python — process substitution
keeps stdin free for pasting the token (a plain `curl | python3` would not):
```
python3 <(curl -sL https://raw.githubusercontent.com/debugwatch/p2p-udp/main/p2p.py) connect
```
`main` serves the latest commit; put a commit SHA in place of `main` to pin a version.

## LAN / no-STUN mode

Set `P2P_ADDR=host:port` to skip STUN and advertise that address directly —
useful on a LAN, or for a local test:
```
P2P_ADDR=127.0.0.1:9001 python3 p2p.py connect   # peer A
P2P_ADDR=127.0.0.1:9002 python3 p2p.py connect   # peer B
```

## Logs

Progress logs (STUN, endpoints, hole-punch probes, traffic) print to **stderr**;
set `P2P_QUIET=1` to silence them. They never touch the token or chat on stdout.

## Trade-offs (read this)

- **Plaintext.** No encryption. Anyone on the path can read messages. Want
  encryption with the same zero-dependency footprint? Use **dist-udp-secure**.
- **Best-effort.** UDP — packets can be dropped or reordered; there's no
  retransmission. Fine for casual chat, not for anything that must not lose data.
- **NAT.** Hole punching works through common cone NATs (home routers, cloud VMs
  with a public IP). If **both** peers are behind symmetric NAT it won't connect —
  that case needs a TURN relay (use **dist-webrtc**).
- Token is tiny ASCII (`base64("ip:port")`), ~20 chars.
