# TailRTC TURN relay fork (answerer side)

`tailremote` v2.4.0 (commit d5f4994) + minimal TURN client for the **host** side.
Problem: the SDP answer only carried `typ host` candidates (addresses such as
`192.168.x.x` / `100.64..x.x`), so a browser outside the LAN/tailnet could not
open WebRTC media at all. Patching the viewer's `iceServers` was not enough
because Chromium still had no reachable remote candidate to pair with.

What this fork adds:

| File | Change |
|---|---|
| `tailrtc/src/turn.c` (new) | RFC 5766 UDP client: Allocate (long-term credential, 401/438 challenge handling), CreatePermission, Refresh, Send Indication / Data Indication. MD5 for the long-term key + HMAC-SHA1 MESSAGE-INTEGRITY. Dual-stack socket support (v4-mapped peer addresses are converted back to IPv4 for TURN attributes). |
| `tailrtc/src/tailrtc_internal.h` | `tailrtc_turn_t` state inside `tailrtc_t`; answer params gain `relay_ip` / `relay_port`; internal TURN prototypes; `tailrtc_send_peer()` prototype. |
| `tailrtc/include/tailrtc.h` | Public `tailrtc_set_turn(rtc, server, user, pass)` (call before `tailrtc_handle_offer`). |
| `tailrtc/src/tailrtc.c` | `tailrtc_set_turn`; env auto-config in `tailrtc_create` (`TAILREMOTE_TURN_URL/_USER/_PASS`); allocation before the answer is generated; tailscale-only candidate filter accepts non-Tailscale candidates when TURN is configured. |
| `tailrtc/src/sdp_answer.c` | Emits `a=candidate:<n+1> 1 udp 16776959 <relay_ip> <relay_port> typ relay raddr 0.0.0.0 rport 0 generation 0` after the host candidates. |
| `tailrtc/src/tailrtc_transport.c` | `tailrtc_send_peer()` routes non-Tailscale peer traffic through TURN Send Indication; Data Indications are unwrapped and fed into the existing STUN/DTLS/RTCP handlers; permission tracking for every observed peer IP; allocation/permission refresh from the I/O thread; tailscale-only gates bypassed while a relay is active. |
| `tailrtc/src/tailrtc_media.c` | RTP/RTCP/RTX sends go through `tailrtc_send_peer()` so media reaches the peer via TURN too. |
| `tailrtc/CMakeLists.txt` | Builds `src/turn.c`. |
| `tailrtc/tests/test_turn.c` (new) | End-to-end test: relay candidate in the answer + plain-UDP "browser" sends a STUN Binding request to the relayed address and must receive the Binding success response through the allocation. |

## Configure the host

Environment variables (read by `tailrtc_create` at session creation):

```bash
TAILREMOTE_TURN_URL="turn:152.67.201.200:3478?transport=udp"
TAILREMOTE_TURN_USER="1800359163:tailremote"      # coturn use-auth-secret REST format
TAILREMOTE_TURN_PASS="flKXTB6d1cuZqt9xSMVXrs7jFBs="
```

Windows (TailRemote runs in the interactive session via the `TailRemoteStart` task):

```powershell
setx /M TAILREMOTE_TURN_URL "turn:152.67.201.200:3478?transport=udp"
setx /M TAILREMOTE_TURN_USER "1800359163:tailremote"
setx /M TAILREMOTE_TURN_PASS "flKXTB6d1cuZqt9xSMVXrs7jFBs="
# 重新拉起 TailRemote（任务计划里重跑 TailRemoteStart / 或重启 TailRemote.exe）
```

Linux (systemd unit for the host process):

```ini
[Service]
Environment=TAILREMOTE_TURN_URL=turn:152.67.201.200:3478?transport=udp
Environment=TAILREMOTE_TURN_USER=1800359163:tailremote
Environment=TAILREMOTE_TURN_PASS=flKXTB6d1cuZqt9xSMVXrs7jFBs=
```

Or programmatically before `tailrtc_handle_offer()`:

```c
tailrtc_set_turn(rtc, "turn:152.67.201.200:3478?transport=udp",
                 "1800359163:tailremote", "flKXTB6d1cuZqt9xSMVXrs7jFBs=");
```

The browser side needs no additional TURN configuration beyond the patched
`Web/app.js` `iceServers` (already present on the host: `turn:152.67.201.200:3478`
plus `stun:stun.cloudflare.com:3478`).  A browser with only STUN also works:
the host creates permission for the observed peer address and replies through
the same allocation.

## Build (Linux, OpenSSL backend)

```bash
cd tailrtc
cmake -S . -B build -DTAILRTC_CRYPTO_BACKEND=openssl -DTAILRTC_BUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j8
ctest --test-dir build --output-on-failure
```

Windows host build (upstream script, Visual Studio 2022 Build Tools):

```powershell
.\windows\build.ps1 -Architecture x64
```

## Verify locally (coturn)

```bash
turnserver -n -p 3590 --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
  --external-ip=127.0.0.1 --realm=tailrtc.test --lt-cred-mech \
  --user=rtcuser:rtcpass --no-tls --no-dtls --no-cli \
  --fingerprint --allow-loopback-peers --log-file=stdout &

gcc -O1 -g -Itailrtc/include -Itailrtc/src tailrtc/tests/test_turn.c \
    tailrtc/build/libtailrtc.a -lssl -lcrypto -lpthread -lm -o /tmp/test_turn
TAILRTC_TEST_TURN_URL=turn:127.0.0.1:3590 \
TAILRTC_TEST_TURN_USER=rtcuser TAILRTC_TEST_TURN_PASS=rtcpass /tmp/test_turn
```

Expected:

```
relay candidate: a=candidate:2 1 udp 16776959 127.0.0.1 62393 typ relay raddr 0.0.0.0 rport 0 generation 0
relay address: 127.0.0.1:62393
got STUN Binding success response: 64 bytes
PASS: TURN relay candidate works (inbound Data Indication + outbound Send Indication)
```

## Limits / next steps

- UDP only; no `turns:` (TLS) transport; no channel data (Send/Data indications only).
- Single allocation per session; IPv6 relay addresses are parsed but the peer side
  ships IPv4 allocations on coturn in our setup.
- The tailscale-only enforcement is relaxed while a relay is active (peers become
  public addresses by design); set `TAILREMOTE_TURN_*` only on hosts where a relay
  is intended.
- Re-apply the `Web/app.js` `iceServers` patch after every TailRemote upgrade, and
  rebuild the host from this fork if the upstream engine is upgraded.
