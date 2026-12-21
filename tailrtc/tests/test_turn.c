/*
 * End-to-end check for the TURN relay candidate:
 *  1. tailrtc answerer allocates a TURN relay (long-term credential) and
 *     advertises "typ relay" in the SDP answer
 *  2. a plain UDP "browser" peer sends an ICE STUN Binding request to the
 *     relayed address; the host must receive it as a TURN Data Indication
 *     and answer through a Send Indication, so the peer sees a Binding
 *     success response without any direct host reachability.
 */
#include "tailrtc_internal.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <unistd.h>
#endif

static int parse_field(const char *sdp, const char *key, char *out, size_t cap)
{
    const char *p = strstr(sdp, key);
    if (!p) return -1;
    p += strlen(key);
    const char *e = strstr(p, "\r\n");
    if (!e) return -1;
    size_t n = (size_t)(e - p);
    if (n >= cap) return -1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 0;
}

int main(void)
{
    const char *turn_url = getenv("TAILRTC_TEST_TURN_URL");
    const char *turn_user = getenv("TAILRTC_TEST_TURN_USER");
    const char *turn_pass = getenv("TAILRTC_TEST_TURN_PASS");
    if (!turn_url) turn_url = "turn:127.0.0.1:3590";
    if (!turn_user) turn_user = "rtcuser";
    if (!turn_pass) turn_pass = "rtcpass";

    /* Peer (viewer) UDP socket - the "browser" */
    int psock = socket(AF_INET, SOCK_DGRAM, 0);
    if (psock < 0) { perror("socket"); return 1; }
    struct sockaddr_in paddr;
    memset(&paddr, 0, sizeof(paddr));
    paddr.sin_family = AF_INET;
    paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    paddr.sin_port = 0;
    if (bind(psock, (struct sockaddr *)&paddr, sizeof(paddr)) != 0) { perror("bind"); return 1; }
    socklen_t plen = sizeof(paddr);
    if (getsockname(psock, (struct sockaddr *)&paddr, &plen) != 0) { perror("getsockname"); return 1; }
    unsigned peer_port = ntohs(paddr.sin_port);

    /* Peer DTLS identity is only needed for the offer fingerprint */
    tailrtc_dtls_t *peer_dtls = tailrtc_dtls_create();
    if (!peer_dtls) { fprintf(stderr, "dtls create failed\n"); return 1; }

    const char *peer_ufrag = "peerufrag1";
    const char *peer_pwd = "peerpassword123456789012";

    char offer[4096];
    int olen = snprintf(offer, sizeof(offer),
        "v=0\r\n"
        "o=- 9001 2 IN IP4 127.0.0.1\r\n"
        "s=-\r\n"
        "t=0 0\r\n"
        "a=group:BUNDLE 0\r\n"
        "m=video 9 UDP/TLS/RTP/SAVPF 102\r\n"
        "c=IN IP4 127.0.0.1\r\n"
        "a=candidate:1 1 udp 2122260223 127.0.0.1 %u typ host generation 0\r\n"
        "a=ice-ufrag:%s\r\n"
        "a=ice-pwd:%s\r\n"
        "a=fingerprint:sha-256 %s\r\n"
        "a=setup:active\r\n"
        "a=mid:0\r\n"
        "a=recvonly\r\n"
        "a=rtcp-mux\r\n"
        "a=rtpmap:102 H264/90000\r\n"
        "a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f\r\n",
        peer_port, peer_ufrag, peer_pwd, tailrtc_dtls_fingerprint(peer_dtls));
    if (olen <= 0) { fprintf(stderr, "offer build failed\n"); return 1; }

    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    tailrtc_t *rtc = tailrtc_create(&cfg);
    if (!rtc) { fprintf(stderr, "tailrtc_create failed\n"); return 1; }

#if defined(TAILRTC_TEST_TAILSCALE_ONLY)
    tailrtc_set_tailscale_only(rtc, 1); /* host in tailnet mode */
#endif
    if (tailrtc_set_turn(rtc, turn_url, turn_user, turn_pass) != 0) {
        fprintf(stderr, "FAIL: tailrtc_set_turn(%s)\n", turn_url);
        return 1;
    }

    const char *host_ips[] = { "127.0.0.1" };
    char answer[8192];
    int rc = tailrtc_handle_offer(rtc, offer, host_ips, 1, answer, sizeof(answer));
    if (rc != 0) {
        fprintf(stderr, "FAIL: handle_offer rc=%d (TURN allocation failed?)\n", rc);
        return 1;
    }

    char relay_line[256] = {0};
    const char *rl = strstr(answer, "typ relay");
    if (!rl) {
        fprintf(stderr, "FAIL: answer has no typ relay candidate\n--- answer ---\n%s\n", answer);
        return 1;
    }
    const char *ls = rl;
    while (ls > answer && ls[-1] != '\n') ls--;
    size_t ll = (size_t)(strstr(rl, "\r\n") - ls);
    if (ll >= sizeof(relay_line)) ll = sizeof(relay_line) - 1;
    memcpy(relay_line, ls, ll);
    relay_line[ll] = '\0';
    printf("relay candidate: %s\n", relay_line);

    /* a=candidate:N 1 udp PRIO IP PORT typ relay ... */
    char cand_type[32], ip[64];
    unsigned prio = 0, port = 0, comp = 0, idx = 0;
    if (sscanf(relay_line, "a=candidate:%u %u %31s %u %63s %u", &idx, &comp, cand_type, &prio, ip, &port) != 6) {
        fprintf(stderr, "FAIL: cannot parse relay candidate line\n");
        return 1;
    }
    if (strcmp(ip, "127.0.0.1") != 0 || port == 0) {
        fprintf(stderr, "FAIL: unexpected relay address %s:%u\n", ip, port);
        return 1;
    }
    printf("relay address: %s:%u\n", ip, port);

    char srv_ufrag[64], srv_pwd[128];
    if (parse_field(answer, "a=ice-ufrag:", srv_ufrag, sizeof(srv_ufrag)) != 0 ||
        parse_field(answer, "a=ice-pwd:", srv_pwd, sizeof(srv_pwd)) != 0) {
        fprintf(stderr, "FAIL: cannot parse answer ICE credentials\n");
        return 1;
    }

    /* Build a binding request exactly like an ICE agent would */
    const uint8_t tx_id[12] = {0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,0xA8,0xA9,0xAA,0xAB,0xAC};
    uint8_t req[512];
    int rlen = tailrtc_stun_build_binding_request(
        srv_ufrag, peer_ufrag, srv_pwd, 0x33445566778899AAULL, tx_id, req, sizeof(req));
    if (rlen <= 20) { fprintf(stderr, "FAIL: build binding request\n"); return 1; }

    struct sockaddr_in relay;
    memset(&relay, 0, sizeof(relay));
    relay.sin_family = AF_INET;
    relay.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &relay.sin_addr);

    /* send to the relayed address (not to the host) */
    if (sendto(psock, req, (size_t)rlen, 0, (struct sockaddr *)&relay, sizeof(relay)) < 0) {
        perror("sendto relay"); return 1;
    }

    int ok = 0;
    for (int i = 0; i < 40 && !ok; i++) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(psock, &rfds);
        struct timeval tv = {0, 100000};
        if (select(psock + 1, &rfds, NULL, NULL, &tv) <= 0) continue;
        uint8_t rx[2048];
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(psock, rx, sizeof(rx), 0, (struct sockaddr *)&from, &flen);
        if (n < 20) continue;
        if (rx[0] > 3) continue;                 /* not STUN */
        uint16_t mtype = tailrtc_rd_be16(rx);
        if (mtype != 0x0101) continue;           /* not Binding success response */
        if (memcmp(rx + 8, tx_id, 12) != 0) continue; /* not our transaction */
        printf("got STUN Binding success response: %zd bytes\n", n);
        ok = 1;
    }

    tailrtc_destroy(rtc);
    close(psock);
    if (!ok) {
        fprintf(stderr, "FAIL: no binding success response through the TURN relay\n");
        return 1;
    }
    printf("PASS: TURN relay candidate works (inbound Data Indication + outbound Send Indication)\n");
    return 0;
}
