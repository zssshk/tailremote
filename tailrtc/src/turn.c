/*
 * turn.c - minimal TURN (RFC 5766 / RFC 8656) client for the TailRTC answerer.
 *
 * The viewer (browser) can already reach a TURN server, but the host only ever
 * advertised host candidates, so a browser outside the LAN / tailnet had no
 * usable remote candidate.  This module gives the host its own allocation:
 *   - one UDP allocation on the configured TURN server (long-term credential)
 *   - a relay candidate that is appended to the SDP answer
 *   - CreatePermission for every remote candidate IP from the offer
 *   - Send Indication / Data Indication framing for peer-bound traffic
 *   - Refresh loop driven from the I/O thread
 *
 * Only UDP, indications (no channels), IPv4 peers and a single allocation are
 * supported; that is everything the direct/Tailscale answerer needs.
 */
#include "tailrtc_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define TURN_MAGIC_COOKIE 0x2112A442u
#define TURN_FP_XOR       0x5354554Eu

/* Wire message types (RFC 5766 + RFC 5389 class encoding) */
#define TURN_TYPE_ALLOCATE_REQ    0x0003u
#define TURN_TYPE_ALLOCATE_OK     0x0103u
#define TURN_TYPE_ALLOCATE_ERR    0x0113u
#define TURN_TYPE_REFRESH_REQ     0x0004u
#define TURN_TYPE_REFRESH_OK      0x0104u
#define TURN_TYPE_REFRESH_ERR     0x0114u
#define TURN_TYPE_PERM_REQ        0x0008u
#define TURN_TYPE_PERM_OK         0x0108u
#define TURN_TYPE_PERM_ERR        0x0118u
#define TURN_TYPE_SEND_IND        0x0016u
#define TURN_TYPE_DATA_IND        0x0017u

#define TURN_ATTR_USERNAME        0x0006u
#define TURN_ATTR_MESSAGE_INTEG   0x0008u
#define TURN_ATTR_ERROR_CODE      0x0009u
#define TURN_ATTR_LIFETIME        0x000Du
#define TURN_ATTR_XOR_PEER        0x0012u
#define TURN_ATTR_DATA            0x0013u
#define TURN_ATTR_REALM           0x0014u
#define TURN_ATTR_NONCE           0x0015u
#define TURN_ATTR_XOR_RELAYED     0x0016u
#define TURN_ATTR_REQ_TRANSPORT   0x0019u
#define TURN_ATTR_XOR_MAPPED      0x0020u

#define TURN_MAX_PEER_PERMS TAILRTC_TURN_MAX_PEER_PERMS

/* ---------------------------------------------------------------- MD5 ---- */
/* Long-term credential key = MD5(username ":" realm ":" password) (RFC 8489). */
typedef struct md5_ctx_s {
    uint32_t state[4];
    uint64_t bits;
    uint8_t buf[64];
    size_t used;
} md5_ctx_t;

static uint32_t rol32(uint32_t x, int c) { return (x << c) | (x >> (32 - c)); }

static void md5_block(md5_ctx_t *c, const uint8_t *p)
{
    static const uint32_t K[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u };
    static const int S[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21 };
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        const uint8_t *q = p + 4 * i;
        m[i] = (uint32_t)q[0] | ((uint32_t)q[1] << 8) | ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
    }
    uint32_t a = c->state[0], b = c->state[1], cc = c->state[2], d = c->state[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16) { f = (b & cc) | (~b & d); g = (uint32_t)i; }
        else if (i < 32) { f = (d & b) | (~d & cc); g = (uint32_t)(5 * i + 1) & 15u; }
        else if (i < 48) { f = b ^ cc ^ d; g = (uint32_t)(3 * i + 5) & 15u; }
        else { f = cc ^ (b | ~d); g = (uint32_t)(7 * i) & 15u; }
        uint32_t tmp = d;
        d = cc; cc = b;
        b = b + rol32(a + f + K[i] + m[g], S[i]);
        a = tmp;
    }
    c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += d;
}

static void md5_init(md5_ctx_t *c)
{
    c->state[0] = 0x67452301u; c->state[1] = 0xefcdab89u;
    c->state[2] = 0x98badcfeu; c->state[3] = 0x10325476u;
    c->bits = 0; c->used = 0;
}

static void md5_update(md5_ctx_t *c, const uint8_t *p, size_t len)
{
    c->bits += (uint64_t)len * 8u;
    while (len > 0) {
        size_t take = 64u - c->used;
        if (take > len) take = len;
        memcpy(c->buf + c->used, p, take);
        c->used += take; p += take; len -= take;
        if (c->used == 64u) { md5_block(c, c->buf); c->used = 0; }
    }
}

static void md5_final(md5_ctx_t *c, uint8_t out[16])
{
    uint64_t bits = c->bits;
    uint8_t pad = 0x80u;
    md5_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->used != 56u) md5_update(c, &zero, 1);
    uint8_t lenbuf[8]; /* MD5 length field is little-endian */
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)((bits >> (8 * i)) & 0xFFu);
    /* md5_update over lenbuf must not disturb bits accounting anymore */
    memcpy(c->buf + c->used, lenbuf, 8);
    md5_block(c, c->buf);
    for (int i = 0; i < 4; i++) {
        out[4 * i + 0] = (uint8_t)(c->state[i] >> 0);
        out[4 * i + 1] = (uint8_t)(c->state[i] >> 8);
        out[4 * i + 2] = (uint8_t)(c->state[i] >> 16);
        out[4 * i + 3] = (uint8_t)(c->state[i] >> 24);
    }
}

/* ------------------------------------------------------------- builders --- */
typedef struct tmb_s {
    uint8_t *buf;
    size_t cap;
    size_t pos;
} tmb_t;

static int tmb_attr(tmb_t *m, uint16_t type, const void *val, size_t len)
{
    size_t padded = (len + 3u) & ~(size_t)3u;
    if (m->pos + 4u + padded > m->cap) return -1;
    tailrtc_wr_be16(m->buf + m->pos, type);
    tailrtc_wr_be16(m->buf + m->pos + 2u, (uint16_t)len);
    if (len > 0) memcpy(m->buf + m->pos + 4u, val, len);
    if (padded > len) memset(m->buf + m->pos + 4u + len, 0, padded - len);
    m->pos += 4u + padded;
    return 0;
}

static int tmb_attr_u32(tmb_t *m, uint16_t type, uint32_t v)
{
    uint8_t b[4];
    tailrtc_wr_be32(b, v);
    return tmb_attr(m, type, b, 4);
}

static int tmb_attr_xor_addr(tmb_t *m, uint16_t type, const struct sockaddr *sa)
{
    uint8_t v[20];
    size_t vlen;
    if (!sa) return -1;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        uint32_t ip = tailrtc_rd_be32((const uint8_t *)&s4->sin_addr);
        uint16_t port = (uint16_t)(ntohs(s4->sin_port) ^ 0x2112u);
        v[0] = 0; v[1] = 0x01;
        tailrtc_wr_be16(v + 2, port);
        tailrtc_wr_be32(v + 4, ip ^ TURN_MAGIC_COOKIE);
        vlen = 8;
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            /* dual-stack rtc sockets carry v4 peers as v4-mapped v6; TURN needs v4 */
            uint32_t ip = tailrtc_rd_be32(s6->sin6_addr.s6_addr + 12);
            v[0] = 0; v[1] = 0x01;
            tailrtc_wr_be16(v + 2, (uint16_t)(ntohs(s6->sin6_port) ^ 0x2112u));
            tailrtc_wr_be32(v + 4, ip ^ TURN_MAGIC_COOKIE);
            return tmb_attr(m, type, v, 8);
        }
        v[0] = 0; v[1] = 0x02;
        tailrtc_wr_be16(v + 2, (uint16_t)(ntohs(s6->sin6_port) ^ 0x2112u));
        v[4] = (uint8_t)(s6->sin6_addr.s6_addr[0] ^ 0x21u);
        v[5] = (uint8_t)(s6->sin6_addr.s6_addr[1] ^ 0x12u);
        v[6] = (uint8_t)(s6->sin6_addr.s6_addr[2] ^ 0xA4u);
        v[7] = (uint8_t)(s6->sin6_addr.s6_addr[3] ^ 0x42u);
        memcpy(v + 8, s6->sin6_addr.s6_addr + 4, 12);
        vlen = 20;
    } else {
        return -1;
    }
    return tmb_attr(m, type, v, vlen);
}

static void turn_key(const char *user, const char *realm, const char *pass, uint8_t key[16])
{
    md5_ctx_t c;
    md5_init(&c);
    md5_update(&c, (const uint8_t *)user, strlen(user));
    md5_update(&c, (const uint8_t *)":", 1);
    md5_update(&c, (const uint8_t *)realm, strlen(realm));
    md5_update(&c, (const uint8_t *)":", 1);
    md5_update(&c, (const uint8_t *)pass, strlen(pass));
    md5_final(&c, key);
}

static int tmb_add_mi(tmb_t *m, const uint8_t key[16])
{
    uint8_t hmac[20];
    size_t mi_off = m->pos;
    if (mi_off + 24u > m->cap) return -1;
    tailrtc_wr_be16(m->buf + 2, (uint16_t)((mi_off - 20u) + 24u));
    if (tailrtc_hmac_sha1(key, 16, m->buf, mi_off, hmac) != 0) return -1;
    tailrtc_wr_be16(m->buf + mi_off, TURN_ATTR_MESSAGE_INTEG);
    tailrtc_wr_be16(m->buf + mi_off + 2, 20u);
    memcpy(m->buf + mi_off + 4u, hmac, 20u);
    m->pos = mi_off + 24u;
    return 0;
}

enum {
    TURN_KIND_ALLOCATE = 0,
    TURN_KIND_REFRESH = 1,
    TURN_KIND_PERMISSION = 2
};

static int turn_build_request(tailrtc_t *rtc, int kind,
                              const struct sockaddr_storage *peers, size_t npeers,
                              uint32_t lifetime,
                              uint8_t txid[12], uint8_t *out, size_t cap, size_t *out_len)
{
    tmb_t m = { out, cap, 20 };
    uint16_t wire;
    if (kind == TURN_KIND_ALLOCATE) wire = TURN_TYPE_ALLOCATE_REQ;
    else if (kind == TURN_KIND_REFRESH) wire = TURN_TYPE_REFRESH_REQ;
    else wire = TURN_TYPE_PERM_REQ;

    if (tailrtc_random_bytes(txid, 12) != 0) return -1;
    memset(out, 0, 20);
    tailrtc_wr_be16(out, wire);
    tailrtc_wr_be32(out + 4, TURN_MAGIC_COOKIE);
    memcpy(out + 8, txid, 12);

    if (kind == TURN_KIND_ALLOCATE) {
        /* RFC 5766 14.7: 17 (UDP) is the first octet, the rest is reserved */
        static const uint8_t udp_transport[4] = { 17u, 0u, 0u, 0u };
        if (tmb_attr(&m, TURN_ATTR_REQ_TRANSPORT, udp_transport, 4) != 0) return -1;
    } else if (kind == TURN_KIND_REFRESH) {
        if (tmb_attr_u32(&m, TURN_ATTR_LIFETIME, lifetime) != 0) return -1;
    } else {
        for (size_t i = 0; i < npeers; i++) {
            if (tmb_attr_xor_addr(&m, TURN_ATTR_XOR_PEER,
                                  (const struct sockaddr *)&peers[i]) != 0) return -1;
        }
    }

    if (rtc->turn.have_cred) {
        if (tmb_attr(&m, TURN_ATTR_USERNAME, rtc->turn.username, strlen(rtc->turn.username)) != 0) return -1;
        if (tmb_attr(&m, TURN_ATTR_REALM, rtc->turn.realm, strlen(rtc->turn.realm)) != 0) return -1;
        if (tmb_attr(&m, TURN_ATTR_NONCE, rtc->turn.nonce, strlen(rtc->turn.nonce)) != 0) return -1;
        uint8_t key[16];
        turn_key(rtc->turn.username, rtc->turn.realm, rtc->turn.password, key);
        if (tmb_add_mi(&m, key) != 0) return -1;
        tailrtc_zeroize(key, sizeof(key));
    }

    tailrtc_wr_be16(out + 2, (uint16_t)(m.pos - 20u));
    *out_len = m.pos;
    return 0;
}

/* ------------------------------------------------------------ parsing ----- */
typedef struct turn_attr_s {
    uint16_t type;
    const uint8_t *val;
    uint16_t len;
} turn_attr_t;

static size_t turn_parse_attrs(const uint8_t *pkt, size_t pkt_len,
                               turn_attr_t *out, size_t max_out)
{
    size_t count = 0;
    size_t off = 20;
    while (off + 4u <= pkt_len) {
        uint16_t type = tailrtc_rd_be16(pkt + off);
        uint16_t len = tailrtc_rd_be16(pkt + off + 2u);
        size_t padded = (size_t)((len + 3u) & ~3u);
        if (off + 4u + padded > pkt_len) break;
        if (count < max_out) {
            out[count].type = type;
            out[count].val = pkt + off + 4u;
            out[count].len = len;
            count++;
        }
        if (type == TURN_ATTR_MESSAGE_INTEG) break; /* attributes past MI are not parsed */
        off += 4u + padded;
    }
    return count;
}

static const turn_attr_t *turn_find(const turn_attr_t *attrs, size_t n, uint16_t type)
{
    for (size_t i = 0; i < n; i++) {
        if (attrs[i].type == type) return &attrs[i];
    }
    return NULL;
}

static int turn_parse_xor_addr(const uint8_t *v, uint16_t len,
                               struct sockaddr_storage *out, socklen_t *out_len)
{
    if (len < 8) return -1;
    uint8_t fam = v[1];
    uint16_t port = (uint16_t)(tailrtc_rd_be16(v + 2) ^ 0x2112u);
    memset(out, 0, sizeof(*out));
    if (fam == 0x01) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)out;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        uint32_t ip = tailrtc_rd_be32(v + 4) ^ TURN_MAGIC_COOKIE;
        tailrtc_wr_be32((uint8_t *)&s4->sin_addr, ip);
        *out_len = (socklen_t)sizeof(*s4);
        return 0;
    }
    if (fam == 0x02 && len >= 20) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr.s6_addr[0] = (uint8_t)(v[4] ^ 0x21u);
        s6->sin6_addr.s6_addr[1] = (uint8_t)(v[5] ^ 0x12u);
        s6->sin6_addr.s6_addr[2] = (uint8_t)(v[6] ^ 0xA4u);
        s6->sin6_addr.s6_addr[3] = (uint8_t)(v[7] ^ 0x42u);
        memcpy(s6->sin6_addr.s6_addr + 4, v + 8, 12);
        *out_len = (socklen_t)sizeof(*s6);
        return 0;
    }
    return -1;
}

static int turn_error_code(const turn_attr_t *a)
{
    if (!a || a->len < 4) return 0;
    return (int)(a->val[2] & 0x07) * 100 + (int)a->val[3];
}

/* --------------------------------------------------------- server parse --- */
static int turn_resolve(tailrtc_t *rtc, const char *url)
{
    char host[160];
    uint16_t port = 3478;
    const char *p = url;
    if (strncmp(p, "turns:", 6) == 0) return -1; /* TLS transport not supported */
    if (strncmp(p, "turn:", 5) == 0) p += 5;
    char tmp[160];
    size_t n = strlen(p);
    if (n >= sizeof(tmp)) return -1;
    memcpy(tmp, p, n + 1);
    char *q = strchr(tmp, '?');
    if (q) *q = '\0';
    char *h = tmp;
    char *cport = NULL;
    if (h[0] == '[') {
        char *end = strchr(h, ']');
        if (!end) return -1;
        *end = '\0';
        h++;
        if (end[1] == ':') cport = end + 2;
    } else {
        char *colon = strrchr(h, ':');
        if (colon) { *colon = '\0'; cport = colon + 1; }
    }
    if (strlen(h) >= sizeof(host)) return -1;
    snprintf(host, sizeof(host), "%s", h);
    if (cport && *cport) {
        long v = strtol(cport, NULL, 10);
        if (v <= 0 || v > 65535) return -1;
        port = (uint16_t)v;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo *res = NULL;
    char ps[8];
    snprintf(ps, sizeof(ps), "%u", (unsigned)port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) return -1;
    if (res->ai_addrlen > sizeof(rtc->turn.server)) {
        freeaddrinfo(res);
        return -1;
    }
    struct sockaddr_storage raw;
    memset(&raw, 0, sizeof(raw));
    memcpy(&raw, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);

    /* A dual-stack rtc socket (AF_INET6) needs the v4-mapped form */
    struct sockaddr_storage norm;
    socklen_t norm_len = 0;
    if (tailrtc_normalize_peer_addr(rtc, &raw, &norm, &norm_len) != 0) {
        return -1;
    }
    memset(&rtc->turn.server, 0, sizeof(rtc->turn.server));
    rtc->turn.server = norm;
    rtc->turn.server_len = norm_len;
    rtc->turn.server_resolved = 1;
    return 0;
}

static int turn_send_raw(tailrtc_t *rtc, const uint8_t *buf, size_t len)
{
    ssize_t n = tailrtc_sendto(rtc->sock, buf, len, 0,
                               (const struct sockaddr *)&rtc->turn.server,
                               rtc->turn.server_len);
    (void)buf;
    (void)len;
    (void)errno;
    (void)getenv;
    return n < 0 ? -1 : 0;
}

/* Wait for the transaction matching txid.  Returns 0 and copies the packet. */
static int turn_wait(tailrtc_t *rtc, const uint8_t txid[12], uint8_t *out, size_t cap,
                     size_t *out_len, uint64_t deadline_ms)
{
    for (;;) {
        uint64_t now = tailrtc_now_ms();
        if (now >= deadline_ms) return -1;
        uint64_t left = deadline_ms - now;
        if (left > 200u) left = 200u;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(rtc->sock, &rfds);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = (long)(left * 1000u);
#if defined(_WIN32)
        int sr = select(0, &rfds, NULL, NULL, &tv);
#else
        int sr = select((int)rtc->sock + 1, &rfds, NULL, NULL, &tv);
#endif
        if (sr < 0) return -1;
        if (sr == 0) continue;
        uint8_t buf[1500];
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        ssize_t n = tailrtc_recvfrom(rtc->sock, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&from, &from_len);
        if (n < 20) continue;
        if (memcmp(buf + 8, txid, 12) != 0) {
            /* not our transaction: hand it back to the I/O loop later by
             * re-injecting is not possible here, drop (only control replies expected) */
            continue;
        }
        if ((size_t)n > cap) return -1;
        memcpy(out, buf, (size_t)n);
        *out_len = (size_t)n;
        return 0;
    }
}

static int turn_note_challenge(tailrtc_t *rtc, const uint8_t *pkt, size_t len)
{
    turn_attr_t attrs[32];
    size_t n = turn_parse_attrs(pkt, len, attrs, sizeof(attrs) / sizeof(attrs[0]));
    const turn_attr_t *realm = turn_find(attrs, n, TURN_ATTR_REALM);
    const turn_attr_t *nonce = turn_find(attrs, n, TURN_ATTR_NONCE);
    if (!realm || !nonce) return -1;
    size_t rl = realm->len < sizeof(rtc->turn.realm) - 1 ? realm->len : sizeof(rtc->turn.realm) - 1;
    size_t nl = nonce->len < sizeof(rtc->turn.nonce) - 1 ? nonce->len : sizeof(rtc->turn.nonce) - 1;
    memcpy(rtc->turn.realm, realm->val, rl);
    rtc->turn.realm[rl] = '\0';
    memcpy(rtc->turn.nonce, nonce->val, nl);
    rtc->turn.nonce[nl] = '\0';
    rtc->turn.have_cred = 1;
    return 0;
}

/* Build, send, wait, retry on 401/438.  On success *resp_len is set. */
static int turn_transact(tailrtc_t *rtc, int kind, const struct sockaddr_storage *peers,
                         size_t npeers, uint32_t lifetime,
                         uint8_t *resp, size_t resp_cap, size_t *resp_len, int timeout_ms)
{
    for (int attempt = 0; attempt < 2; attempt++) {
        uint8_t txid[12];
        uint8_t req[1024];
        size_t req_len = 0;
        if (turn_build_request(rtc, kind, peers, npeers, lifetime, txid, req, sizeof(req), &req_len) != 0) {
            return -1;
        }
        if (turn_send_raw(rtc, req, req_len) != 0) return -1;
        uint64_t deadline = tailrtc_now_ms() + (uint64_t)timeout_ms;
        size_t rlen = 0;
        if (turn_wait(rtc, txid, resp, resp_cap, &rlen, deadline) != 0) {
            return -1;
        }
        *resp_len = rlen;

        turn_attr_t attrs[32];
        size_t n = turn_parse_attrs(resp, rlen, attrs, sizeof(attrs) / sizeof(attrs[0]));
        const turn_attr_t *err = turn_find(attrs, n, TURN_ATTR_ERROR_CODE);
        int code = turn_error_code(err);
        if (code == 401 || code == 438) {
            if (turn_note_challenge(rtc, resp, rlen) != 0) return -1;
            continue;
        }
        if (code != 0) return -1;
        uint16_t wire = tailrtc_rd_be16(resp);
        if (wire == TURN_TYPE_ALLOCATE_ERR || wire == TURN_TYPE_REFRESH_ERR ||
            wire == TURN_TYPE_PERM_ERR || wire == TURN_TYPE_ALLOCATE_REQ) {
            (void)wire;
            return -1;
        }
        return 0;
    }
    return -1;
}

/* ----------------------------------------------------------- permissions -- */
static int turn_perm_present(const tailrtc_t *rtc, const struct sockaddr_storage *peer_ip)
{
    for (size_t i = 0; i < TURN_MAX_PEER_PERMS; i++) {
        if (!rtc->turn.perms[i].used) continue;
        if (rtc->turn.perms[i].addr.ss_family == AF_INET && peer_ip->ss_family == AF_INET) {
            const struct sockaddr_in *a = (const struct sockaddr_in *)&rtc->turn.perms[i].addr;
            const struct sockaddr_in *b = (const struct sockaddr_in *)peer_ip;
            if (a->sin_addr.s_addr == b->sin_addr.s_addr) return 1;
        } else if (rtc->turn.perms[i].addr.ss_family == AF_INET6 && peer_ip->ss_family == AF_INET6) {
            const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&rtc->turn.perms[i].addr;
            const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)peer_ip;
            if (memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(struct in6_addr)) == 0) return 1;
        }
    }
    return 0;
}

static int turn_perm_add(tailrtc_t *rtc, const struct sockaddr_storage *peer_ip, uint64_t now)
{
    size_t slot = TURN_MAX_PEER_PERMS;
    size_t oldest = 0;
    for (size_t i = 0; i < TURN_MAX_PEER_PERMS; i++) {
        if (!rtc->turn.perms[i].used) { slot = i; break; }
        if (rtc->turn.perms[i].created_ms < rtc->turn.perms[oldest].created_ms) oldest = i;
    }
    if (slot == TURN_MAX_PEER_PERMS) slot = oldest;
    rtc->turn.perms[slot].addr = *peer_ip;
    rtc->turn.perms[slot].used = 1;
    rtc->turn.perms[slot].created_ms = now;
    return (int)slot;
}

/* Send CreatePermission for the given peer IPs (up to 4 per transaction). */
static int turn_same_ip(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    uint32_t a4 = 0, b4 = 0;
    if (a->ss_family == AF_INET) {
        memcpy(&a4, &((const struct sockaddr_in *)a)->sin_addr, 4);
    } else if (a->ss_family == AF_INET6 &&
               IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)a)->sin6_addr)) {
        memcpy(&a4, ((const struct sockaddr_in6 *)a)->sin6_addr.s6_addr + 12, 4);
    } else {
        a4 = 0;
    }
    if (b->ss_family == AF_INET) {
        memcpy(&b4, &((const struct sockaddr_in *)b)->sin_addr, 4);
    } else if (b->ss_family == AF_INET6 &&
               IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)b)->sin6_addr)) {
        memcpy(&b4, ((const struct sockaddr_in6 *)b)->sin6_addr.s6_addr + 12, 4);
    } else {
        b4 = 0;
    }
    if (a4 || b4) return a4 == b4;
    if (a->ss_family == AF_INET6 && b->ss_family == AF_INET6) {
        return memcmp(&((const struct sockaddr_in6 *)a)->sin6_addr,
                      &((const struct sockaddr_in6 *)b)->sin6_addr, sizeof(struct in6_addr)) == 0;
    }
    return 0;
}

/* Send one CreatePermission per peer IP.  Permissions are per-IP on the server,
 * so a single bad peer must not fail the whole batch (coturn rejects its own
 * address with 403, which killed a 4-peer batch in the first deployment).
 * Returns the number of permissions the server accepted; new ones are recorded
 * in the local table so the refresh loop keeps them alive. */
static int turn_create_permission(tailrtc_t *rtc, const struct sockaddr_storage *peers,
                                  size_t npeers, int timeout_ms)
{
    int ok = 0;
    uint64_t now = tailrtc_now_ms();
    for (size_t i = 0; i < npeers; i++) {
        struct sockaddr_storage p = peers[i];
        if (p.ss_family == AF_INET) {
            ((struct sockaddr_in *)&p)->sin_port = 0;
        } else if (p.ss_family == AF_INET6) {
            ((struct sockaddr_in6 *)&p)->sin6_port = 0;
        } else {
            continue;
        }
        if (turn_same_ip(&p, &rtc->turn.server)) {
            continue; /* server refuses its own address as a peer */
        }
        uint8_t resp[512];
        size_t rlen = 0;
        if (turn_transact(rtc, TURN_KIND_PERMISSION, &p, 1, 0,
                          resp, sizeof(resp), &rlen, timeout_ms) == 0) {
            if (!turn_perm_present(rtc, &p)) {
                (void)turn_perm_add(rtc, &p, now);
            }
            ok++;
        }
    }
    return ok;
}

/* ------------------------------------------------------------- public ----- */
void tailrtc_turn_reset(tailrtc_t *rtc)
{
    if (!rtc) return;
    memset(&rtc->turn, 0, sizeof(rtc->turn));
}

int tailrtc_turn_configure(tailrtc_t *rtc, const char *server, const char *user, const char *pass)
{
    if (!rtc || !server || !user || !pass) return -1;
    tailrtc_turn_reset(rtc);
    if (turn_resolve(rtc, server) != 0) return -1;
    snprintf(rtc->turn.username, sizeof(rtc->turn.username), "%s", user);
    snprintf(rtc->turn.password, sizeof(rtc->turn.password), "%s", pass);
    rtc->turn.configured = 1;
    rtc->turn.last_perm_ms = 0;
    return 0;
}

int tailrtc_turn_allocate(tailrtc_t *rtc)
{
    if (!rtc || !rtc->turn.configured) return 0;
    if (rtc->turn.active) return 0;

    uint8_t resp[1024];
    size_t rlen = 0;
    if (turn_transact(rtc, TURN_KIND_ALLOCATE, NULL, 0, 600u,
                      resp, sizeof(resp), &rlen, 1500) != 0) {
        return -1;
    }
    turn_attr_t attrs[32];
    size_t n = turn_parse_attrs(resp, rlen, attrs, sizeof(attrs) / sizeof(attrs[0]));
    const turn_attr_t *relayed = turn_find(attrs, n, TURN_ATTR_XOR_RELAYED);
    const turn_attr_t *life = turn_find(attrs, n, TURN_ATTR_LIFETIME);
    struct sockaddr_storage ra;
    socklen_t ralen = 0;
    if (!relayed || turn_parse_xor_addr(relayed->val, relayed->len, &ra, &ralen) != 0) {
        return -1;
    }
    char ipbuf[64];
    uint16_t rport = 0;
    if (ra.ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)&ra;
        if (!inet_ntop(AF_INET, &s4->sin_addr, ipbuf, sizeof(ipbuf))) return -1;
        rport = ntohs(s4->sin_port);
    } else {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&ra;
        if (!inet_ntop(AF_INET6, &s6->sin6_addr, ipbuf, sizeof(ipbuf))) return -1;
        rport = ntohs(s6->sin6_port);
    }
    snprintf(rtc->turn.relay_ip, sizeof(rtc->turn.relay_ip), "%s", ipbuf);
    rtc->turn.relay_port = rport;
    rtc->turn.lifetime_s = life && life->len >= 4 ? tailrtc_rd_be32(life->val) : 600u;
    if (rtc->turn.lifetime_s < 120u) rtc->turn.lifetime_s = 120u;
    rtc->turn.alloc_ms = tailrtc_now_ms();
    rtc->turn.active = 1;

    /* Pre-create permissions for the remote candidates we already parsed. */
    struct sockaddr_storage peers[TAILRTC_MAX_CANDIDATES];
    size_t pn = 0;
    for (size_t i = 0; i < rtc->remote_candidate_count && i < TAILRTC_MAX_CANDIDATES; i++) {
        const struct sockaddr_storage *cand = &rtc->remote_candidates[i];
        struct sockaddr_storage iponly = *cand;
        if (iponly.ss_family == AF_INET) ((struct sockaddr_in *)&iponly)->sin_port = 0;
        else if (iponly.ss_family == AF_INET6) ((struct sockaddr_in6 *)&iponly)->sin6_port = 0;
        else continue;
        if (turn_perm_present(rtc, &iponly)) continue;
        peers[pn++] = iponly;
        if (pn >= TAILRTC_MAX_CANDIDATES) break;
    }
    if (pn > 0) {
        (void)turn_create_permission(rtc, peers, pn, 600);
        rtc->turn.last_perm_ms = tailrtc_now_ms();
    }
    return 0;
}

/*
 * Send an application packet to a peer through the allocation.
 * Returns the number of payload bytes (as if sent directly) or -1.
 */
int tailrtc_turn_send_indication(tailrtc_t *rtc, const struct sockaddr_storage *peer,
                                 socklen_t peer_len,
                                 const uint8_t *data, size_t len)
{
    (void)peer_len;
    if (!rtc || !rtc->turn.active || !data || len == 0) return -1;
    if (len > 1450u) return -1;
    uint8_t buf[1600];
    memset(buf, 0, 20);
    tailrtc_wr_be16(buf, TURN_TYPE_SEND_IND);
    tailrtc_wr_be32(buf + 4, TURN_MAGIC_COOKIE);
    if (tailrtc_random_bytes(buf + 8, 12) != 0) return -1;
    tmb_t m = { buf, sizeof(buf), 20 };
    if (tmb_attr_xor_addr(&m, TURN_ATTR_XOR_PEER, (const struct sockaddr *)peer) != 0) return -1;
    if (tmb_attr(&m, TURN_ATTR_DATA, data, len) != 0) return -1;
    tailrtc_wr_be16(buf + 2, (uint16_t)(m.pos - 20u));
    if (turn_send_raw(rtc, buf, m.pos) != 0) return -1;
    return (int)len;
}

/* Called from the I/O loop when a packet arrives from the TURN server.
 * Data Indication -> 1 with peer + payload filled.  Control reply -> 0. */
int tailrtc_turn_handle_packet(tailrtc_t *rtc, const uint8_t *pkt, size_t pkt_len,
                               struct sockaddr_storage *peer_out, socklen_t *peer_len_out,
                               const uint8_t **data_out, size_t *data_len_out)
{
    if (!rtc || !rtc->turn.configured || pkt_len < 20) return 0;
    uint16_t wire = tailrtc_rd_be16(pkt);
    turn_attr_t attrs[32];
    size_t n = turn_parse_attrs(pkt, pkt_len, attrs, sizeof(attrs) / sizeof(attrs[0]));

    if (wire == TURN_TYPE_DATA_IND) {
        const turn_attr_t *peer = turn_find(attrs, n, TURN_ATTR_XOR_PEER);
        const turn_attr_t *data = turn_find(attrs, n, TURN_ATTR_DATA);
        if (!peer || !data) return 0;
        struct sockaddr_storage paddr;
        socklen_t plen = 0;
        if (turn_parse_xor_addr(peer->val, peer->len, &paddr, &plen) != 0) return 0;
        *peer_out = paddr;
        if (peer_len_out) *peer_len_out = plen;
        *data_out = data->val;
        *data_len_out = data->len;
        return 1;
    }

    if (wire == TURN_TYPE_ALLOCATE_OK) {
        const turn_attr_t *life = turn_find(attrs, n, TURN_ATTR_LIFETIME);
        if (life && life->len >= 4) {
            uint32_t lt = tailrtc_rd_be32(life->val);
            if (lt >= 120u) rtc->turn.lifetime_s = lt;
        }
        rtc->turn.alloc_ms = tailrtc_now_ms();
        return 0;
    }

    /* Error replies: refresh the nonce so the next transaction authenticates. */
    {
        const turn_attr_t *err = turn_find(attrs, n, TURN_ATTR_ERROR_CODE);
        int code = turn_error_code(err);
        if (code == 401 || code == 438) (void)turn_note_challenge(rtc, pkt, pkt_len);
    }
    return 0;
}

/* Refresh loop, called from the I/O thread. */
void tailrtc_turn_tick(tailrtc_t *rtc, uint64_t now_ms)
{
    if (!rtc || !rtc->turn.active) return;

    uint32_t life = rtc->turn.lifetime_s ? rtc->turn.lifetime_s : 600u;
    uint64_t life_ms = (uint64_t)life * 1000u;
    uint64_t refresh_after = life_ms > 120000u ? life_ms - 60000u : life_ms / 2u;
    if (now_ms - rtc->turn.alloc_ms >= refresh_after) {
        uint8_t resp[512];
        size_t rlen = 0;
        if (turn_transact(rtc, TURN_KIND_REFRESH, NULL, 0, life,
                          resp, sizeof(resp), &rlen, 400) == 0) {
            rtc->turn.alloc_ms = now_ms;
        }
    }

    if (now_ms - rtc->turn.last_perm_ms >= 180000u) {
        struct sockaddr_storage peers[TAILRTC_MAX_CANDIDATES];
        size_t pn = 0;
        for (size_t i = 0; i < TURN_MAX_PEER_PERMS; i++) {
            if (!rtc->turn.perms[i].used) continue;
            peers[pn++] = rtc->turn.perms[i].addr;
            if (pn >= TAILRTC_MAX_CANDIDATES) break;
        }
        if (pn > 0) {
            (void)turn_create_permission(rtc, peers, pn, 300);
        }
        rtc->turn.last_perm_ms = now_ms;
    }
}

/* Track a peer address observed via the allocation; returns 1 if a permission
 * request was needed and sent (non-blocking best effort). */
int tailrtc_turn_track_peer(tailrtc_t *rtc, const struct sockaddr_storage *peer)
{
    if (!rtc || !rtc->turn.active) return 0;
    struct sockaddr_storage iponly = *peer;
    if (iponly.ss_family == AF_INET) ((struct sockaddr_in *)&iponly)->sin_port = 0;
    else if (iponly.ss_family == AF_INET6) ((struct sockaddr_in6 *)&iponly)->sin6_port = 0;
    else return 0;
    if (turn_perm_present(rtc, &iponly)) return 0;
    return turn_create_permission(rtc, &iponly, 1, 150) > 0 ? 1 : 0;
}

int tailrtc_turn_active(const tailrtc_t *rtc)
{
    return rtc && rtc->turn.active ? 1 : 0;
}
