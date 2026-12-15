/* One NO_SYS lwIP instance, serviced only by the desktop loop. All transfers
   are asynchronous, including browser requests and simultaneous shell jobs. */
#include "nic.h"
#include "web.h"
#include <lwip/init.h>
#include <lwip/dhcp.h>
#include <lwip/dns.h>
#include <lwip/tcp.h>
#include <lwip/etharp.h>
#include <lwip/timeouts.h>
#include <netif/ethernet.h>
#include <bearssl.h>
#include "anchors.h"

static struct netif lan;
static const char *adapter;
static u8 mac[6];
static u64 next_link, rx_count, tx_count;
static bool rdrand;
u32 sys_now(void) { return (u32)time_ms(); }
static bool entropy(u64 *word) {
    if (!rdrand) return false;
    for (int i = 0; i < 16; i++) {
        u8 ok;
        __asm__ volatile("rdrand %0; setc %1" : "=r"(*word), "=qm"(ok) : : "cc");
        if (ok) return true;
    }
    return false;
}
u32 net_random(void) {
    u64 word;
    if (entropy(&word)) return (u32)word;
    static u32 s;
    s ^= rdtsc(); s ^= s << 13; s ^= s >> 17; s ^= s << 5;
    return s;
}
static err_t send_frame(struct netif *iface, struct pbuf *p) {
    u8 frame[1518];
    if (p->tot_len > sizeof frame || pbuf_copy_partial(p, frame, p->tot_len, 0) != p->tot_len) return ERR_BUF;
    if (!nic_send(frame, p->tot_len)) return ERR_MEM;
    tx_count++; return ERR_OK;
}
static err_t configure(struct netif *iface) {
    iface->name[0] = 'e'; iface->name[1] = 'n'; iface->mtu = 1500;
    iface->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    iface->hwaddr_len = 6; memcpy(iface->hwaddr, mac, 6);
    iface->output = etharp_output; iface->linkoutput = send_frame;
    return ERR_OK;
}
static bool online(void) { return adapter && netif_is_link_up(&lan) && !ip4_addr_isany_val(*netif_ip4_addr(&lan)); }
static void address_changed(struct netif *iface) {
    if (online()) klog("net: DHCP address %s", ip4addr_ntoa(netif_ip4_addr(iface)));
}
void net_init(void) {
    u32 a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    rdrand = (c & (1u << 30)) != 0;
    adapter = nic_start(mac);
    if (!adapter) { klog("net: no supported wired adapter"); return; }
    lwip_init();
    if (!netif_add(&lan, NULL, NULL, NULL, NULL, configure, ethernet_input)) { adapter = NULL; return; }
    netif_set_default(&lan); netif_set_status_callback(&lan, address_changed); netif_set_up(&lan);
    if (nic_link()) netif_set_link_up(&lan);
    klog("net: %s, link %s; TLS entropy %s", adapter, netif_is_link_up(&lan) ? "up" : "down", rdrand ? "ready" : "unavailable");
    if (dhcp_start(&lan)) klog("net: DHCP startup failed");
}
void net_info(char *buf, size_t cap) {
    if (!adapter) { strlcpy(buf, "No supported Ethernet adapter", cap); return; }
    char ip[16], gw[16], dns[16], mask[16];
    ip4addr_ntoa_r(netif_ip4_addr(&lan), ip, 16); ip4addr_ntoa_r(netif_ip4_gw(&lan), gw, 16);
    ip4addr_ntoa_r(netif_ip4_netmask(&lan), mask, 16); ipaddr_ntoa_r(dns_getserver(0), dns, 16);
    ksnprintf(buf, cap, "%s  -  %s\nIPv4: %s\nNetmask: %s\nGateway: %s\nDNS: %s\nMAC: %02x:%02x:%02x:%02x:%02x:%02x\nReceived: %lu frames   Sent: %lu frames",
        adapter, online() ? "Connected" : netif_is_link_up(&lan) ? "Waiting for DHCP" : "Cable unplugged", ip, mask, gw, dns,
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], rx_count, tx_count);
}

typedef struct { br_ssl_client_context client; br_x509_minimal_context cert; u8 buf[BR_SSL_BUFSIZE_BIDI]; } tls_t;
typedef struct job {
    web_t w;
    struct job *next;
    struct tcp_pcb *pcb;
    struct pbuf *rx;
    tls_t *tls;
    url_t url;
    char request[URL_MAX + 512];
    u32 capacity, sent, request_len;
    u64 deadline, token;
    int redirects;
    bool connected, eof, resolving;
} job_t;
static job_t *jobs;
static u64 token;
static void finish(job_t *j, int code, const char *state) {
    j->w.state = state; j->w.error = code; j->w.done = true;
}
static void disconnect(job_t *j) {
    if (j->pcb) {
        tcp_arg(j->pcb, NULL); tcp_err(j->pcb, NULL); tcp_recv(j->pcb, NULL);
        if (!j->connected || tcp_close(j->pcb) != ERR_OK) tcp_abort(j->pcb);
        j->pcb = NULL;
    }
    if (j->rx) { pbuf_free(j->rx); j->rx = NULL; }
    kfree(j->tls); j->tls = NULL;
    j->token = 0; j->resolving = j->connected = j->eof = false;
}
static void failed(void *ctx, err_t err) {
    job_t *j = ctx; j->pcb = NULL;
    if (!j->w.done) finish(j, 7, "Connection failed");
}
static err_t incoming(void *ctx, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    job_t *j = ctx;
    if (!p) j->eof = true;
    else if (j->rx) pbuf_cat(j->rx, p);
    else j->rx = p;
    return ERR_OK;
}
static err_t connected(void *ctx, struct tcp_pcb *pcb, err_t err) {
    job_t *j = ctx; j->connected = true;
    j->w.state = j->tls ? "Negotiating TLS" : "Requesting page";
    return ERR_OK;
}
static void connect_ip(job_t *j, const ip_addr_t *ip) {
    if (!ip) { finish(j, 6, "Could not resolve host"); return; }
    j->w.state = "Connecting";
    j->pcb = tcp_new();
    if (!j->pcb) { finish(j, 7, "No TCP connections available"); return; }
    tcp_arg(j->pcb, j); tcp_recv(j->pcb, incoming); tcp_err(j->pcb, failed);
    if (tcp_connect(j->pcb, ip, j->url.port, connected)) finish(j, 7, "Could not connect");
}
static void resolved(const char *name, const ip_addr_t *addr, void *arg) {
    /* DNS callbacks can outlive a cancelled request. Match a unique ID, not a freed pointer. */
    for (job_t *j = jobs; j; j = j->next) if (j->token == (u64)arg && !j->w.done) { connect_ip(j, addr); break; }
}
static void begin(job_t *j) {
    web_t *w = &j->w;
    if (!url_parse(&j->url, w->url)) { finish(j, 3, "Expected an HTTP or HTTPS URL"); return; }
    url_t *u = &j->url;
    if (u->tls) {
        u64 seed[4];
        for (int i = 0; i < 4; i++) if (!entropy(&seed[i])) { finish(j, 35, "HTTPS requires CPU random numbers"); return; }
        j->tls = kmalloc_try(sizeof *j->tls);
        if (!j->tls) { finish(j, 27, "Not enough memory for TLS"); return; }
        tls_t *t = j->tls;
        br_ssl_client_init_full(&t->client, &t->cert, TAs, TAs_NUM);
        u64 utc = clock_epoch() - (i64)tz_offset_min * 60;
        br_x509_minimal_set_time(&t->cert, 719528 + utc / 86400, utc % 86400);
        br_ssl_engine_set_versions(&t->client.eng, BR_TLS12, BR_TLS12);
        br_ssl_engine_set_buffer(&t->client.eng, t->buf, sizeof t->buf, 1);
        br_ssl_engine_inject_entropy(&t->client.eng, seed, sizeof seed);
        if (!br_ssl_client_reset(&t->client, u->host, 0)) { finish(j, 35, "TLS initialization failed"); return; }
    }
    char port[12] = "";
    if (u->port != (u->tls ? 443 : 80)) ksnprintf(port, sizeof port, ":%d", u->port);
    j->request_len = ksnprintf(j->request, sizeof j->request,
        "%s %s HTTP/1.1\r\nHost: %s%s\r\nUser-Agent: KamenOS/" KAMENOS_VERSION " (text browser)\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        w->head ? "HEAD" : "GET", u->path, u->host, port);
    j->sent = 0; j->resolving = true; j->token = ++token; w->state = "Resolving name";
    ip_addr_t ip;
    err_t r = dns_gethostbyname(u->host, &ip, resolved, (void *)j->token);
    if (!r) connect_ip(j, &ip);
    else if (r != ERR_INPROGRESS) finish(j, 6, "DNS unavailable");
}
static int send_tcp(job_t *j, const void *buf, int n) {
    n = MIN(n, tcp_sndbuf(j->pcb));
    if (!n || tcp_write(j->pcb, buf, n, TCP_WRITE_FLAG_COPY)) return 0;
    tcp_output(j->pcb); return n;
}
static int read_tcp(job_t *j, void *buf, int n) {
    if (!j->rx) return 0;
    n = pbuf_copy_partial(j->rx, buf, MIN(n, j->rx->tot_len), 0);
    j->rx = pbuf_free_header(j->rx, n); tcp_recved(j->pcb, n); return n;
}
static void append(job_t *j, const void *buf, u32 n, bool end) {
    web_t *w = &j->w;
    u32 need = w->received + n + 1;
    if (need > HTTP_LIMIT + HTTP_HEADERS + 1) { finish(j, 63, "Response exceeds 4 MiB"); return; }
    if (need > j->capacity) {
        u32 size = MIN(HTTP_LIMIT + HTTP_HEADERS + 1, MAX(need, MAX(8192u, j->capacity * 2)));
        char *p = kmalloc_try(size);
        if (!p) { finish(j, 27, "Not enough memory for page"); return; }
        if (w->received) memcpy(p, w->data, w->received);
        kfree(w->data); w->data = p; j->capacity = size;
    }
    if (n) memcpy(w->data + w->received, buf, n);
    w->received += n; w->state = "Receiving";
    http_t *h = &w->response;
    int r = http_parse(h, w->data, w->received, w->head, end);
    if (r < 0) { finish(j, 18, "Incomplete, oversized or unsupported HTTP response"); return; }
    if (!r) return;
    w->data[h->header + h->length] = 0;
    if (w->follow && h->location[0] && (h->status == 301 || h->status == 302 || h->status == 303 || h->status == 307 || h->status == 308)) {
        char next[URL_MAX];
        if (++j->redirects > 8) { finish(j, 47, "Too many redirects"); return; }
        if (!url_resolve(next, w->url, h->location)) { finish(j, 3, "Unsupported redirect"); return; }
        if (j->url.tls && strncmp(next, "https://", 8)) { finish(j, 35, "Refused insecure redirect"); return; }
        disconnect(j); strlcpy(w->url, next, sizeof w->url);
        memset(h, 0, sizeof *h); w->received = 0; w->state = "Redirecting";
    } else finish(j, 0, "Done");
}
static void progress(job_t *j) {
    web_t *w = &j->w;
    if (time_ms() >= j->deadline) { finish(j, 28, "Request timed out"); return; }
    if (!j->resolving) { if (online()) begin(j); return; }
    if (!j->connected) return;
    if (!j->tls) {
        if (j->sent < j->request_len) j->sent += send_tcp(j, j->request + j->sent, j->request_len - j->sent);
        if (j->rx || j->eof) {
            u8 block[8192]; int n = read_tcp(j, block, sizeof block);
            append(j, block, n, j->eof && !j->rx);
        }
        return;
    }
    br_ssl_engine_context *e = &j->tls->client.eng;
    for (int i = 0; i < 12; i++) {
        unsigned state = br_ssl_engine_current_state(e); size_t n; u8 *p;
        if (state & BR_SSL_CLOSED) {
            int error = br_ssl_engine_last_error(e);
            if (error) { klog("TLS: %s: BearSSL error %d", j->url.host, error); finish(j, error >= 32 ? 60 : 35, error >= 32 ? "Certificate validation failed" : "TLS handshake failed"); }
            else append(j, NULL, 0, true);
            return;
        }
        if (state & BR_SSL_SENDREC) {
            p = br_ssl_engine_sendrec_buf(e, &n); int sent = send_tcp(j, p, n);
            if (!sent) return;
            br_ssl_engine_sendrec_ack(e, sent);
        } else if (state & BR_SSL_RECVAPP) {
            p = br_ssl_engine_recvapp_buf(e, &n);
            append(j, p, n, false);
            if (w->done || !j->tls) return;
            br_ssl_engine_recvapp_ack(e, n);
        } else if ((state & BR_SSL_SENDAPP) && j->sent < j->request_len) {
            p = br_ssl_engine_sendapp_buf(e, &n); n = MIN(n, j->request_len - j->sent);
            memcpy(p, j->request + j->sent, n); j->sent += n;
            br_ssl_engine_sendapp_ack(e, n); br_ssl_engine_flush(e, 0);
        } else if ((state & BR_SSL_RECVREC) && j->rx) {
            p = br_ssl_engine_recvrec_buf(e, &n); br_ssl_engine_recvrec_ack(e, read_tcp(j, p, n));
        } else {
            if (j->eof && !j->rx) finish(j, 35, "TLS connection ended early");
            return;
        }
    }
}
web_t *web_start(const char *url, bool head, bool follow, int seconds) {
    job_t *j = kmalloc_try(sizeof *j); if (!j) return NULL;
    memset(j, 0, sizeof *j); j->w.priv = j;
    j->w.head = head; j->w.follow = follow; j->w.state = "Waiting for network";
    j->deadline = time_ms() + 1000ull * CLAMP(seconds, 1, 300);
    if (strlen(url) >= URL_MAX || !url_parse(&j->url, url)) finish(j, 3, "Invalid HTTP or HTTPS URL");
    else if (!adapter) finish(j, 7, "No supported Ethernet adapter");
    strlcpy(j->w.url, url, URL_MAX);
    j->next = jobs; jobs = j;
    return &j->w;
}
void web_free(web_t *w) {
    if (!w) return;
    job_t *j = w->priv;
    for (job_t **p = &jobs; *p; p = &(*p)->next) if (*p == j) { *p = j->next; break; }
    disconnect(j); kfree(w->data); kfree(j);
}
static bool active;
void net_poll(void) {
    if (!adapter) return;
    if (time_ms() >= next_link) {
        next_link = time_ms() + 500;
        if (nic_link()) netif_set_link_up(&lan); else netif_set_link_down(&lan);
    }
    u8 buf[1518];
    for (int i = 0; i < 48; i++) {
        int n = nic_receive(buf);
        if (!n) break;
        if (n < 0) continue;
        rx_count++;
        struct pbuf *p = pbuf_alloc(PBUF_RAW, n, PBUF_POOL);
        if (p && (pbuf_take(p, buf, n) != ERR_OK || lan.input(p, &lan) != ERR_OK)) pbuf_free(p);
    }
    sys_check_timeouts(); active = false;
    for (job_t *j = jobs; j; j = j->next) {
        if (!j->w.done) progress(j);
        if (!j->w.done) active = true;
        else if (j->pcb || j->tls || j->rx) disconnect(j);
    }
}
u64 net_wake(void) { return adapter ? time_ms() + (active ? 2 : 40) : UINT64_MAX; }
