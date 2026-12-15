#pragma once
#include "k.h"

#define URL_MAX 2048
#define HTTP_LIMIT (4u << 20)
#define HTTP_HEADERS 16384
typedef struct { char host[254], path[URL_MAX]; bool tls; int port; } url_t;
typedef struct {
    int status, header, length;
    bool chunked;
    char location[URL_MAX], type[96];
    u32 src, dst, remaining;
    int phase;
} http_t;
bool url_parse(url_t *out, const char *url);
bool url_resolve(char *out, const char *base, const char *link);
bool url_query(char *out, const char *base, const char *name, const char *text);
int http_parse(http_t *h, char *data, u32 len, bool head, bool eof); /* 0 pending, 1 done, -1 invalid */

typedef struct web {
    char url[URL_MAX];
    char *data;                  /* header followed by decoded body, terminated */
    http_t response;
    const char *state;
    bool done, head, follow;
    int error;
    u32 received;
    void *priv;
} web_t;
void net_init(void);
void net_poll(void);
u64 net_wake(void);
void net_info(char *buf, size_t cap);
web_t *web_start(const char *url, bool head, bool follow, int seconds);
void web_free(web_t *w);
void browser_open(const char *arg);
void network_open(const char *arg);
