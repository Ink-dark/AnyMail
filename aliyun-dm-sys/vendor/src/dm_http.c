/* SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * dm_http.c - minimal HTTP/1.1 GET client over OpenSSL BIO. Supports plain
 * HTTP (for local mock-server tests) and TLS with certificate verification
 * against the system trust store. Responses are read to EOF (we always send
 * "Connection: close") with Content-Length / chunked handling.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/x509.h>

#include "aliyun_dm.h"

#define DM_MAX_RESPONSE (32u << 20) /* 32 MiB */
#define DM_MAX_TRIES 8192

/* Case-insensitive substring search (portable replacement for memmem). */
static const char *dm_ifind(const char *haystack, size_t hlen,
                            const char *needle, size_t nlen) {
    if (nlen == 0 || nlen > hlen)
        return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && tolower((unsigned char)haystack[i + j]) ==
                               tolower((unsigned char)needle[j]))
            j++;
        if (j == nlen)
            return haystack + i;
    }
    return NULL;
}

static long dm_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void dm_ssl_err(char *err, size_t err_cap) {
    unsigned long e = ERR_peek_last_error();
    if (e)
        ERR_error_string_n(e, err, err_cap);
    else
        snprintf(err, err_cap, "unknown TLS error");
}

static void dm_set_sock_timeout(int fd, long timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

/* Locate the end of the status line within [start, end). */
static const char *dm_next_line(const char *start, const char *end) {
    const char *p = start;
    while (p < end - 1 && !(p[0] == '\r' && p[1] == '\n'))
        p++;
    if (p >= end - 1)
        return NULL;
    return p + 2;
}

int dm_http_get(const char *endpoint, int use_tls, const char *query,
                long timeout_ms, char **body_out, size_t *body_len,
                long *status_out, char *err, size_t err_cap) {
    *body_out = NULL;
    *body_len = 0;
    *status_out = 0;
    if (!endpoint || !query || !body_out || !body_len || !status_out || !err)
        return DM_E_INVALID;

    /* Split host / port. Aliyun endpoints are hostnames; a bare ":port"
     * suffix is the only supported form. */
    char host[280];
    int port = use_tls ? 443 : 80;
    const char *colon = strrchr(endpoint, ':');
    if (colon) {
        if ((size_t)(colon - endpoint) >= sizeof host) {
            snprintf(err, err_cap, "endpoint too long");
            return DM_E_INVALID;
        }
        memcpy(host, endpoint, (size_t)(colon - endpoint));
        host[colon - endpoint] = 0;
        port = atoi(colon + 1);
        if (port <= 0 || port > 65535) {
            snprintf(err, err_cap, "invalid port in endpoint");
            return DM_E_INVALID;
        }
    } else {
        snprintf(host, sizeof host, "%s", endpoint);
    }

    char hostport[320];
    snprintf(hostport, sizeof hostport, "%s:%d", host, port);

    BIO *bio = NULL;
    SSL_CTX *ctx = NULL;
    long deadline = dm_now_ms() + timeout_ms;

    if (use_tls) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) {
            dm_ssl_err(err, err_cap);
            return DM_E_TLS;
        }
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        bio = BIO_new_ssl_connect(ctx);
        if (!bio) {
            dm_ssl_err(err, err_cap);
            SSL_CTX_free(ctx);
            return DM_E_TLS;
        }
        SSL *ssl = NULL;
        BIO_get_ssl(bio, &ssl);
        if (ssl)
            SSL_set_tlsext_host_name(ssl, host);
        BIO_set_conn_hostname(bio, hostport);
    } else {
        bio = BIO_new_connect(hostport);
        if (!bio) {
            dm_ssl_err(err, err_cap);
            return DM_E_CONNECT;
        }
    }

    if (BIO_do_connect(bio) <= 0) {
        snprintf(err, err_cap, "connect to %s failed", hostport);
        goto fail;
    }

    int fd = BIO_get_fd(bio, NULL);
    if (fd >= 0)
        dm_set_sock_timeout(fd, timeout_ms);

    if (use_tls) {
        if (BIO_do_handshake(bio) <= 0) {
            dm_ssl_err(err, err_cap);
            goto fail;
        }
        SSL *ssl = NULL;
        BIO_get_ssl(bio, &ssl);
        if (!ssl) {
            snprintf(err, err_cap, "TLS session missing");
            goto fail;
        }
        long vr = SSL_get_verify_result(ssl);
        if (vr != X509_V_OK) {
            snprintf(err, err_cap, "certificate verification failed: %s",
                     X509_verify_cert_error_string(vr));
            goto fail;
        }
    }

    /* Build and send the request. */
    size_t req_cap = strlen(query) + 512;
    char *req = malloc(req_cap);
    if (!req) {
        snprintf(err, err_cap, "out of memory");
        goto fail;
    }
    snprintf(req, req_cap,
             "GET /?%s HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Accept: */*\r\n"
             "Connection: close\r\n"
             "User-Agent: aliyun-dm-sys/0.1\r\n"
             "\r\n",
             query, host);

    size_t total = strlen(req), sent = 0;
    while (sent < total) {
        if (dm_now_ms() > deadline) {
            snprintf(err, err_cap, "request timeout");
            free(req);
            goto fail;
        }
        int w = BIO_write(bio, req + sent, (int)(total - sent));
        if (w <= 0) {
            if (BIO_should_retry(bio))
                continue;
            dm_ssl_err(err, err_cap);
            free(req);
            goto fail;
        }
        sent += (size_t)w;
    }
    free(req);

    /* Read the full response until EOF. */
    size_t rbuf_cap = 16384, rlen = 0;
    char *rbuf = malloc(rbuf_cap);
    if (!rbuf) {
        snprintf(err, err_cap, "out of memory");
        goto fail;
    }
    long tries = 0;
    for (;;) {
        if (dm_now_ms() > deadline) {
            snprintf(err, err_cap, "response timeout");
            free(rbuf);
            goto fail;
        }
        if (rlen == rbuf_cap) {
            if (rbuf_cap >= DM_MAX_RESPONSE) {
                snprintf(err, err_cap, "response too large");
                free(rbuf);
                goto fail;
            }
            rbuf_cap *= 2;
            char *nbuf = realloc(rbuf, rbuf_cap);
            if (!nbuf) {
                free(rbuf);
                snprintf(err, err_cap, "out of memory");
                goto fail;
            }
            rbuf = nbuf;
        }
        int r = BIO_read(bio, rbuf + rlen, (int)(rbuf_cap - rlen));
        if (r < 0) {
            if (BIO_should_retry(bio)) {
                if (++tries > DM_MAX_TRIES) {
                    snprintf(err, err_cap, "too many IO retries");
                    free(rbuf);
                    goto fail;
                }
                continue;
            }
            dm_ssl_err(err, err_cap);
            free(rbuf);
            goto fail;
        }
        if (r == 0)
            break; /* EOF: connection closed by server */
        rlen += (size_t)r;
        tries = 0;
    }

    /* Parse the response. */
    const char *rend = rbuf + rlen;
    const char *sep = NULL;
    for (const char *p = rbuf; p + 4 <= rend; p++) {
        if (p[0] == '\r' && p[1] == '\n' && p[2] == '\r' && p[3] == '\n') {
            sep = p;
            break;
        }
    }
    if (!sep || rlen < 12) {
        snprintf(err, err_cap, "malformed HTTP response");
        free(rbuf);
        goto fail;
    }

    int major = 0, minor = 0;
    long status = 0;
    if (sscanf(rbuf, "HTTP/%d.%d %ld", &major, &minor, &status) != 3 ||
        status < 100 || status > 599) {
        snprintf(err, err_cap, "malformed status line");
        free(rbuf);
        goto fail;
    }
    *status_out = status;

    /* Scan headers. */
    long content_length = -1;
    int chunked = 0;
    for (const char *line = dm_next_line(rbuf, sep); line && line < sep;
         line = dm_next_line(line, sep)) {
        const char *eol = dm_next_line(line, sep);
        size_t ll = (size_t)((eol ? eol : sep) - line) - 2;
        if (strncasecmp(line, "content-length:", 15) == 0)
            content_length = strtol(line + 15, NULL, 10);
        else if (strncasecmp(line, "transfer-encoding:", 18) == 0 &&
                 dm_ifind(line + 18, ll - 18, "chunked", 7))
            chunked = 1;
    }

    char *body = (char *)(sep + 4);
    size_t blen = rlen - (size_t)(body - rbuf);

    if (chunked) {
        /* Decode chunked transfer encoding in place. */
        char *src = body, *end = body + blen, *dst = body;
        while (src < end) {
            char *p = src;
            while (p + 1 < end && !(p[0] == '\r' && p[1] == '\n'))
                p++;
            if (p + 1 >= end) {
                snprintf(err, err_cap, "truncated chunk header");
                free(rbuf);
                goto fail;
            }
            long clen = strtol(src, NULL, 16);
            if (clen < 0) {
                snprintf(err, err_cap, "bad chunk size");
                free(rbuf);
                goto fail;
            }
            src = p + 2;
            if (clen == 0)
                break;
            if ((size_t)clen > (size_t)(end - src)) {
                snprintf(err, err_cap, "truncated chunk body");
                free(rbuf);
                goto fail;
            }
            memmove(dst, src, (size_t)clen);
            dst += clen;
            src += clen;
            if (src + 2 <= end)
                src += 2; /* skip CRLF after chunk */
        }
        blen = (size_t)(dst - body);
    } else if (content_length >= 0 && (size_t)content_length <= blen) {
        blen = (size_t)content_length;
    }

    /* Copy the body out so ownership is a single malloc for the caller. */
    char *out = malloc(blen + 1);
    if (!out) {
        snprintf(err, err_cap, "out of memory");
        free(rbuf);
        goto fail;
    }
    memcpy(out, body, blen);
    out[blen] = 0;
    free(rbuf);

    *body_out = out;
    *body_len = blen;
    if (ctx)
        SSL_CTX_free(ctx);
    BIO_free_all(bio);
    return DM_OK;

fail:
    if (bio)
        BIO_free_all(bio);
    if (ctx)
        SSL_CTX_free(ctx);
    return use_tls ? DM_E_TLS : DM_E_CONNECT;
}
