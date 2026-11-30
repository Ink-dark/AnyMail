/* SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * dm_client.c - client construction, RPC request signing and the
 * SingleSendMail / BatchSendMail actions.
 */
#define _POSIX_C_SOURCE 200809L

#include "aliyun_dm.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

/* declared in dm_http.c */
int dm_http_get(const char *endpoint, int use_tls, const char *query,
                long timeout_ms, char **body_out, size_t *body_len,
                long *status_out, char *err, size_t err_cap);

#define DM_API_VERSION "2017-09-27"
#define DM_QUERY_CAP 65536
#define DM_SIG_CAP 64

struct dm_client {
    char access_key_id[DM_AK_MAX];
    char access_key_secret[DM_AK_MAX];
    char region[DM_REGION_MAX];
    char endpoint[DM_ENDPOINT_MAX];
    long timeout_ms;
    int use_tls;
    char fixed_nonce[40];
    char fixed_timestamp[32];
    char err_buf[512];
    long http_status;
};

static void dm_set_error(dm_client *c, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->err_buf, sizeof c->err_buf, fmt, ap);
    va_end(ap);
}

dm_client *dm_client_new(const char *access_key_id,
                         const char *access_key_secret,
                         const char *region, const char *endpoint) {
    if (!access_key_id || !access_key_secret || !region)
        return NULL;
    if (strlen(access_key_id) >= DM_AK_MAX ||
        strlen(access_key_secret) >= DM_AK_MAX ||
        strlen(region) >= DM_REGION_MAX)
        return NULL;

    dm_client *c = calloc(1, sizeof *c);
    if (!c)
        return NULL;

    snprintf(c->access_key_id, sizeof c->access_key_id, "%s", access_key_id);
    snprintf(c->access_key_secret, sizeof c->access_key_secret, "%s",
             access_key_secret);
    snprintf(c->region, sizeof c->region, "%s", region);
    snprintf(c->endpoint, sizeof c->endpoint, "dm.%s.aliyuncs.com", region);
    if (endpoint && *endpoint)
        snprintf(c->endpoint, sizeof c->endpoint, "%s", endpoint);

    c->timeout_ms = 10000;
    c->use_tls = 1;
    return c;
}

void dm_client_free(dm_client *c) { free(c); }

void dm_client_set_timeout_ms(dm_client *c, long timeout_ms) {
    if (c && timeout_ms > 0)
        c->timeout_ms = timeout_ms;
}

void dm_client_set_use_tls(dm_client *c, int use_tls) {
    if (c)
        c->use_tls = use_tls ? 1 : 0;
}

void dm_client_set_fixed_nonce(dm_client *c, const char *nonce,
                               const char *timestamp) {
    if (!c)
        return;
    c->fixed_nonce[0] = 0;
    c->fixed_timestamp[0] = 0;
    if (nonce && strlen(nonce) < sizeof c->fixed_nonce)
        snprintf(c->fixed_nonce, sizeof c->fixed_nonce, "%s", nonce);
    if (timestamp && strlen(timestamp) < sizeof c->fixed_timestamp)
        snprintf(c->fixed_timestamp, sizeof c->fixed_timestamp, "%s",
                 timestamp);
}

const char *dm_last_error(const dm_client *c) {
    return c ? c->err_buf : "";
}

long dm_last_http_status(const dm_client *c) {
    return c ? c->http_status : 0;
}

void dm_free_buffer(char *buf) { free(buf); }

/* ------------------------------------------------------------------ */
/* Encoding helpers                                                    */
/* ------------------------------------------------------------------ */

static int dm_is_unreserved(unsigned char ch) {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
           (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' ||
           ch == '~';
}

/* RFC 3986 percent-encoding as required by the Aliyun signature spec.
 * Returns a malloc'd string, or NULL on allocation failure. */
static char *dm_percent_encode(const char *s) {
    size_t n = strlen(s);
    char *out = malloc(3 * n + 1);
    if (!out)
        return NULL;
    char *p = out;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++) {
        if (dm_is_unreserved(*q)) {
            *p++ = (char)*q;
        } else {
            sprintf(p, "%%%02X", *q);
            p += 3;
        }
    }
    *p = 0;
    return out;
}

static int dm_base64(const unsigned char *in, int inlen, char *out,
                     size_t cap) {
    size_t need = (size_t)4 * ((inlen + 2) / 3) + 1;
    if (need > cap)
        return -1;
    int n = EVP_EncodeBlock((unsigned char *)out, in, inlen);
    out[n] = 0;
    return n;
}

/* UUID-v4-shaped random nonce. */
static int dm_make_nonce(char *buf, size_t cap) {
    if (cap < 37)
        return -1;
    unsigned char rnd[16];
    if (RAND_bytes(rnd, sizeof rnd) != 1)
        return -1;
    static const char hex[] = "0123456789abcdef";
    int o = 0;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            buf[o++] = '-';
        buf[o++] = hex[rnd[i] >> 4];
        buf[o++] = hex[rnd[i] & 0xf];
    }
    buf[o] = 0;
    return 0;
}

static void dm_make_timestamp(char *buf, size_t cap) {
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(buf, cap, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

/* ------------------------------------------------------------------ */
/* Request building                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *key;
    const char *value;
} kv_pair;

static int kv_cmp(const void *a, const void *b) {
    const kv_pair *ka = a, *kb = b;
    return strcmp(ka->key, kb->key);
}

int dm_build_rpc_request(dm_client *c, const char *action,
                         const dm_param *params, size_t nparams,
                         char *query_buf, size_t query_cap,
                         char *signature_buf, size_t signature_cap) {
    if (!c || !action || !query_buf || !signature_buf)
        return DM_E_INVALID;

    /* Standard RPC parameters (9) plus user parameters; a user parameter
     * with the same key replaces the standard one. */
    size_t cap = nparams + 9;
    kv_pair *kvs = calloc(cap, sizeof *kvs);
    if (!kvs) {
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }

    char timestamp[32], nonce[40];
    if (c->fixed_timestamp[0])
        snprintf(timestamp, sizeof timestamp, "%s", c->fixed_timestamp);
    else
        dm_make_timestamp(timestamp, sizeof timestamp);
    if (c->fixed_nonce[0])
        snprintf(nonce, sizeof nonce, "%s", c->fixed_nonce);
    else if (dm_make_nonce(nonce, sizeof nonce) != 0) {
        free(kvs);
        dm_set_error(c, "nonce generation failed");
        return DM_E_TLS;
    }

    const char *std_keys[] = { "Action",       "AccessKeyId",
                               "Format",       "RegionId",
                               "SignatureMethod", "SignatureNonce",
                               "SignatureVersion", "Timestamp",
                               "Version" };
    const char *std_vals[] = { action,     c->access_key_id,
                               "JSON",     c->region,
                               "HMAC-SHA1", nonce,
                               "1.0",      timestamp,
                               DM_API_VERSION };

    size_t n = 0;
    for (size_t i = 0; i < 9; i++)
        kvs[n++] = (kv_pair){ std_keys[i], std_vals[i] };

    for (size_t i = 0; i < nparams; i++) {
        if (!params[i].key || !params[i].value) {
            free(kvs);
            dm_set_error(c, "invalid parameter at index %zu", i);
            return DM_E_INVALID;
        }
        int replaced = 0;
        for (size_t j = 0; j < 9; j++) {
            if (strcmp(kvs[j].key, params[i].key) == 0) {
                kvs[j].value = params[i].value;
                replaced = 1;
                break;
            }
        }
        if (!replaced)
            kvs[n++] = (kv_pair){ params[i].key, params[i].value };
    }

    qsort(kvs, n, sizeof *kvs, kv_cmp);

    /* Canonicalized query string. */
    char *canon = malloc(DM_QUERY_CAP);
    if (!canon) {
        free(kvs);
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }
    size_t pos = 0;
    for (size_t i = 0; i < n; i++) {
        char *ek = dm_percent_encode(kvs[i].key);
        char *ev = dm_percent_encode(kvs[i].value);
        if (!ek || !ev) {
            free(ek);
            free(ev);
            free(canon);
            free(kvs);
            dm_set_error(c, "out of memory");
            return DM_E_ALLOC;
        }
        if (i)
            canon[pos++] = '&';
        size_t need = strlen(ek) + strlen(ev) + 2;
        if (pos + need >= DM_QUERY_CAP) {
            free(ek);
            free(ev);
            free(canon);
            free(kvs);
            dm_set_error(c, "canonicalized query too long");
            return DM_E_INVALID;
        }
        pos += (size_t)snprintf(canon + pos, need, "%s=%s", ek, ev);
        free(ek);
        free(ev);
    }
    canon[pos] = 0;
    free(kvs);

    /* StringToSign = "GET&%2F&" + percentEncode(canonicalized query). */
    char *enc_canon = dm_percent_encode(canon);
    if (!enc_canon) {
        free(canon);
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }
    char *sts = malloc(strlen(enc_canon) + 16);
    if (!sts) {
        free(enc_canon);
        free(canon);
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }
    snprintf(sts, strlen(enc_canon) + 16, "GET&%%2F&%s", enc_canon);
    free(enc_canon);

    /* Signature = base64(HMAC-SHA1(StringToSign, AccessKeySecret + "&")). */
    char *hmac_key = malloc(strlen(c->access_key_secret) + 2);
    if (!hmac_key) {
        free(sts);
        free(canon);
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }
    snprintf(hmac_key, strlen(c->access_key_secret) + 2, "%s&",
             c->access_key_secret);

    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    HMAC(EVP_sha1(), hmac_key, (int)strlen(hmac_key), (unsigned char *)sts,
         strlen(sts), mac, &mac_len);
    free(hmac_key);
    free(sts);

    if (dm_base64(mac, (int)mac_len, signature_buf, signature_cap) < 0) {
        free(canon);
        dm_set_error(c, "signature buffer too small");
        return DM_E_INVALID;
    }

    if (pos + 1 > query_cap) {
        free(canon);
        dm_set_error(c, "query buffer too small");
        return DM_E_INVALID;
    }
    memcpy(query_buf, canon, pos + 1);
    free(canon);
    return DM_OK;
}

/* ------------------------------------------------------------------ */
/* Actions                                                             */
/* ------------------------------------------------------------------ */

static int dm_send_action(dm_client *c, const char *action,
                          const dm_param *params, size_t nparams,
                          char **body_out, size_t *body_len) {
    if (!c || !body_out || !body_len)
        return DM_E_INVALID;
    *body_out = NULL;
    *body_len = 0;

    char *query = malloc(DM_QUERY_CAP);
    char *url_query = malloc(DM_QUERY_CAP + 80);
    char sig[DM_SIG_CAP];
    if (!query || !url_query) {
        free(query);
        free(url_query);
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }

    int rc = dm_build_rpc_request(c, action, params, nparams, query,
                                  DM_QUERY_CAP, sig, sizeof sig);
    if (rc != DM_OK) {
        free(query);
        free(url_query);
        return rc;
    }

    char *enc_sig = dm_percent_encode(sig);
    if (!enc_sig) {
        free(query);
        free(url_query);
        dm_set_error(c, "out of memory");
        return DM_E_ALLOC;
    }
    snprintf(url_query, DM_QUERY_CAP + 80, "%s&Signature=%s", query, enc_sig);
    free(enc_sig);
    free(query);

    c->http_status = 0;
    char *body = NULL;
    size_t blen = 0;
    rc = dm_http_get(c->endpoint, c->use_tls, url_query, c->timeout_ms, &body,
                     &blen, &c->http_status, c->err_buf, sizeof c->err_buf);
    free(url_query);
    if (rc != DM_OK)
        return rc;
    if (c->http_status >= 400) {
        /* Return the error body so the caller can parse Code/Message. */
        *body_out = body;
        *body_len = blen;
        return DM_E_HTTP;
    }
    *body_out = body;
    *body_len = blen;
    return DM_OK;
}

int dm_single_send_mail(dm_client *c, const dm_param *params, size_t nparams,
                        char **body_out, size_t *body_len) {
    return dm_send_action(c, "SingleSendMail", params, nparams, body_out,
                          body_len);
}

int dm_batch_send_mail(dm_client *c, const dm_param *params, size_t nparams,
                       char **body_out, size_t *body_len) {
    return dm_send_action(c, "BatchSendMail", params, nparams, body_out,
                          body_len);
}
