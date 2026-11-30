/* SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * aliyun_dm.h - minimal C shim encapsulating the Aliyun DirectMail RPC-style
 * API (SingleSendMail / BatchSendMail). The shim performs request signing
 * (HMAC-SHA1, RPC style) and the HTTPS transport, and hands the raw JSON
 * response body back to the caller (usually the `aliyun-dm` Rust wrapper).
 *
 * Error convention: functions return DM_OK (0) on success, a negative
 * DM_E_* constant on failure, and DM_E_HTTP (-7) when the API returned an
 * HTTP status >= 400 (the body is still returned for error parsing).
 */
#ifndef ALIYUN_DM_H
#define ALIYUN_DM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque client handle. Not thread-safe: use one handle per thread or guard
 * it externally (the Rust wrapper guards it with a mutex). */
typedef struct dm_client dm_client;

/* A single request parameter (all values are UTF-8 C strings). */
typedef struct dm_param {
    const char *key;
    const char *value;
} dm_param;

/* Return codes. */
#define DM_OK            0
#define DM_E_ALLOC      -1
#define DM_E_INVALID    -2
#define DM_E_TLS        -3
#define DM_E_CONNECT    -4
#define DM_E_IO         -5
#define DM_E_TIMEOUT    -6
#define DM_E_HTTP       -7

/* Max sizes for client fields. */
#define DM_AK_MAX     256
#define DM_REGION_MAX  64
#define DM_ENDPOINT_MAX 256

/* Create a client. `endpoint` may be NULL to use "dm.<region>.aliyuncs.com".
 * Returns NULL on invalid input or allocation failure. */
dm_client *dm_client_new(const char *access_key_id,
                         const char *access_key_secret,
                         const char *region,
                         const char *endpoint);

void dm_client_free(dm_client *client);

/* Set network timeout in milliseconds (default 10000). */
void dm_client_set_timeout_ms(dm_client *client, long timeout_ms);

/* Disable TLS (plain HTTP transport). Intended for local mock-server tests. */
void dm_client_set_use_tls(dm_client *client, int use_tls);

/* Deterministic signing override for tests: when both strings are
 * non-empty they replace the generated nonce/timestamp. */
void dm_client_set_fixed_nonce(dm_client *client, const char *nonce,
                               const char *timestamp);

/* Error accessors; valid until the next call on the same client. */
const char *dm_last_error(const dm_client *client);
long dm_last_http_status(const dm_client *client);

/* Send mail. `body_out` receives a malloc'd buffer (free with
 * dm_free_buffer) holding the raw JSON response, `body_len` its length. */
int dm_single_send_mail(dm_client *client,
                        const dm_param *params, size_t nparams,
                        char **body_out, size_t *body_len);

int dm_batch_send_mail(dm_client *client,
                       const dm_param *params, size_t nparams,
                       char **body_out, size_t *body_len);

/* Build the signed canonical query for `action` without performing any
 * network I/O. On success the canonicalized (sorted, percent-encoded) query
 * string is written to `query_buf` (NUL-terminated) and the base64 HMAC-SHA1
 * signature to `signature_buf`. The final URL query is
 * "<query>&Signature=<percent-encoded signature>". Used for tests and by the
 * safe wrapper for diagnostics. */
int dm_build_rpc_request(dm_client *client,
                         const char *action,
                         const dm_param *params, size_t nparams,
                         char *query_buf, size_t query_cap,
                         char *signature_buf, size_t signature_cap);

/* Free a buffer returned by dm_*_send_mail. */
void dm_free_buffer(char *buf);

#ifdef __cplusplus
}
#endif

#endif /* ALIYUN_DM_H */
