/*
 * ngx_http_digest_fields_module - nginx module for RFC 9530 Digest Fields
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * RFC 9530 (Digest Fields) compliant:
 *   Content-Digest: sha-256=:base64hash:
 *   Repr-Digest: sha-256=:base64hash:  (optional, for uncompressed content)
 *
 * Sidecar files:
 *   file.txt.sha256      -> Content-Digest (hash of file.txt)
 *   file.txt.gz.sha256   -> Content-Digest (hash of file.txt.gz)
 *   For Repr-Digest, compression extension is stripped to find base file's sidecar
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#define NGX_HTTP_DIGEST_FIELDS_MAX_FILE_SIZE  1024


/* Algorithm definitions */
typedef struct {
    ngx_str_t   name;        /* "sha-256" */
    ngx_str_t   extension;   /* ".sha256" */
    ngx_uint_t  hex_length;  /* 64 for SHA-256, 128 for SHA-512 */
    ngx_uint_t  bin_length;  /* 32 for SHA-256, 64 for SHA-512 */
} ngx_http_digest_fields_algo_t;

static ngx_http_digest_fields_algo_t ngx_http_digest_fields_known_algos[] = {
    { ngx_string("sha-256"), ngx_string(".sha256"), 64,  32 },
    { ngx_string("sha-512"), ngx_string(".sha512"), 128, 64 },
    { ngx_null_string, ngx_null_string, 0, 0 }
};

/* Default compression extensions (with leading dot) */
static ngx_str_t ngx_http_digest_fields_default_comp[] = {
    ngx_string(".gz"),
    ngx_string(".bz2"),
    ngx_string(".xz"),
    ngx_string(".zst"),
    ngx_string(".lz4"),
    ngx_string(".lzma"),
    ngx_string(".lzfse"),
    ngx_string(".br"),
    ngx_null_string
};


/* Location configuration */
typedef struct {
    ngx_flag_t                  enabled;        /* NGX_CONF_UNSET */
    ngx_flag_t                  repr_enabled;   /* NGX_CONF_UNSET */
    ngx_array_t                *algorithms;     /* array of algo pointers, NULL = unset */
    ngx_str_t                   sidecar_dir;    /* len=0 means unset */
#if (NGX_PCRE)
    ngx_regex_t                *match_regex;
    ngx_str_t                   match_pattern;
#endif
    ngx_array_t                *compression_exts; /* array of ngx_str_t, NULL = defaults */
} ngx_http_digest_fields_loc_conf_t;


/* Want-*-Digest preference */
typedef struct {
    ngx_http_digest_fields_algo_t  *algo;
    double                          weight;
} ngx_http_digest_fields_want_pref_t;


/* Forward declarations */
static ngx_int_t ngx_http_digest_fields_init(ngx_conf_t *cf);
static void *ngx_http_digest_fields_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_digest_fields_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);

static char *ngx_http_digest_fields_algorithm(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_digest_fields_match(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_digest_fields_directory(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_digest_fields_compression(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);


/* Module directives */
static ngx_command_t ngx_http_digest_fields_commands[] = {

    { ngx_string("digest_fields"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_digest_fields_loc_conf_t, enabled),
      NULL },

    { ngx_string("digest_fields_repr"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_digest_fields_loc_conf_t, repr_enabled),
      NULL },

    { ngx_string("digest_fields_algorithm"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_digest_fields_algorithm,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("digest_fields_match"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_digest_fields_match,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("digest_fields_directory"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_digest_fields_directory,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("digest_fields_compression"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_digest_fields_compression,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


/* Module context */
static ngx_http_module_t ngx_http_digest_fields_module_ctx = {
    NULL,                                       /* preconfiguration */
    ngx_http_digest_fields_init,                /* postconfiguration */

    NULL,                                       /* create main configuration */
    NULL,                                       /* init main configuration */

    NULL,                                       /* create server configuration */
    NULL,                                       /* merge server configuration */

    ngx_http_digest_fields_create_loc_conf,     /* create location configuration */
    ngx_http_digest_fields_merge_loc_conf       /* merge location configuration */
};


/* Module definition */
ngx_module_t ngx_http_digest_fields_module = {
    NGX_MODULE_V1,
    &ngx_http_digest_fields_module_ctx,         /* module context */
    ngx_http_digest_fields_commands,            /* module directives */
    NGX_HTTP_MODULE,                            /* module type */
    NULL,                                       /* init master */
    NULL,                                       /* init module */
    NULL,                                       /* init process */
    NULL,                                       /* init thread */
    NULL,                                       /* exit thread */
    NULL,                                       /* exit process */
    NULL,                                       /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_output_header_filter_pt ngx_http_next_header_filter;


/*
 * ── Utility Functions ──────────────────────────────────────────────
 */

/* Find algorithm by name (case-insensitive) */
static ngx_http_digest_fields_algo_t *
ngx_http_digest_fields_find_algo(ngx_str_t *name)
{
    ngx_http_digest_fields_algo_t  *a;

    for (a = ngx_http_digest_fields_known_algos; a->name.len; a++) {
        if (a->name.len == name->len
            && ngx_strncasecmp(a->name.data, name->data, name->len) == 0)
        {
            return a;
        }
    }

    return NULL;
}


static ngx_int_t
ngx_http_digest_fields_is_hex(u_char c)
{
    return (c >= '0' && c <= '9')
        || (c >= 'a' && c <= 'f')
        || (c >= 'A' && c <= 'F');
}


/*
 * Locale-safe parser for RFC 8941 decimal weights (0.0 to 1.0).
 * Always uses '.' as decimal separator regardless of LC_NUMERIC.
 * Accepts: "1", "0.5", "0.001", ".5", etc.
 * Returns -1.0 on empty/invalid input, caller should treat as default.
 */
static double
ngx_http_digest_fields_parse_weight(u_char *s)
{
    double   result;
    double   frac;
    ngx_int_t  has_digit;

    result = 0.0;
    has_digit = 0;

    /* Integer part */
    while (*s >= '0' && *s <= '9') {
        result = result * 10.0 + (*s - '0');
        has_digit = 1;
        s++;
    }

    /* Fractional part */
    if (*s == '.') {
        s++;
        frac = 0.1;
        while (*s >= '0' && *s <= '9') {
            result += (*s - '0') * frac;
            frac *= 0.1;
            has_digit = 1;
            s++;
        }
    }

    if (!has_digit) {
        return -1.0;
    }

    return result;
}


static u_char
ngx_http_digest_fields_hex_nibble(u_char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}


/* Convert hex string to binary bytes, allocated from pool */
static u_char *
ngx_http_digest_fields_hex_to_bin(ngx_pool_t *pool, u_char *hex,
    ngx_uint_t hex_len)
{
    u_char      *bin;
    ngx_uint_t   i, bin_len;

    bin_len = hex_len / 2;
    bin = ngx_palloc(pool, bin_len);
    if (bin == NULL) {
        return NULL;
    }

    for (i = 0; i < bin_len; i++) {
        bin[i] = (u_char) ((ngx_http_digest_fields_hex_nibble(hex[i * 2]) << 4)
               |  ngx_http_digest_fields_hex_nibble(hex[i * 2 + 1]));
    }

    return bin;
}


/*
 * Format header value: algo_name=:base64:
 * Converts hex hash → binary → base64, then formats the Structured Field.
 * Returns NGX_OK on success with result filled in, NGX_ERROR on failure.
 */
static ngx_int_t
ngx_http_digest_fields_format_value(ngx_pool_t *pool,
    ngx_http_digest_fields_algo_t *algo, u_char *hex_hash, ngx_str_t *result)
{
    u_char     *bin;
    ngx_str_t   src, b64;
    u_char     *p;

    bin = ngx_http_digest_fields_hex_to_bin(pool, hex_hash, algo->hex_length);
    if (bin == NULL) {
        return NGX_ERROR;
    }

    src.data = bin;
    src.len  = algo->bin_length;

    b64.len  = ngx_base64_encoded_length(src.len);
    b64.data = ngx_palloc(pool, b64.len);
    if (b64.data == NULL) {
        return NGX_ERROR;
    }

    ngx_encode_base64(&b64, &src);

    /* "sha-256=:" + base64 + ":" → algo->name.len + 2 + b64.len + 1 */
    result->len = algo->name.len + 2 + b64.len + 1;
    result->data = ngx_palloc(pool, result->len);
    if (result->data == NULL) {
        return NGX_ERROR;
    }

    p = result->data;
    p = ngx_cpymem(p, algo->name.data, algo->name.len);
    *p++ = '=';
    *p++ = ':';
    p = ngx_cpymem(p, b64.data, b64.len);
    *p++ = ':';

    return NGX_OK;
}


/*
 * Strip compression extension from a path.
 * Returns NGX_OK if stripped (result filled with base path),
 * NGX_DECLINED if no compression extension matched.
 */
static ngx_int_t
ngx_http_digest_fields_strip_comp_ext(ngx_pool_t *pool, ngx_str_t *path,
    ngx_array_t *configured_exts, ngx_str_t *result)
{
    ngx_str_t   *ext;
    ngx_uint_t   i, n;

    if (configured_exts != NULL && configured_exts->nelts > 0) {
        ext = configured_exts->elts;
        n   = configured_exts->nelts;
    } else {
        ext = ngx_http_digest_fields_default_comp;
        for (n = 0; ext[n].len; n++) { /* count */ }
    }

    for (i = 0; i < n; i++) {
        if (path->len > ext[i].len
            && ngx_strncasecmp(path->data + path->len - ext[i].len,
                               ext[i].data, ext[i].len) == 0)
        {
            result->len  = path->len - ext[i].len;
            result->data = ngx_palloc(pool, result->len + 1);
            if (result->data == NULL) {
                return NGX_ERROR;
            }
            ngx_memcpy(result->data, path->data, result->len);
            result->data[result->len] = '\0';
            return NGX_OK;
        }
    }

    return NGX_DECLINED;
}


/*
 * Build sidecar path.  If sidecar_dir is set, inserts the subdirectory
 * between dirname and basename.  Result is null-terminated.
 */
static ngx_int_t
ngx_http_digest_fields_sidecar_path(ngx_pool_t *pool, ngx_str_t *base_path,
    ngx_http_digest_fields_algo_t *algo, ngx_str_t *sidecar_dir,
    ngx_str_t *result)
{
    u_char  *p, *last_slash;
    size_t   dir_len, base_len;

    if (sidecar_dir != NULL && sidecar_dir->len > 0) {
        /* Find last slash to split dirname/basename */
        last_slash = NULL;
        if (base_path->len > 0) {
            p = base_path->data + base_path->len;
            do {
                p--;
                if (*p == '/') {
                    last_slash = p;
                    break;
                }
            } while (p > base_path->data);
        }

        if (last_slash != NULL) {
            dir_len  = (size_t) (last_slash - base_path->data);  /* dirname without slash */
            base_len = base_path->len - dir_len - 1;  /* basename after slash */

            /* dirname + "/" + sidecar_dir + "/" + basename + extension + NUL */
            result->len = dir_len + 1 + sidecar_dir->len + 1
                        + base_len + algo->extension.len;
            result->data = ngx_palloc(pool, result->len + 1);
            if (result->data == NULL) {
                return NGX_ERROR;
            }

            p = result->data;
            p = ngx_cpymem(p, base_path->data, dir_len);
            *p++ = '/';
            p = ngx_cpymem(p, sidecar_dir->data, sidecar_dir->len);
            *p++ = '/';
            p = ngx_cpymem(p, last_slash + 1, base_len);
            p = ngx_cpymem(p, algo->extension.data, algo->extension.len);
            *p = '\0';
        } else {
            /* No directory component */
            result->len = sidecar_dir->len + 1 + base_path->len
                        + algo->extension.len;
            result->data = ngx_palloc(pool, result->len + 1);
            if (result->data == NULL) {
                return NGX_ERROR;
            }

            p = result->data;
            p = ngx_cpymem(p, sidecar_dir->data, sidecar_dir->len);
            *p++ = '/';
            p = ngx_cpymem(p, base_path->data, base_path->len);
            p = ngx_cpymem(p, algo->extension.data, algo->extension.len);
            *p = '\0';
        }
    } else {
        /* No subdirectory: base_path + extension */
        result->len = base_path->len + algo->extension.len;
        result->data = ngx_palloc(pool, result->len + 1);
        if (result->data == NULL) {
            return NGX_ERROR;
        }

        p = result->data;
        p = ngx_cpymem(p, base_path->data, base_path->len);
        p = ngx_cpymem(p, algo->extension.data, algo->extension.len);
        *p = '\0';
    }

    return NGX_OK;
}


/*
 * Find a request header by name.  nginx doesn't have apr_table_get,
 * so we iterate the headers_in list manually.
 * Returns the header value, or NULL if not found.
 */
static ngx_str_t *
ngx_http_digest_fields_get_header(ngx_http_request_t *r, ngx_str_t *name)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;

    part = &r->headers_in.headers.part;
    h    = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h    = part->elts;
            i    = 0;
        }

        if (h[i].key.len == name->len
            && ngx_strncasecmp(h[i].key.data, name->data, name->len) == 0)
        {
            return &h[i].value;
        }
    }

    return NULL;
}


/*
 * ── Sidecar Parsing ───────────────────────────────────────────────
 */

/*
 * Parse a sidecar checksum file.
 * Returns NGX_OK with hex_result filled (lowercase hex, pool-allocated),
 * or NGX_DECLINED on any problem.
 *
 * Validation:
 *   - File must be a regular file < 1024 bytes
 *   - Exactly one line (trailing newline OK)
 *   - Exactly one hex string of expected_hex_len
 */
static ngx_int_t
ngx_http_digest_fields_parse_sidecar(ngx_pool_t *pool, ngx_str_t *sidecar_path,
    ngx_uint_t expected_hex_len, ngx_str_t *hex_result, ngx_log_t *log)
{
    ngx_fd_t         fd;
    ngx_file_info_t  fi;
    u_char           buf[NGX_HTTP_DIGEST_FIELDS_MAX_FILE_SIZE];
    ssize_t          n;
    off_t            file_size;
    u_char          *p, *hex_start, *found_hex_start;
    ngx_uint_t       in_hex, hex_len, i;

    (void) log;

    fd = ngx_open_file(sidecar_path->data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        return NGX_DECLINED;  /* missing sidecar is normal */
    }

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                        "digest_fields: cannot stat sidecar \"%V\"",
                        sidecar_path);
        ngx_close_file(fd);
        return NGX_DECLINED;
    }

    if (!ngx_is_file(&fi)) {
        ngx_close_file(fd);
        return NGX_DECLINED;
    }

    file_size = ngx_file_size(&fi);
    if (file_size >= NGX_HTTP_DIGEST_FIELDS_MAX_FILE_SIZE) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                        "digest_fields: sidecar too large \"%V\"",
                        sidecar_path);
        ngx_close_file(fd);
        return NGX_DECLINED;
    }

    n = ngx_read_fd(fd, buf, (size_t) file_size);
    ngx_close_file(fd);

    if (n < 0 || n != (ssize_t) file_size) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                        "digest_fields: read error on sidecar \"%V\"",
                        sidecar_path);
        return NGX_DECLINED;
    }

    /* Multi-line check: newline not at end means multiple lines */
    for (p = buf; p < buf + n; p++) {
        if (*p == '\n' && (p + 1) < (buf + n)) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                            "digest_fields: multiple lines in sidecar \"%V\"",
                            sidecar_path);
            return NGX_DECLINED;
        }
        if (*p == '\r' && ((p + 1) >= (buf + n) || *(p + 1) != '\n')) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                            "digest_fields: malformed line ending in sidecar \"%V\"",
                            sidecar_path);
            return NGX_DECLINED;
        }
    }

    /* Scan for hex sequences of exact expected length */
    found_hex_start = NULL;
    hex_start = NULL;
    in_hex = 0;
    hex_len = 0;

    for (p = buf; p < buf + n; p++) {
        if (ngx_http_digest_fields_is_hex(*p)) {
            if (!in_hex) {
                in_hex = 1;
                hex_start = p;
                hex_len = 1;
            } else {
                hex_len++;
            }
        } else {
            if (in_hex) {
                if (hex_len == expected_hex_len) {
                    if (found_hex_start != NULL) {
                        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                            "digest_fields: multiple hex strings in sidecar \"%V\"",
                            sidecar_path);
                        return NGX_DECLINED;
                    }
                    found_hex_start = hex_start;
                }
                in_hex = 0;
            }
        }
    }

    /* Handle hex sequence at end of buffer */
    if (in_hex && hex_len == expected_hex_len) {
        if (found_hex_start != NULL) {
            ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
                "digest_fields: multiple hex strings in sidecar \"%V\"",
                sidecar_path);
            return NGX_DECLINED;
        }
        found_hex_start = hex_start;
    }

    if (found_hex_start == NULL) {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, log, 0,
            "digest_fields: no valid hex string in sidecar \"%V\"",
            sidecar_path);
        return NGX_DECLINED;
    }

    /* Copy and lowercase the hex result */
    hex_result->len  = expected_hex_len;
    hex_result->data = ngx_palloc(pool, expected_hex_len);
    if (hex_result->data == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < expected_hex_len; i++) {
        u_char c = found_hex_start[i];
        if (c >= 'A' && c <= 'F') {
            hex_result->data[i] = c + ('a' - 'A');
        } else {
            hex_result->data[i] = c;
        }
    }

    return NGX_OK;
}


/*
 * Build sidecar path and parse it.
 * Returns NGX_OK on success with hex_result filled.
 */
static ngx_int_t
ngx_http_digest_fields_find_sidecar(ngx_http_request_t *r,
    ngx_str_t *base_path, ngx_http_digest_fields_algo_t *algo,
    ngx_str_t *sidecar_dir, ngx_str_t *hex_result)
{
    ngx_str_t  sidecar;

    if (ngx_http_digest_fields_sidecar_path(r->pool, base_path, algo,
                                             sidecar_dir, &sidecar)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    return ngx_http_digest_fields_parse_sidecar(r->pool, &sidecar,
                                                 algo->hex_length,
                                                 hex_result,
                                                 r->connection->log);
}


/*
 * ── Want-*-Digest Parsing ─────────────────────────────────────────
 */

/* qsort comparator: weight descending */
static int
ngx_http_digest_fields_cmp_want(const void *a, const void *b)
{
    const ngx_http_digest_fields_want_pref_t *pa = a;
    const ngx_http_digest_fields_want_pref_t *pb = b;

    if (pb->weight > pa->weight) return 1;
    if (pb->weight < pa->weight) return -1;
    return 0;
}


/*
 * Parse Want-Content-Digest or Want-Repr-Digest header value.
 * Format: sha-256=1, sha-512=0.5
 *
 * Returns an ngx_array_t of algo pointers sorted by weight, or NULL.
 * Only algorithms present in configured_algos are included.
 */
static ngx_array_t *
ngx_http_digest_fields_parse_want(ngx_http_request_t *r,
    ngx_str_t *header_value, ngx_array_t *configured_algos)
{
    ngx_array_t  *prefs, *result;
    u_char       *copy, *p, *start, *eq;
    ngx_str_t     algo_name;
    double        weight;
    ngx_uint_t    i;

    ngx_http_digest_fields_want_pref_t  *pref;
    ngx_http_digest_fields_algo_t      **algop, **conf_algop, *algo;

    if (header_value == NULL || header_value->len == 0) {
        return NULL;
    }

    prefs = ngx_array_create(r->pool, 4,
                              sizeof(ngx_http_digest_fields_want_pref_t));
    if (prefs == NULL) {
        return NULL;
    }

    /* Make a null-terminated working copy */
    copy = ngx_palloc(r->pool, header_value->len + 1);
    if (copy == NULL) {
        return NULL;
    }
    ngx_memcpy(copy, header_value->data, header_value->len);
    copy[header_value->len] = '\0';

    /* Tokenize on commas */
    p = copy;
    while (*p != '\0') {
        /* Skip leading whitespace */
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') break;

        start = p;

        /* Find comma or end */
        while (*p != ',' && *p != '\0') p++;

        /* Temporarily terminate this token */
        if (*p == ',') {
            *p = '\0';
            p++;
        }

        /* Trim trailing whitespace from token */
        {
            u_char *end = start + ngx_strlen(start);
            while (end > start && (*(end - 1) == ' ' || *(end - 1) == '\t')) {
                end--;
            }
            *end = '\0';
        }

        if (*start == '\0') {
            continue;
        }

        /* Find '=' separator */
        eq = (u_char *) ngx_strchr(start, '=');
        weight = 1.0;

        if (eq != NULL) {
            *eq = '\0';

            /* Trim trailing whitespace from algo name */
            {
                u_char *end = eq;
                while (end > start && (*(end - 1) == ' ' || *(end - 1) == '\t')) {
                    end--;
                }
                *end = '\0';
            }

            /* Parse weight */
            {
                u_char *ws = eq + 1;
                double  parsed;
                while (*ws == ' ' || *ws == '\t') ws++;
                parsed = ngx_http_digest_fields_parse_weight(ws);
                if (parsed < 0.0) {
                    weight = 1.0;  /* invalid weight treated as default */
                } else if (parsed > 1.0) {
                    weight = 1.0;
                } else {
                    weight = parsed;
                }
            }
        } else {
            /* Trim trailing whitespace (already done above) */
        }

        /* Look up algorithm */
        algo_name.data = start;
        algo_name.len  = ngx_strlen(start);

        algo = ngx_http_digest_fields_find_algo(&algo_name);
        if (algo == NULL) {
            continue;
        }

        /* Check if configured */
        conf_algop = configured_algos->elts;
        {
            ngx_int_t found = 0;
            for (i = 0; i < configured_algos->nelts; i++) {
                if (conf_algop[i] == algo) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                continue;
            }
        }

        /* Skip weight==0 */
        if (weight == 0.0) {
            continue;
        }

        pref = ngx_array_push(prefs);
        if (pref == NULL) {
            return NULL;
        }
        pref->algo   = algo;
        pref->weight = weight;
    }

    if (prefs->nelts == 0) {
        return NULL;
    }

    ngx_qsort(prefs->elts, prefs->nelts,
               sizeof(ngx_http_digest_fields_want_pref_t),
               ngx_http_digest_fields_cmp_want);

    /* Convert to array of algo pointers */
    result = ngx_array_create(r->pool, prefs->nelts,
                               sizeof(ngx_http_digest_fields_algo_t *));
    if (result == NULL) {
        return NULL;
    }

    pref = prefs->elts;
    for (i = 0; i < prefs->nelts; i++) {
        algop = ngx_array_push(result);
        if (algop == NULL) {
            return NULL;
        }
        *algop = pref[i].algo;
    }

    return result;
}


/*
 * Check if a response header already exists in headers_out.
 */
static ngx_int_t
ngx_http_digest_fields_has_output_header(ngx_http_request_t *r,
    ngx_str_t *name)
{
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;
    ngx_uint_t        i;

    part = &r->headers_out.headers.part;
    h    = part->elts;

    for (i = 0; /* void */; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h    = part->elts;
            i    = 0;
        }

        if (h[i].hash != 0
            && h[i].key.len == name->len
            && ngx_strncasecmp(h[i].key.data, name->data, name->len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


/*
 * ── Header Filter ─────────────────────────────────────────────────
 */

static ngx_int_t
ngx_http_digest_fields_header_filter(ngx_http_request_t *r)
{
    ngx_http_digest_fields_loc_conf_t  *conf;
    ngx_http_digest_fields_algo_t     **algop;
    ngx_array_t                        *algorithms;
    ngx_str_t                           path, hex_result, header_val;
    ngx_str_t                          *sidecar_dir;
    ngx_table_elt_t                    *h;
    u_char                             *last, *basename;
    size_t                              root;
    ngx_uint_t                          i;

    static ngx_str_t content_digest_name  = ngx_string("Content-Digest");
    static ngx_str_t repr_digest_name     = ngx_string("Repr-Digest");
    static ngx_str_t want_content_digest  = ngx_string("Want-Content-Digest");
    static ngx_str_t want_repr_digest     = ngx_string("Want-Repr-Digest");

    conf = ngx_http_get_module_loc_conf(r, ngx_http_digest_fields_module);

    /* Check if enabled */
    if (conf == NULL || conf->enabled != 1) {
        return ngx_http_next_header_filter(r);
    }

    /* Main request only */
    if (r != r->main) {
        return ngx_http_next_header_filter(r);
    }

    /* 200 OK only */
    if (r->headers_out.status != NGX_HTTP_OK) {
        return ngx_http_next_header_filter(r);
    }

    /* Skip if Content-Digest already set by upstream or another module */
    if (ngx_http_digest_fields_has_output_header(r, &content_digest_name)) {
        return ngx_http_next_header_filter(r);
    }

    /* Get filesystem path */
    last = ngx_http_map_uri_to_path(r, &path, &root, 0);
    if (last == NULL) {
        return ngx_http_next_header_filter(r);
    }
    path.len = (size_t) (last - path.data);

    /* Null-terminate path for file I/O */
    /* ngx_http_map_uri_to_path allocates extra space and null-terminates */

    /* Find basename for regex match */
    basename = path.data;
    if (path.len > 0) {
        last = path.data + path.len;
        do {
            last--;
            if (*last == '/') {
                basename = last + 1;
                break;
            }
        } while (last > path.data);
    }

#if (NGX_PCRE)
    /* Check filename match regex if configured */
    if (conf->match_regex != NULL) {
        ngx_str_t  subject;

        subject.data = basename;
        subject.len  = path.len - (size_t) (basename - path.data);

        if (ngx_regex_exec(conf->match_regex, &subject, NULL, 0) < 0) {
            return ngx_http_next_header_filter(r);
        }
    }
#endif

    /* Set up sidecar_dir pointer (NULL if not configured) */
    sidecar_dir = (conf->sidecar_dir.len > 0) ? &conf->sidecar_dir : NULL;

    /* Determine algorithm list */
    algorithms = conf->algorithms;

    if (algorithms == NULL || algorithms->nelts == 0) {
        /* Default to sha-256 */
        ngx_str_t sha256_name = ngx_string("sha-256");

        algorithms = ngx_array_create(r->pool, 1,
                                       sizeof(ngx_http_digest_fields_algo_t *));
        if (algorithms == NULL) {
            return ngx_http_next_header_filter(r);
        }

        algop = ngx_array_push(algorithms);
        if (algop == NULL) {
            return ngx_http_next_header_filter(r);
        }
        *algop = ngx_http_digest_fields_find_algo(&sha256_name);
    }

    /* Check Want-Content-Digest header */
    {
        ngx_str_t    *want_hdr;
        ngx_array_t  *client_prefs;

        want_hdr = ngx_http_digest_fields_get_header(r, &want_content_digest);
        if (want_hdr != NULL) {
            client_prefs = ngx_http_digest_fields_parse_want(r, want_hdr,
                                                              algorithms);
            if (client_prefs != NULL && client_prefs->nelts > 0) {
                algorithms = client_prefs;
                ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                    "digest_fields: using client prefs from Want-Content-Digest");
            }
        }
    }

    /* Try each algorithm for Content-Digest */
    algop = algorithms->elts;

    for (i = 0; i < algorithms->nelts; i++) {
        if (ngx_http_digest_fields_find_sidecar(r, &path, algop[i],
                                                  sidecar_dir, &hex_result)
            != NGX_OK)
        {
            continue;
        }

        /* Format and add Content-Digest header */
        if (ngx_http_digest_fields_format_value(r->pool, algop[i],
                                                  hex_result.data,
                                                  &header_val)
            != NGX_OK)
        {
            continue;
        }

        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) {
            return NGX_ERROR;
        }

        h->hash = 1;
        h->lowcase_key = (u_char *) "content-digest";
        ngx_str_set(&h->key, "Content-Digest");
        h->value = header_val;

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
            "digest_fields: Content-Digest: %V for %V",
            &header_val, &path);

        break;  /* first match wins */
    }

    /* Repr-Digest if enabled */
    if (conf->repr_enabled == 1
        && !ngx_http_digest_fields_has_output_header(r, &repr_digest_name))
    {
        ngx_str_t  base_path;

        if (ngx_http_digest_fields_strip_comp_ext(r->pool, &path,
                                                    conf->compression_exts,
                                                    &base_path)
            == NGX_OK)
        {
            ngx_array_t *repr_algorithms = algorithms;

            /* Check Want-Repr-Digest header */
            {
                ngx_str_t    *want_repr_hdr;
                ngx_array_t  *repr_prefs;

                want_repr_hdr = ngx_http_digest_fields_get_header(r,
                                                             &want_repr_digest);
                if (want_repr_hdr != NULL) {
                    repr_prefs = ngx_http_digest_fields_parse_want(r,
                                                    want_repr_hdr, algorithms);
                    if (repr_prefs != NULL && repr_prefs->nelts > 0) {
                        repr_algorithms = repr_prefs;
                        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log,
                            0,
                            "digest_fields: using client prefs from "
                            "Want-Repr-Digest");
                    }
                }
            }

            algop = repr_algorithms->elts;

            for (i = 0; i < repr_algorithms->nelts; i++) {
                if (ngx_http_digest_fields_find_sidecar(r, &base_path,
                        algop[i], sidecar_dir, &hex_result)
                    != NGX_OK)
                {
                    continue;
                }

                if (ngx_http_digest_fields_format_value(r->pool, algop[i],
                        hex_result.data, &header_val)
                    != NGX_OK)
                {
                    continue;
                }

                h = ngx_list_push(&r->headers_out.headers);
                if (h == NULL) {
                    return NGX_ERROR;
                }

                h->hash = 1;
                h->lowcase_key = (u_char *) "repr-digest";
                ngx_str_set(&h->key, "Repr-Digest");
                h->value = header_val;

                ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                    "digest_fields: Repr-Digest: %V for %V",
                    &header_val, &base_path);

                break;
            }
        }
    }

    return ngx_http_next_header_filter(r);
}


/*
 * ── Configuration Handlers ────────────────────────────────────────
 */

static void *
ngx_http_digest_fields_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_digest_fields_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_digest_fields_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->enabled      = NGX_CONF_UNSET;
    conf->repr_enabled = NGX_CONF_UNSET;
    conf->algorithms   = NULL;
    /* sidecar_dir.len = 0 via pcalloc */
#if (NGX_PCRE)
    conf->match_regex  = NULL;
    /* match_pattern.len = 0 via pcalloc */
#endif
    conf->compression_exts = NULL;

    return conf;
}


static char *
ngx_http_digest_fields_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_digest_fields_loc_conf_t  *prev = parent;
    ngx_http_digest_fields_loc_conf_t  *conf = child;

    (void) cf;

    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);
    ngx_conf_merge_value(conf->repr_enabled, prev->repr_enabled, 0);

    if (conf->algorithms == NULL) {
        conf->algorithms = prev->algorithms;
    }

    if (conf->sidecar_dir.len == 0) {
        conf->sidecar_dir = prev->sidecar_dir;
    }

#if (NGX_PCRE)
    if (conf->match_regex == NULL) {
        conf->match_regex   = prev->match_regex;
        conf->match_pattern = prev->match_pattern;
    }
#endif

    if (conf->compression_exts == NULL) {
        conf->compression_exts = prev->compression_exts;
    }

    return NGX_CONF_OK;
}


/* digest_fields_algorithm handler */
static char *
ngx_http_digest_fields_algorithm(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_digest_fields_loc_conf_t  *lcf = conf;
    ngx_str_t                          *value;
    ngx_http_digest_fields_algo_t      *algo, **algop;

    (void) cmd;

    value = cf->args->elts;

    algo = ngx_http_digest_fields_find_algo(&value[1]);
    if (algo == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "digest_fields_algorithm: unknown algorithm \"%V\". "
            "Supported: sha-256, sha-512", &value[1]);
        return NGX_CONF_ERROR;
    }

    if (lcf->algorithms == NULL) {
        lcf->algorithms = ngx_array_create(cf->pool, 2,
                                            sizeof(ngx_http_digest_fields_algo_t *));
        if (lcf->algorithms == NULL) {
            return NGX_CONF_ERROR;
        }
    } else {
        /* Check for duplicate */
        ngx_http_digest_fields_algo_t  **existing;
        ngx_uint_t                       j;

        existing = lcf->algorithms->elts;
        for (j = 0; j < lcf->algorithms->nelts; j++) {
            if (existing[j] == algo) {
                ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                    "digest_fields_algorithm: \"%V\" already configured, "
                    "ignoring duplicate", &value[1]);
                return NGX_CONF_OK;
            }
        }
    }

    algop = ngx_array_push(lcf->algorithms);
    if (algop == NULL) {
        return NGX_CONF_ERROR;
    }
    *algop = algo;

    return NGX_CONF_OK;
}


/* digest_fields_match handler */
static char *
ngx_http_digest_fields_match(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
#if (NGX_PCRE)
    ngx_http_digest_fields_loc_conf_t  *lcf = conf;
    ngx_str_t                          *value;
    ngx_regex_compile_t                 rc;
    u_char                              errstr[NGX_MAX_CONF_ERRSTR];

    (void) cmd;

    value = cf->args->elts;

    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));

    rc.pattern  = value[1];
    rc.pool     = cf->pool;
    rc.err.len  = NGX_MAX_CONF_ERRSTR;
    rc.err.data = errstr;
    rc.options   = 0;

    if (ngx_regex_compile(&rc) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "digest_fields_match: invalid regex \"%V\": %V",
            &value[1], &rc.err);
        return NGX_CONF_ERROR;
    }

    lcf->match_regex   = rc.regex;
    lcf->match_pattern = value[1];

    return NGX_CONF_OK;
#else
    (void) cmd;
    (void) conf;

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
        "digest_fields_match requires PCRE support");
    return NGX_CONF_ERROR;
#endif
}


/* digest_fields_directory handler */
static char *
ngx_http_digest_fields_directory(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_digest_fields_loc_conf_t  *lcf = conf;
    ngx_str_t                          *value;

    (void) cmd;

    value = cf->args->elts;

    /* Reject empty name */
    if (value[1].len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "digest_fields_directory: name cannot be empty");
        return NGX_CONF_ERROR;
    }

    /* Security: reject path separators */
    if (ngx_strnstr(value[1].data, "/", value[1].len) != NULL
        || ngx_strnstr(value[1].data, "\\", value[1].len) != NULL)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "digest_fields_directory: name cannot contain path separators");
        return NGX_CONF_ERROR;
    }

    /* Reject "." and ".." */
    if ((value[1].len == 2 && value[1].data[0] == '.' && value[1].data[1] == '.')
        || (value[1].len == 1 && value[1].data[0] == '.'))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "digest_fields_directory: invalid subdirectory name");
        return NGX_CONF_ERROR;
    }

    lcf->sidecar_dir.len  = value[1].len;
    lcf->sidecar_dir.data = ngx_pstrdup(cf->pool, &value[1]);
    if (lcf->sidecar_dir.data == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* digest_fields_compression handler */
static char *
ngx_http_digest_fields_compression(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_digest_fields_loc_conf_t  *lcf = conf;
    ngx_str_t                          *value, *ext;
    ngx_uint_t                          i, j;

    (void) cmd;

    value = cf->args->elts;

    if (lcf->compression_exts == NULL) {
        lcf->compression_exts = ngx_array_create(cf->pool, 4,
                                                   sizeof(ngx_str_t));
        if (lcf->compression_exts == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    /* cf->args->nelts includes the directive name at index 0 */
    for (i = 1; i < cf->args->nelts; i++) {

        /* Validate: alphanumeric only (no dots, no slashes) */
        for (j = 0; j < value[i].len; j++) {
            u_char c = value[i].data[j];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                  || (c >= '0' && c <= '9')))
            {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                    "digest_fields_compression: invalid extension \"%V\" "
                    "(use bare name like 'gz', not '.gz')", &value[i]);
                return NGX_CONF_ERROR;
            }
        }

        ext = ngx_array_push(lcf->compression_exts);
        if (ext == NULL) {
            return NGX_CONF_ERROR;
        }

        /* Store with leading dot: "gz" → ".gz" */
        ext->len  = value[i].len + 1;
        ext->data = ngx_palloc(cf->pool, ext->len);
        if (ext->data == NULL) {
            return NGX_CONF_ERROR;
        }

        ext->data[0] = '.';
        ngx_memcpy(ext->data + 1, value[i].data, value[i].len);
    }

    return NGX_CONF_OK;
}


/*
 * ── Postconfiguration (filter chain insertion) ────────────────────
 */

static ngx_int_t
ngx_http_digest_fields_init(ngx_conf_t *cf)
{
    (void) cf;

    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter  = ngx_http_digest_fields_header_filter;

    return NGX_OK;
}
