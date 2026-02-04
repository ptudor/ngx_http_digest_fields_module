# ngx_http_digest_fields_module

nginx module implementing RFC 9530 (Digest Fields). Adds `Content-Digest` and `Repr-Digest` headers for static files when corresponding sidecar checksum files exist.

This module is the nginx equivalent of mod_digest_fields for Apache. Both modules use the same sidecar file format, the same header output, and are verified by the same `verify.py` client script.

## Purpose

When serving `foo.txt`, if `foo.txt.sha256` exists, respond with:

```
Content-Digest: sha-256=:VnYLtiDf1sVMSehoMeoYSw0u0cHNKh7A+4XSmaGSpEc=:
```

## Compatibility with mod_digest_fields (Apache)

These two modules are designed to be interchangeable:

| Feature | Apache (mod_digest_fields) | nginx (this module) |
|---------|---------------------------|---------------------|
| Sidecar format | `.sha256` / `.sha512` | `.sha256` / `.sha512` |
| Sidecar parsing | GNU, BSD, plain hex | GNU, BSD, plain hex |
| Header output | `sha-256=:base64:` | `sha-256=:base64:` |
| Repr-Digest | Yes | Yes |
| Want-Content-Digest | Yes | Yes |
| Sidecar subdirectory | Yes | Yes |
| Filename match regex | Yes | Yes |
| Custom compression list | Yes | Yes |
| Client verification | `verify.py` | `verify.py` |

A sidecar file created for Apache works identically with nginx and vice versa.

## RFC 9530 Compliance

Compliant with [RFC 9530 (Digest Fields)](https://datatracker.ietf.org/doc/html/rfc9530):
- Header: `Content-Digest`
- Format: `sha-256=:base64hash:` (Structured Field byte sequence per RFC 8941)
- Optional: `Repr-Digest` header for uncompressed content representation
- Supports `Want-Content-Digest` and `Want-Repr-Digest` client preference headers

## Sidecar Files

Each file's checksum lives in a sidecar with the same name plus `.sha256` (or `.sha512`):

```
gtlds.json           ->  gtlds.json.sha256
gtlds.json.bz2       ->  gtlds.json.bz2.sha256
gtlds.json.zst       ->  gtlds.json.zst.sha256
```

Or, with `digest_fields_directory .checksum`, in a subdirectory:

```
gtlds.json           ->  .checksum/gtlds.json.sha256
gtlds.json.zst       ->  .checksum/gtlds.json.zst.sha256
```

For Repr-Digest (uncompressed content), the module automatically strips the compression extension and looks for that file's checksum:

| Requested File | Content-Digest from | Repr-Digest from |
|----------------|---------------------|------------------|
| `gtlds.json.zst` | `gtlds.json.zst.sha256` | `gtlds.json.sha256` |
| `archive.tar.gz` | `archive.tar.gz.sha256` | `archive.tar.sha256` |

Supported compression extensions (default): `.gz`, `.bz2`, `.xz`, `.zst`, `.lz4`, `.lzma`, `.lzfse`, `.br`

Override the default list with `digest_fields_compression`.

## Supported Algorithms

| Algorithm | Extension | Hex Length | Status |
|-----------|-----------|------------|--------|
| SHA-256   | `.sha256` | 64 chars   | Required |
| SHA-512   | `.sha512` | 128 chars  | Required |

No MD5, SHA-1, or other deprecated algorithms. SHA-2 family only.

## Checksum File Parsing

Identical to the Apache module. The module extracts the hash by scanning for a valid hex string matching the expected length. Supports common formats:

```
# Format 1: Plain hash only
5676bbb620dfd6c54c49e86831ea2577aa8d9cbc7e6ad5ea1f6848e9bc4f69fa

# Format 2: GNU coreutils (sha256sum)
5676bbb620dfd6c54c49e86831ea2577aa8d9cbc7e6ad5ea1f6848e9bc4f69fa  filename.txt

# Format 3: BSD style (shasum -a 256, openssl dgst)
SHA256 (filename.txt) = 5676bbb620dfd6c54c49e86831ea2577aa8d9cbc7e6ad5ea1f6848e9bc4f69fa
```

**Validation rules (strict):**
1. File must contain exactly one line (trailing newline OK, multiple lines = malformed)
2. Sidecar file must be under 1024 bytes (truncated files are rejected)
3. Line must contain exactly one hex string of the expected length
4. Hex string: contiguous `[0-9a-fA-F]` of exact length (64 for SHA-256, 128 for SHA-512)
5. If zero or multiple valid hex strings found: malformed, skip
6. Hex is converted to base64 per RFC 8941 Structured Fields

**If there's any ambiguity, emit no header.**

## Configuration Directives

nginx uses lowercase underscore-separated directive names per convention.

```nginx
# Enable/disable (default: off)
digest_fields on|off;

# Enable Repr-Digest header for uncompressed content (default: off)
digest_fields_repr on|off;

# Algorithms to check, in order of preference (default: sha-256)
# Module checks for sidecar files in this order, uses first found
# Each directive appends to the list (NGX_CONF_TAKE1 with custom handler)
# If no digest_fields_algorithm directives appear anywhere in the merged
# config, the module defaults to sha-256 only
digest_fields_algorithm sha-256;
digest_fields_algorithm sha-512;

# Only add header for specific file types (optional, matches basename only)
# Uses PCRE regex (nginx's native regex engine)
digest_fields_match "\.(tar\.gz|zip|iso)$";

# Store sidecar files in a subdirectory (optional)
digest_fields_directory .checksum;

# Override default compression extensions for Repr-Digest (optional)
# Use bare names without dots; default list is gz bz2 xz zst lz4 lzma lzfse br
# Takes one or more arguments on a single line (NGX_CONF_1MORE)
# Matching is case-insensitive, same as the Apache module
digest_fields_compression gz bz2 zst lzfse;
```

## Configuration Contexts

- `http` block (server-wide default)
- `server` block (virtual host)
- `location` block

Directives in inner blocks override outer blocks (standard nginx merge behavior).

## Example Configurations

### Basic
```nginx
location /downloads/ {
    digest_fields on;
}
```

### Compressed files with Repr-Digest
```nginx
location /releases/ {
    digest_fields on;
    digest_fields_repr on;
    digest_fields_match "\.(tar\.gz|tar\.xz|zip)$";
}
```

### SHA-512 preference
```nginx
location /secure/ {
    digest_fields on;
    digest_fields_algorithm sha-512;
    digest_fields_algorithm sha-256;
}
```

### Mirror server (disable gzip)
```nginx
# For mirror servers serving pre-compressed archives.
# gzip MUST be disabled to ensure Content-Digest matches the bytes sent.
location /mirror/ {
    digest_fields on;
    digest_fields_repr on;
    gzip off;
}
```

### Hidden sidecar directory
```nginx
location /mirror/ {
    digest_fields on;
    digest_fields_directory .checksum;
    gzip off;
}
```

## Want-Content-Digest / Want-Repr-Digest

Per RFC 9530, clients can request specific algorithms:

```
Want-Content-Digest: sha-512=1, sha-256=0.5
```

The module will:
1. Parse the header and extract algorithm preferences with weights (0.0-1.0)
2. Skip any algorithm with weight 0 (explicit opt-out per RFC 9530)
3. Filter to only algorithms that are configured on the server
4. Sort by weight (highest first)
5. Use this order instead of the server-configured order

**Note:** Algorithms not configured via `digest_fields_algorithm` are ignored.

## Implementation Notes

### nginx Module Architecture

This is an **nginx header filter module**. It inserts into the header filter chain and runs after nginx resolves the request to a static file but before the response headers are sent.

```c
static ngx_http_output_header_filter_pt ngx_http_next_header_filter;

static ngx_int_t
ngx_http_digest_fields_header_filter(ngx_http_request_t *r)
{
    /* Check config, stat sidecar, read hash, add header */
    /* ... */
    return ngx_http_next_header_filter(r);
}
```

### Why a Header Filter (not a handler)

nginx handlers are mutually exclusive — only one handler serves a request. The static file handler (`ngx_http_static_module`) is a handler. If we registered a handler, we'd replace the static file serving.

A header filter runs non-exclusively on every response. It inspects the resolved request (after the static handler has set `r->uri`, content type, etc.) and can add headers before the response is sent. This is the correct hook point.

### Key nginx APIs

| Task | nginx API |
|------|-----------|
| Get resolved file path | `ngx_http_map_uri_to_path()` (returns filesystem path, not URI) |
| Stat a file | `ngx_open_cached_file()` or `ngx_file_info()` |
| Read a file | `ngx_read_file()` or `ngx_open_file()` + `ngx_read_fd()` |
| Add response header | `ngx_list_push(&r->headers_out.headers)` |
| Base64 encode | `ngx_encode_base64()` |
| Regex match | `ngx_regex_exec()` (PCRE) |
| Pool allocation | `ngx_palloc(r->pool, ...)` |
| Logging | `ngx_log_error(NGX_LOG_DEBUG, r->connection->log, ...)` |

### Processing Flow

1. Header filter is called by nginx for every response (not just static files)
2. Check if `digest_fields` is enabled in the location config
3. Check if this is a main request (not subrequest): `r->main == r`
4. Check response status is 200 (skip 304, 206, redirects)
5. Get the filesystem path via `ngx_http_map_uri_to_path()` and verify it exists
6. If `digest_fields_match` is set, check the basename against the regex
7. Check for `Want-Content-Digest` header in the request; reorder algorithms if present
8. For each algorithm in order:
   a. Construct sidecar path (alongside or in subdirectory)
   b. Stat the sidecar file
   c. If exists: read, parse, validate hex hash
   d. Convert hex to binary to base64
   e. Format header value: `sha-256=:base64:`
   f. Add `Content-Digest` header, break
9. If `digest_fields_repr` is enabled:
   a. Strip compression extension from filename
   b. Check for `Want-Repr-Digest` header; reorder algorithms if present
   c. Look up sidecar for the base (uncompressed) filename
   d. Add `Repr-Digest` header if found
10. Call `ngx_http_next_header_filter(r)` to continue the filter chain

### Configuration Merge

nginx modules implement `create_loc_conf` and `merge_loc_conf` callbacks:

```c
static void *
ngx_http_digest_fields_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_digest_fields_loc_conf_t *conf;
    conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    conf->enabled = NGX_CONF_UNSET;
    conf->repr_enabled = NGX_CONF_UNSET;
    /* algorithms, match_regex, sidecar_dir, compression_exts = NULL */
    return conf;
}

static char *
ngx_http_digest_fields_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    /* ngx_conf_merge_value for on/off flags */
    /* child overrides parent for arrays and strings */
    return NGX_CONF_OK;
}
```

Use `NGX_CONF_UNSET` / `ngx_conf_merge_value()` for boolean flags. For arrays and strings, use NULL as unset sentinel and prefer child over parent (same pattern as Apache module).

If no `digest_fields_algorithm` directives appear anywhere in the merged config (all levels are NULL), default to `sha-256` at runtime in the header filter, matching the Apache module's fallback behavior.

### Sidecar File Reading

Read the sidecar file into a buffer capped at 1024 bytes (matching the Apache module's `char buf[1024]`). Use `ngx_read_file()` or `ngx_open_file()` + `ngx_read_fd()` with either a stack buffer or pool allocation. Check file size before reading; reject files >= 1024 bytes without reading.

### Hex Parsing

Port the exact same logic from the Apache module:
- Single scan of the buffer
- Track contiguous hex sequences
- Accept only exact-length matches
- Reject ambiguous files (multiple valid hex strings)
- Lowercase the result

### Base64 Conversion

nginx provides `ngx_encode_base64()`:

```c
ngx_str_t src, dst;
src.data = binary_hash;
src.len = binary_len;  /* 32 for SHA-256, 64 for SHA-512 */
dst.len = ngx_base64_encoded_length(src.len);
dst.data = ngx_palloc(r->pool, dst.len);
ngx_encode_base64(&dst, &src);
```

This produces standard base64 (RFC 4648 Section 4) with padding, matching the Apache module's output.

### Path Construction

Use `ngx_http_map_uri_to_path()` to get the resolved filesystem path. This is analogous to `r->filename` in the Apache module — it is the real path on disk, not the URI.

```c
/* Get the filesystem path for the file being served */
u_char *last;
ngx_str_t path;

last = ngx_http_map_uri_to_path(r, &path, &root, 0);
if (last == NULL) {
    return ngx_http_next_header_filter(r);
}
path.len = last - path.data;

/* Sidecar: append ".sha256" */
sidecar.len = path.len + sizeof(".sha256") - 1;
sidecar.data = ngx_palloc(r->pool, sidecar.len + 1);
ngx_memcpy(sidecar.data, path.data, path.len);
ngx_memcpy(sidecar.data + path.len, ".sha256", sizeof(".sha256"));
```

For `digest_fields_directory`, split dirname/basename and insert the subdirectory:
```
/var/www/mirror/foo.tar.gz  ->  /var/www/mirror/.checksum/foo.tar.gz.sha256
```

### Security

Same constraints as the Apache module:
- Sidecar path is constructed from the resolved file path + algorithm extension
- `digest_fields_directory` rejects `/`, `\`, `..`, and `.`
- No user-controlled input in path construction
- Hex string validated strictly

### gzip Module Incompatibility

Same issue as Apache's mod_deflate. If nginx's gzip module compresses the response, `Content-Digest` will contain the hash of the original file, not the compressed bytes.

**Solution:** Disable gzip for locations where `digest_fields` is enabled:
```nginx
gzip off;
```

Or for specific types only:
```nginx
gzip_types text/plain;  # only compress text, not archives
```

### Error Handling

Same philosophy as the Apache module:
- Missing sidecar file: No header (silent, normal case)
- Malformed checksum file: No header (silent)
- File too large (>= 1024 bytes): No header
- Multiple lines: Malformed, no header
- Zero or multiple valid hex strings: No header
- Unreadable sidecar file: No header, debug log

### Subrequest Handling

Only add headers on the main request (`r->main == r`). Skip subrequests (SSI includes, auth subrequests, etc.).

### Status Code Check

Only add headers for `200 OK` responses. Skip:
- `304 Not Modified` (no body, digest meaningless)
- `206 Partial Content` (digest covers full file, not the range)
- Redirects (`301`, `302`, etc.)
- Errors (`4xx`, `5xx`)

## Build

### Dynamic module (recommended)

```sh
cd /path/to/nginx-source
./configure --add-dynamic-module=/path/to/ngx_http_digest_fields_module
make modules
```

Copy the resulting `.so` to the nginx modules directory:
```sh
cp objs/ngx_http_digest_fields_module.so /usr/local/libexec/nginx/
```

### Static module

```sh
cd /path/to/nginx-source
./configure --add-module=/path/to/ngx_http_digest_fields_module
make
make install
```

### Module config file

The module directory needs a `config` file for nginx's build system:

```sh
# config
ngx_addon_name=ngx_http_digest_fields_module
if test -n "$ngx_module_link"; then
    ngx_module_type=HTTP_FILTER
    ngx_module_name=ngx_http_digest_fields_module
    ngx_module_srcs="$ngx_addon_dir/ngx_http_digest_fields_module.c"
    . auto/module
else
    HTTP_FILTER_MODULES="$HTTP_FILTER_MODULES ngx_http_digest_fields_module"
    NGX_ADDON_SRCS="$NGX_ADDON_SRCS $ngx_addon_dir/ngx_http_digest_fields_module.c"
fi
```

## nginx Configuration

```nginx
# Dynamic module
load_module modules/ngx_http_digest_fields_module.so;

http {
    server {
        location /mirror/ {
            digest_fields on;
            gzip off;
        }
    }
}
```

## Testing

The Apache module's `test/` directory contains reusable sidecar files in all supported formats (plain hex, GNU coreutils, BSD) plus malformed and ambiguous edge cases. These files work identically with the nginx module since the sidecar format is shared.

```sh
# Create test file and checksum (same as Apache)
echo "test content" > /tmp/test.txt
sha256sum /tmp/test.txt > /tmp/test.txt.sha256

# Verify with the same script used for the Apache module:
python3 verify.py http://localhost/test.txt
```

## File Layout

```
ngx_http_digest_fields_module/
    config                              # nginx build system config
    ngx_http_digest_fields_module.c     # Module source
    README.md
    CLAUDE.md                           # This file
```

## References

- [RFC 9530 - Digest Fields](https://datatracker.ietf.org/doc/html/rfc9530)
- [RFC 8941 - Structured Field Values](https://datatracker.ietf.org/doc/html/rfc8941)
- [nginx Module Development Guide](https://nginx.org/en/docs/dev/development_guide.html)
- [mod_digest_fields (Apache)](../mod-digest-fields/) - Companion Apache module
