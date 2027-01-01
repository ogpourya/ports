#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "ports.h"
#include "width_table.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

#if defined(__GNUC__) || defined(__clang__)
#define PORTS_PRINTF_FMT(fmt_idx, arg_idx) \
    __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define PORTS_PRINTF_FMT(fmt_idx, arg_idx)
#endif

const table_source ports_kernel_tables[4] = {
    {PROTO_UDP, "/proc/net/udp"},
    {PROTO_UDP, "/proc/net/udp6"},
    {PROTO_TCP, "/proc/net/tcp"},
    {PROTO_TCP, "/proc/net/tcp6"},
};

/* ---------------------------------------------------------------- basics */

static void oom(void)
{
    fputs("ports: out of memory\n", stderr);
    exit(1);
}

static void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        oom();
    return p;
}

static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q)
        oom();
    return q;
}

static char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = xmalloc(n);
    memcpy(p, s, n);
    return p;
}

static char *xstrndup(const char *s, size_t n)
{
    char *p = xmalloc(n + 1);
    if (n)
        memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} sb_t;

static void sb_init(sb_t *b)
{
    b->data = nullptr;
    b->len = 0;
    b->cap = 0;
}

static void sb_reset(sb_t *b)
{
    b->len = 0;
    if (b->data)
        b->data[0] = '\0';
}

static void sb_reserve(sb_t *b, size_t need)
{
    if (need <= b->cap)
        return;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) {
        if (cap > SIZE_MAX / 2)
            oom();
        cap *= 2;
    }
    b->data = xrealloc(b->data, cap);
    b->cap = cap;
}

static void sb_append_n(sb_t *b, const char *s, size_t n)
{
    sb_reserve(b, b->len + n + 1);
    if (n)
        memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void sb_append(sb_t *b, const char *s)
{
    sb_append_n(b, s, strlen(s));
}

static void sb_append_char(sb_t *b, char c)
{
    sb_append_n(b, &c, 1);
}

static void sb_append_repeat(sb_t *b, const char *s, int count)
{
    for (int i = 0; i < count; i++)
        sb_append(b, s);
}

static void PORTS_PRINTF_FMT(2, 0)
    sb_vappendf(sb_t *b, const char *fmt, va_list ap)
{
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(nullptr, 0, fmt, ap2);
    va_end(ap2);
    if (n < 0)
        return;
    sb_reserve(b, b->len + (size_t)n + 1);
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
    b->len += (size_t)n;
}

static void PORTS_PRINTF_FMT(2, 3) sb_appendf(sb_t *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    sb_vappendf(b, fmt, ap);
    va_end(ap);
}

static void sb_free(sb_t *b)
{
    free(b->data);
    sb_init(b);
}

static char *sb_take(sb_t *b)
{
    char *data = b->data;
    if (!data)
        data = xstrdup("");
    sb_init(b);
    return data;
}

static char PORTS_PRINTF_FMT(1, 2) *xfmt(const char *fmt, ...)
{
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(nullptr, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return xstrdup("");
    }
    char *s = xmalloc((size_t)n + 1);
    vsnprintf(s, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    return s;
}

static const char *go_strerror(int e)
{
    static char buf[256];
    if (e == 73)
        return "RFS specific error";
    const char *s = strerror(e);
    if (!s)
        s = "unknown error";
    if (strncmp(s, "Unknown error", 13) == 0) {
        snprintf(buf, sizeof buf, "errno %d", e);
        return buf;
    }
    size_t n = strlen(s);
    if (n >= sizeof buf)
        n = sizeof buf - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    if (buf[0] >= 'A' && buf[0] <= 'Z')
        buf[0] = (char)(buf[0] - 'A' + 'a');
    return buf;
}

static void PORTS_PRINTF_FMT(3, 4)
    set_err(char *err, size_t errsz, const char *fmt, ...)
{
    if (!err || errsz == 0)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errsz, fmt, ap);
    va_end(ap);
}

/* ------------------------------------------------------------- UTF-8 */

/* Decodes one rune, matching Go's utf8.DecodeRune on valid input and
 * returning RuneError with size 1 on invalid input. */
static size_t utf8_decode(const unsigned char *s, size_t len, uint32_t *out)
{
    if (len == 0) {
        *out = 0xFFFD;
        return 0;
    }
    unsigned char b0 = s[0];
    if (b0 < 0x80) {
        *out = b0;
        return 1;
    }
    if (b0 < 0xC2) {
        *out = 0xFFFD;
        return 1;
    }
    if (b0 < 0xE0) {
        if (len >= 2 && (s[1] & 0xC0) == 0x80) {
            *out = ((uint32_t)(b0 & 0x1F) << 6) | (uint32_t)(s[1] & 0x3F);
            return 2;
        }
        *out = 0xFFFD;
        return 1;
    }
    if (b0 < 0xF0) {
        if (len >= 3 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80) {
            uint32_t cp = ((uint32_t)(b0 & 0x0F) << 12) |
                          ((uint32_t)(s[1] & 0x3F) << 6) |
                          (uint32_t)(s[2] & 0x3F);
            if (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                *out = cp;
                return 3;
            }
        }
        *out = 0xFFFD;
        return 1;
    }
    if (b0 < 0xF5) {
        if (len >= 4 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80 &&
            (s[3] & 0xC0) == 0x80) {
            uint32_t cp = ((uint32_t)(b0 & 0x07) << 18) |
                          ((uint32_t)(s[1] & 0x3F) << 12) |
                          ((uint32_t)(s[2] & 0x3F) << 6) |
                          (uint32_t)(s[3] & 0x3F);
            if (cp >= 0x10000 && cp <= 0x10FFFF) {
                *out = cp;
                return 4;
            }
        }
        *out = 0xFFFD;
        return 1;
    }
    *out = 0xFFFD;
    return 1;
}

static bool is_unicode_space(uint32_t r)
{
    switch (r) {
    case ' ':
    case '\t':
    case '\n':
    case '\v':
    case '\f':
    case '\r':
    case 0x0085:
    case 0x00A0:
    case 0x1680:
    case 0x2028:
    case 0x2029:
    case 0x202F:
    case 0x205F:
    case 0x3000:
        return true;
    default:
        break;
    }
    return r >= 0x2000 && r <= 0x200A;
}

static void trim_unicode_space(const char *s, size_t len,
                               size_t *out_start, size_t *out_len)
{
    size_t i = 0;
    size_t start = 0;
    size_t end = 0;
    bool seen = false;
    while (i < len) {
        uint32_t r;
        size_t sz = utf8_decode((const unsigned char *)s + i, len - i, &r);
        if (sz == 0)
            break;
        if (!is_unicode_space(r)) {
            if (!seen) {
                start = i;
                seen = true;
            }
            end = i + sz;
        }
        i += sz;
    }
    if (!seen) {
        *out_start = 0;
        *out_len = 0;
    } else {
        *out_start = start;
        *out_len = end - start;
    }
}

/* ----------------------------------------------------------- numbers */

/* strconv.Atoi validation (base 10, 64-bit signed, no underscores). */
static bool go_atoi_valid(const char *s, size_t n)
{
    if (n == 0)
        return false;
    size_t i = 0;
    bool neg = false;
    if (s[0] == '+' || s[0] == '-') {
        neg = s[0] == '-';
        i = 1;
        if (n == 1)
            return false;
    }
    const uint64_t limit = neg ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    uint64_t v = 0;
    for (; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9')
            return false;
        uint64_t d = (uint64_t)(c - '0');
        if (v > (limit - d) / 10)
            return false;
        v = v * 10 + d;
    }
    return true;
}

/* strconv.ParseUint(s, 16, bits) with the given maximum value. */
static bool parse_hex_uint(const char *s, size_t n, uint32_t max, uint32_t *out)
{
    if (n == 0)
        return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d;
        if (c >= '0' && c <= '9')
            d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            d = (uint32_t)(c - 'A' + 10);
        else
            return false;
        if (v > ((uint64_t)max - d) / 16)
            return false;
        v = v * 16 + d;
    }
    *out = (uint32_t)v;
    return true;
}

/* ----------------------------------------------------------- rows */

void rows_init(rows_t *rows)
{
    rows->items = nullptr;
    rows->len = 0;
    rows->cap = 0;
}

ports_row *rows_append(rows_t *rows)
{
    if (rows->len == rows->cap) {
        size_t cap = rows->cap ? rows->cap * 2 : 16;
        rows->items = xrealloc(rows->items, cap * sizeof *rows->items);
        rows->cap = cap;
    }
    ports_row *row = &rows->items[rows->len++];
    memset(row, 0, sizeof *row);
    return row;
}

static void row_free_strings(ports_row *row)
{
    free(row->uid);
    free(row->inode);
    free(row->owner);
    row->uid = nullptr;
    row->inode = nullptr;
    row->owner = nullptr;
}

void rows_free(rows_t *rows)
{
    for (size_t i = 0; i < rows->len; i++)
        row_free_strings(&rows->items[i]);
    free(rows->items);
    rows_init(rows);
}

static void rows_truncate(rows_t *rows, size_t len)
{
    for (size_t i = len; i < rows->len; i++)
        row_free_strings(&rows->items[i]);
    rows->len = len;
}

static void strlist_init(strlist_t *list)
{
    list->items = nullptr;
    list->len = 0;
    list->cap = 0;
}

static void strlist_push(strlist_t *list, char *item)
{
    if (list->len == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 8;
        list->items = xrealloc(list->items, cap * sizeof *list->items);
        list->cap = cap;
    }
    list->items[list->len++] = item;
}

void strlist_free(strlist_t *list)
{
    for (size_t i = 0; i < list->len; i++)
        free(list->items[i]);
    free(list->items);
    strlist_init(list);
}

const char *proto_name(proto_t proto)
{
    return proto == PROTO_UDP ? "UDP" : "TCP";
}

const char *family_name(fam_t fam)
{
    return fam == FAM_IPV4 ? "IPv4" : "IPv6";
}

const char *scope_name(scope_t scope)
{
    switch (scope) {
    case SCOPE_ALL:
        return "all interfaces";
    case SCOPE_LOCALHOST:
        return "localhost";
    case SCOPE_LINK_LOCAL:
        return "link-local";
    case SCOPE_MULTICAST:
        return "multicast";
    case SCOPE_NONE:
    default:
        return "";
    }
}

/* -------------------------------------------------------- addresses */

static void format_ipv4(const uint8_t b[4], char out[PORTS_ADDR_MAX])
{
    snprintf(out, PORTS_ADDR_MAX, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static void format_ipv6(const uint8_t b[16], char out[PORTS_ADDR_MAX])
{
    uint16_t g[8];
    for (int i = 0; i < 8; i++)
        g[i] = (uint16_t)(((uint16_t)b[2 * i] << 8) | b[2 * i + 1]);

    int best_start = -1;
    int best_len = 0;
    for (int i = 0; i < 8;) {
        if (g[i] != 0) {
            i++;
            continue;
        }
        int j = i;
        while (j < 8 && g[j] == 0)
            j++;
        int len = j - i;
        if (len > best_len) {
            best_len = len;
            best_start = i;
        }
        i = j;
    }
    if (best_len < 2)
        best_start = -1;

    static const char hex[] = "0123456789abcdef";
    char *p = out;
    int i = 0;
    bool just_compressed = false;
    while (i < 8) {
        if (i == best_start) {
            *p++ = ':';
            *p++ = ':';
            i += best_len;
            just_compressed = true;
            continue;
        }
        if (!just_compressed && p != out)
            *p++ = ':';
        uint16_t v = g[i];
        if (v == 0) {
            *p++ = '0';
        } else {
            char tmp[4];
            int n = 0;
            while (v) {
                tmp[n++] = hex[v & 0xF];
                v >>= 4;
            }
            while (n > 0)
                *p++ = tmp[--n];
        }
        just_compressed = false;
        i++;
    }
    *p = '\0';
}

static bool is_v4_mapped(const uint8_t b[16])
{
    for (int i = 0; i < 10; i++)
        if (b[i] != 0)
            return false;
    return b[10] == 0xFF && b[11] == 0xFF;
}

bool split_addr_n(const char *s, size_t len, ip_info *out)
{
    if (!s || len == 0)
        return false;
    const char *colon = memchr(s, ':', len);
    if (!colon)
        return false;
    size_t iplen = (size_t)(colon - s);
    const char *portp = colon + 1;
    size_t portlen = len - iplen - 1;
    uint32_t port;
    if (!parse_hex_uint(portp, portlen, 0xFFFF, &port))
        return false;

    memset(out, 0, sizeof *out);
    out->port = (uint16_t)port;

    if (iplen == 8) {
        uint32_t v;
        if (!parse_hex_uint(s, 8, 0xFFFFFFFF, &v))
            return false;
        out->bytes[0] = (uint8_t)(v & 0xFF);
        out->bytes[1] = (uint8_t)((v >> 8) & 0xFF);
        out->bytes[2] = (uint8_t)((v >> 16) & 0xFF);
        out->bytes[3] = (uint8_t)((v >> 24) & 0xFF);
        out->is_v4 = true;
        out->fam = FAM_IPV4;
        format_ipv4(out->bytes, out->text);
        return true;
    }
    if (iplen == 32) {
        uint8_t b[16];
        for (int i = 0; i < 4; i++) {
            uint32_t v;
            if (!parse_hex_uint(s + i * 8, 8, 0xFFFFFFFF, &v))
                return false;
            b[i * 4] = (uint8_t)(v & 0xFF);
            b[i * 4 + 1] = (uint8_t)((v >> 8) & 0xFF);
            b[i * 4 + 2] = (uint8_t)((v >> 16) & 0xFF);
            b[i * 4 + 3] = (uint8_t)((v >> 24) & 0xFF);
        }
        if (is_v4_mapped(b)) {
            out->is_v4 = true;
            out->fam = FAM_IPV4;
            memcpy(out->bytes, b + 12, 4);
            format_ipv4(out->bytes, out->text);
        } else {
            out->is_v4 = false;
            out->fam = FAM_IPV6;
            memcpy(out->bytes, b, 16);
            format_ipv6(b, out->text);
        }
        return true;
    }
    return false;
}

bool split_addr(const char *s, ip_info *out)
{
    return split_addr_n(s, strlen(s), out);
}

scope_t scope_of(const ip_info *ip)
{
    if (ip->is_v4) {
        const uint8_t *b = ip->bytes;
        if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0)
            return SCOPE_ALL;
        if (b[0] == 127)
            return SCOPE_LOCALHOST;
        if (b[0] == 169 && b[1] == 254)
            return SCOPE_LINK_LOCAL;
        if ((b[0] & 0xF0) == 0xE0)
            return SCOPE_MULTICAST;
        return SCOPE_NONE;
    }
    const uint8_t *b = ip->bytes;
    bool all_zero = true;
    for (int i = 0; i < 16; i++) {
        if (b[i] != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero)
        return SCOPE_ALL;
    if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 &&
        b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 &&
        b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 &&
        b[15] == 1)
        return SCOPE_LOCALHOST;
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
        return SCOPE_LINK_LOCAL;
    if (b[0] == 0xFF)
        return SCOPE_MULTICAST;
    return SCOPE_NONE;
}

/* ---------------------------------------------------- /proc parsing */

typedef struct {
    const char *p;
    size_t len;
} slice_t;

/* Splits a line like strings.Fields, returning up to max fields; a return
 * value of max means at least max fields were found. */
static int split_fields(const char *line, size_t len, slice_t *fields, int max)
{
    size_t i = 0;
    int count = 0;
    while (i < len) {
        while (i < len) {
            uint32_t r;
            size_t sz = utf8_decode((const unsigned char *)line + i, len - i, &r);
            if (sz == 0 || !is_unicode_space(r))
                break;
            i += sz;
        }
        if (i >= len)
            break;
        size_t start = i;
        while (i < len) {
            uint32_t r;
            size_t sz = utf8_decode((const unsigned char *)line + i, len - i, &r);
            if (sz == 0 || is_unicode_space(r))
                break;
            i += sz;
        }
        fields[count].p = line + start;
        fields[count].len = i - start;
        count++;
        if (count == max)
            return count;
    }
    return count;
}

static void handle_table_line(proto_t proto, const char *line, size_t len,
                              rows_t *out)
{
    slice_t f[10];
    if (split_fields(line, len, f, 10) < 10)
        return;
    if (proto == PROTO_TCP) {
        if (f[3].len != 2 || f[3].p[0] != '0' || f[3].p[1] != 'A')
            return;
    }
    ip_info local;
    if (!split_addr_n(f[1].p, f[1].len, &local) || local.port == 0)
        return;
    if (proto == PROTO_UDP) {
        ip_info peer;
        if (!split_addr_n(f[2].p, f[2].len, &peer) || peer.port != 0)
            return;
    }
    ports_row *row = rows_append(out);
    row->proto = proto;
    row->port = local.port;
    row->fam = local.fam;
    row->scope = scope_of(&local);
    memcpy(row->addr, local.text, strlen(local.text) + 1);
    row->uid = xstrndup(f[7].p, f[7].len);
    row->inode = xstrndup(f[9].p, f[9].len);
    row->owner = nullptr;
}

int read_sockets(proto_t proto, const char *path, rows_t *out, char *err,
                 size_t errsz)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        set_err(err, errsz, "open %s: %s", path, go_strerror(e));
        return -1;
    }

    constexpr size_t line_max = 65535;
    char *line = xmalloc(line_max + 1);
    char *chunk = xmalloc(65536);
    size_t line_len = 0;
    bool first = true;
    int ret = 0;

    for (;;) {
        ssize_t n = read(fd, chunk, 65536);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            if (line_len > 0) {
                size_t tlen = line_len;
                if (tlen > 0 && line[tlen - 1] == '\r')
                    tlen--;
                if (first)
                    first = false;
                else
                    handle_table_line(proto, line, tlen, out);
            }
            set_err(err, errsz, "read %s: %s", path, go_strerror(e));
            ret = -1;
            break;
        }
        if (n == 0) {
            if (line_len > 0) {
                size_t tlen = line_len;
                if (tlen > 0 && line[tlen - 1] == '\r')
                    tlen--;
                if (first)
                    first = false;
                else
                    handle_table_line(proto, line, tlen, out);
            }
            break;
        }
        bool too_long = false;
        for (ssize_t j = 0; j < n; j++) {
            unsigned char c = (unsigned char)chunk[j];
            if (c == '\n') {
                size_t tlen = line_len;
                if (tlen > 0 && line[tlen - 1] == '\r')
                    tlen--;
                if (first)
                    first = false;
                else
                    handle_table_line(proto, line, tlen, out);
                line_len = 0;
            } else {
                if (line_len == line_max) {
                    too_long = true;
                    break;
                }
                line[line_len++] = (char)c;
            }
        }
        if (too_long) {
            set_err(err, errsz, "bufio.Scanner: token too long");
            ret = -1;
            break;
        }
    }

    free(line);
    free(chunk);
    close(fd);
    return ret;
}

/* ------------------------------------------------------ dedupe / owners */

typedef struct {
    size_t *slots;
    size_t cap;
    size_t len;
} row_set;

static uint64_t hash_update(uint64_t h, const void *data, size_t n)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t row_key_hash(const ports_row *row)
{
    uint64_t h = 1469598103934665603ULL;
    unsigned char p = (unsigned char)row->proto;
    h = hash_update(h, &p, 1);
    unsigned char port[2] = {(unsigned char)(row->port & 0xFF),
                             (unsigned char)(row->port >> 8)};
    h = hash_update(h, port, 2);
    h = hash_update(h, row->addr, strlen(row->addr));
    return h;
}

static bool row_key_equal(const ports_row *a, const ports_row *b)
{
    return a->proto == b->proto && a->port == b->port &&
           strcmp(a->addr, b->addr) == 0;
}

static void row_set_grow(row_set *set, const rows_t *rows)
{
    size_t cap = set->cap ? set->cap * 2 : 64;
    size_t *slots = xmalloc(cap * sizeof *slots);
    memset(slots, 0, cap * sizeof *slots);
    for (size_t i = 0; i < set->cap; i++) {
        size_t slot = set->slots[i];
        if (!slot)
            continue;
        size_t idx = slot - 1;
        size_t pos = (size_t)(row_key_hash(&rows->items[idx]) & (cap - 1));
        while (slots[pos])
            pos = (pos + 1) & (cap - 1);
        slots[pos] = slot;
    }
    free(set->slots);
    set->slots = slots;
    set->cap = cap;
}

/* Returns true when row idx is new, false when a duplicate. */
static bool row_set_add(row_set *set, const rows_t *rows, size_t idx)
{
    if ((set->len + 1) * 2 > set->cap)
        row_set_grow(set, rows);
    size_t mask = set->cap - 1;
    size_t pos = (size_t)(row_key_hash(&rows->items[idx]) & mask);
    while (set->slots[pos]) {
        size_t other = set->slots[pos] - 1;
        if (row_key_equal(&rows->items[other], &rows->items[idx]))
            return false;
        pos = (pos + 1) & mask;
    }
    set->slots[pos] = idx + 1;
    set->len++;
    return true;
}

typedef struct {
    char *key;
    char *val;
} owner_entry;

typedef struct {
    owner_entry *entries;
    size_t cap;
    size_t len;
} owner_map;

static uint64_t key_hash(const char *s, size_t n)
{
    return hash_update(1469598103934665603ULL, s, n);
}

static owner_entry *owner_map_lookup(const owner_map *map, const char *key)
{
    if (map->cap == 0)
        return nullptr;
    size_t klen = strlen(key);
    size_t mask = map->cap - 1;
    size_t pos = (size_t)(key_hash(key, klen) & mask);
    while (map->entries[pos].key) {
        if (strcmp(map->entries[pos].key, key) == 0)
            return &map->entries[pos];
        pos = (pos + 1) & mask;
    }
    return nullptr;
}

static void owner_map_set(owner_map *map, const char *key, const char *val)
{
    if ((map->len + 1) * 2 > map->cap) {
        size_t cap = map->cap ? map->cap * 2 : 64;
        owner_entry *entries = xmalloc(cap * sizeof *entries);
        memset(entries, 0, cap * sizeof *entries);
        for (size_t i = 0; i < map->cap; i++) {
            owner_entry *e = &map->entries[i];
            if (!e->key)
                continue;
            size_t pos = (size_t)(key_hash(e->key, strlen(e->key)) & (cap - 1));
            while (entries[pos].key)
                pos = (pos + 1) & (cap - 1);
            entries[pos] = *e;
        }
        free(map->entries);
        map->entries = entries;
        map->cap = cap;
    }
    size_t mask = map->cap - 1;
    size_t pos = (size_t)(key_hash(key, strlen(key)) & mask);
    while (map->entries[pos].key) {
        if (strcmp(map->entries[pos].key, key) == 0) {
            free(map->entries[pos].val);
            map->entries[pos].val = xstrdup(val);
            return;
        }
        pos = (pos + 1) & mask;
    }
    map->entries[pos].key = xstrdup(key);
    map->entries[pos].val = xstrdup(val);
    map->len++;
}

static void owner_map_free(owner_map *map)
{
    for (size_t i = 0; i < map->cap; i++) {
        free(map->entries[i].key);
        free(map->entries[i].val);
    }
    free(map->entries);
    map->entries = nullptr;
    map->cap = 0;
    map->len = 0;
}

typedef struct {
    char *uid;
    char *name;
} uid_cache_entry;

typedef struct {
    uid_cache_entry *items;
    size_t len;
    size_t cap;
} uid_cache;

static const char *uid_cache_lookup(const uid_cache *cache, const char *uid)
{
    for (size_t i = 0; i < cache->len; i++) {
        if (strcmp(cache->items[i].uid, uid) == 0)
            return cache->items[i].name;
    }
    return nullptr;
}

static void uid_cache_add(uid_cache *cache, const char *uid, const char *name)
{
    if (cache->len == cache->cap) {
        size_t cap = cache->cap ? cache->cap * 2 : 8;
        cache->items = xrealloc(cache->items, cap * sizeof *cache->items);
        cache->cap = cap;
    }
    cache->items[cache->len].uid = xstrdup(uid);
    cache->items[cache->len].name = xstrdup(name);
    cache->len++;
}

static void uid_cache_free(uid_cache *cache)
{
    for (size_t i = 0; i < cache->len; i++) {
        free(cache->items[i].uid);
        free(cache->items[i].name);
    }
    free(cache->items);
    cache->items = nullptr;
    cache->len = 0;
    cache->cap = 0;
}

static int cmp_str_ptr(const void *a, const void *b)
{
    const char *const *sa = a;
    const char *const *sb = b;
    return strcmp(*sa, *sb);
}

struct dirent64_raw {
    uint64_t d_ino;
    int64_t d_off;
    uint16_t d_reclen;
    uint8_t d_type;
    char d_name[];
};

typedef struct {
    int fd;
    alignas(8) char buf[32768];
    size_t pos;
    size_t len;
    bool error;
} dir_reader;

static void dir_reader_init(dir_reader *r, int fd)
{
    r->fd = fd;
    r->pos = 0;
    r->len = 0;
    r->error = false;
}

static const char *dir_reader_next(dir_reader *r)
{
    for (;;) {
        if (r->pos >= r->len) {
            long n;
            do {
                n = syscall(SYS_getdents64, r->fd, r->buf, sizeof r->buf);
            } while (n < 0 && errno == EINTR);
            if (n < 0) {
                r->error = true;
                return nullptr;
            }
            if (n == 0)
                return nullptr;
            r->pos = 0;
            r->len = (size_t)n;
        }
        const size_t name_off = offsetof(struct dirent64_raw, d_name);
        if (r->pos + name_off > r->len) {
            r->error = true;
            return nullptr;
        }
        struct dirent64_raw *ent = (struct dirent64_raw *)(r->buf + r->pos);
        if (ent->d_reclen < name_off || r->pos + ent->d_reclen > r->len) {
            r->error = true;
            return nullptr;
        }
        const char *name = ent->d_name;
        r->pos += ent->d_reclen;
        if (!memchr(name, '\0', ent->d_reclen - name_off))
            continue;
        return name;
    }
}

static bool read_pid_names(char ***out_names, size_t *out_count)
{
    int fd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return false;
    char **names = nullptr;
    size_t len = 0;
    size_t cap = 0;
    dir_reader reader;
    dir_reader_init(&reader, fd);
    for (;;) {
        const char *name = dir_reader_next(&reader);
        if (!name)
            break;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;
        if (len == cap) {
            cap = cap ? cap * 2 : 64;
            names = xrealloc(names, cap * sizeof *names);
        }
        names[len++] = xstrdup(name);
    }
    bool ok = !reader.error;
    close(fd);
    if (!ok) {
        for (size_t i = 0; i < len; i++)
            free(names[i]);
        free(names);
        return false;
    }
    if (len > 1)
        qsort(names, len, sizeof *names, cmp_str_ptr);
    *out_names = names;
    *out_count = len;
    return true;
}

typedef struct {
    char *data;
    size_t cap;
} link_buf;

static ssize_t readlinkat_dyn(int dirfd, const char *name, link_buf *buf)
{
    if (buf->cap == 0) {
        buf->cap = 256;
        buf->data = xmalloc(buf->cap + 1);
    }
    for (;;) {
        ssize_t n = readlinkat(dirfd, name, buf->data, buf->cap);
        if (n < 0)
            return -1;
        if ((size_t)n < buf->cap) {
            buf->data[n] = '\0';
            return n;
        }
        if (buf->cap > SIZE_MAX / 2)
            return -1;
        buf->cap *= 2;
        buf->data = xrealloc(buf->data, buf->cap + 1);
    }
}

static char *read_file_all(const char *path, size_t *len_out);

static char *read_comm_name(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return nullptr;
    char buf[256];
    size_t len = 0;
    while (len < sizeof buf) {
        ssize_t n = read(fd, buf + len, sizeof buf - len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return nullptr;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    close(fd);
    if (len == sizeof buf) {
        size_t clen = 0;
        char *data = read_file_all(path, &clen);
        if (!data)
            return nullptr;
        size_t ts, tl;
        trim_unicode_space(data, clen, &ts, &tl);
        char *res = xstrndup(data + ts, tl);
        free(data);
        return res;
    }
    size_t ts, tl;
    trim_unicode_space(buf, len, &ts, &tl);
    return xstrndup(buf + ts, tl);
}

static char *read_file_all(const char *path, size_t *len_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return nullptr;
    size_t len = 0;
    size_t cap = 4096;
    char *data = xmalloc(cap);
    for (;;) {
        if (len == cap) {
            if (cap > SIZE_MAX / 2)
                oom();
            cap *= 2;
            data = xrealloc(data, cap);
        }
        ssize_t n = read(fd, data + len, cap - len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(data);
            close(fd);
            return nullptr;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    close(fd);
    *len_out = len;
    return data;
}

static owner_map socket_owners(void)
{
    owner_map map = {nullptr, 0, 0};
    char **pids = nullptr;
    size_t npids = 0;
    if (!read_pid_names(&pids, &npids))
        return map;

    sb_t path;
    sb_init(&path);
    link_buf link = {nullptr, 0};
    dir_reader reader;

    for (size_t p = 0; p < npids; p++) {
        const char *pid = pids[p];
        if (!go_atoi_valid(pid, strlen(pid)))
            continue;
        sb_reset(&path);
        sb_append(&path, "/proc/");
        sb_append(&path, pid);
        sb_append_char(&path, '/');
        size_t base_len = path.len;
        sb_append(&path, "fd");
        int dirfd = open(path.data, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dirfd < 0)
            continue;
        dir_reader_init(&reader, dirfd);

        char *name = nullptr;
        for (;;) {
            const char *dname = dir_reader_next(&reader);
            if (!dname)
                break;
            if (strcmp(dname, ".") == 0 || strcmp(dname, "..") == 0)
                continue;
            ssize_t n = readlinkat_dyn(dirfd, dname, &link);
            if (n < 0)
                continue;
            if (n < 8 || memcmp(link.data, "socket:[", 8) != 0)
                continue;
            size_t ino_len = (size_t)n - 8;
            if (ino_len > 0 && link.data[8 + ino_len - 1] == ']')
                ino_len--;
            char *inode = xstrndup(link.data + 8, ino_len);
            if (!owner_map_lookup(&map, inode)) {
                if (!name || name[0] == '\0') {
                    free(name);
                    name = nullptr;
                    path.len = base_len;
                    sb_append(&path, "comm");
                    name = read_comm_name(path.data);
                }
                owner_map_set(&map, inode, name ? name : "");
            }
            free(inode);
        }
        close(dirfd);
        free(name);
    }

    for (size_t i = 0; i < npids; i++)
        free(pids[i]);
    free(pids);
    sb_free(&path);
    free(link.data);
    return map;
}

/* -------------------------------------------------------- user names */

static bool contains_sub(const char *hay, size_t hlen, const char *needle,
                         size_t nlen)
{
    if (nlen == 0)
        return true;
    if (nlen > hlen)
        return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0)
            return true;
    }
    return false;
}

char *ports_lookup_user_from_passwd(const char *passwd, size_t len,
                                    const char *uid)
{
    size_t ulen = strlen(uid);
    if (!go_atoi_valid(uid, ulen))
        return nullptr;

    char *sub = xmalloc(ulen + 3);
    sub[0] = ':';
    memcpy(sub + 1, uid, ulen);
    sub[ulen + 1] = ':';
    sub[ulen + 2] = '\0';
    size_t sublen = ulen + 2;

    char *result = nullptr;
    size_t pos = 0;
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && passwd[eol] != '\n')
            eol++;
        const char *line = passwd + pos;
        size_t line_len = eol - pos;
        size_t ts, tl;
        trim_unicode_space(line, line_len, &ts, &tl);
        line += ts;
        line_len = tl;

        if (line_len > 0 && line[0] != '#') {
            int colons = 0;
            for (size_t i = 0; i < line_len; i++)
                if (line[i] == ':')
                    colons++;
            if (colons >= 6 && contains_sub(line, line_len, sub, sublen)) {
                slice_t parts[7];
                int nparts = 0;
                size_t start = 0;
                for (size_t i = 0; i <= line_len && nparts < 7; i++) {
                    if (i == line_len || line[i] == ':') {
                        parts[nparts].p = line + start;
                        parts[nparts].len = i - start;
                        nparts++;
                        start = i + 1;
                    }
                }
                if (nparts >= 6 && parts[2].len == ulen &&
                    memcmp(parts[2].p, uid, ulen) == 0 && parts[0].len > 0 &&
                    parts[0].p[0] != '+' && parts[0].p[0] != '-' &&
                    go_atoi_valid(parts[2].p, parts[2].len) &&
                    go_atoi_valid(parts[3].p, parts[3].len)) {
                    result = xstrndup(parts[0].p, parts[0].len);
                    break;
                }
            }
        }
        if (eol == len)
            break;
        pos = eol + 1;
    }
    free(sub);
    return result;
}

char *lookup_user_name(const char *uid)
{
    size_t len = 0;
    char *passwd = read_file_all("/etc/passwd", &len);
    if (passwd) {
        char *name = ports_lookup_user_from_passwd(passwd, len, uid);
        free(passwd);
        if (name)
            return name;
    }
    return xfmt("uid %s", uid);
}

/* ----------------------------------------------------------- tables */

static int row_cmp(const void *pa, const void *pb)
{
    const ports_row *a = pa;
    const ports_row *b = pb;
    if (a->port != b->port)
        return a->port < b->port ? -1 : 1;
    int c = strcmp(a->addr, b->addr);
    if (c != 0)
        return c;
    return (int)a->proto - (int)b->proto;
}

bool read_tables(const table_source *sources, size_t nsources, rows_t *out,
                 strlist_t *skipped, char *err, size_t errsz)
{
    rows_init(out);
    strlist_init(skipped);
    row_set seen = {nullptr, 0, 0};
    bool any = false;
    char last_err[512] = "";

    for (size_t s = 0; s < nsources; s++) {
        size_t mark = out->len;
        char terr[512];
        if (read_sockets(sources[s].proto, sources[s].path, out, terr,
                         sizeof terr) != 0) {
            rows_truncate(out, mark);
            strlist_push(skipped, xfmt("%s: %s", sources[s].path, terr));
            snprintf(last_err, sizeof last_err, "%s", terr);
            continue;
        }
        any = true;
        for (size_t i = mark; i < out->len; i++) {
            if (!row_set_add(&seen, out, i)) {
                row_free_strings(&out->items[i]);
                out->items[i].proto = (proto_t)-1;
            }
        }
    }

    if (!any) {
        set_err(err, errsz, "cannot read any socket table: %s", last_err);
        free(seen.slots);
        rows_free(out);
        strlist_free(skipped);
        return false;
    }

    size_t write = 0;
    for (size_t i = 0; i < out->len; i++) {
        ports_row *row = &out->items[i];
        if (row->proto != PROTO_UDP && row->proto != PROTO_TCP)
            continue;
        if (write != i)
            out->items[write] = *row;
        write++;
    }
    out->len = write;
    free(seen.slots);

    if (out->len > 1)
        qsort(out->items, out->len, sizeof *out->items, row_cmp);

    owner_map owners = socket_owners();
    uid_cache uids = {nullptr, 0, 0};
    for (size_t i = 0; i < out->len; i++) {
        ports_row *row = &out->items[i];
        const owner_entry *e = owner_map_lookup(&owners, row->inode);
        if (e && e->val && e->val[0] != '\0') {
            row->owner = xstrdup(e->val);
        } else {
            const char *cached = uid_cache_lookup(&uids, row->uid);
            if (cached) {
                row->owner = xstrdup(cached);
            } else {
                char *name = lookup_user_name(row->uid);
                uid_cache_add(&uids, row->uid, name);
                row->owner = name;
            }
        }
    }
    uid_cache_free(&uids);
    owner_map_free(&owners);
    return true;
}

/* ----------------------------------------------------------- width */

static int rune_display_width(uint32_t r)
{
    size_t lo = 0;
    size_t hi = sizeof width_ranges / sizeof width_ranges[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r < width_ranges[mid].lo)
            hi = mid;
        else if (r > width_ranges[mid].hi)
            lo = mid + 1;
        else
            return width_ranges[mid].width;
    }
    return 1;
}

static bool in_rune_ranges(const rune_range *ranges, size_t count, uint32_t r)
{
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (r < ranges[mid].lo)
            hi = mid;
        else if (r > ranges[mid].hi)
            lo = mid + 1;
        else
            return true;
    }
    return false;
}

static bool is_combining_mark(uint32_t r)
{
    return in_rune_ranges(combining_ranges,
                          sizeof combining_ranges / sizeof combining_ranges[0],
                          r);
}

static bool is_spacing_mark(uint32_t r)
{
    return in_rune_ranges(spacing_ranges,
                          sizeof spacing_ranges / sizeof spacing_ranges[0], r);
}

enum hangul_class { H_NONE = 0, H_L, H_V, H_T, H_LV, H_LVT };

static int hangul_class(uint32_t r)
{
    if ((r >= 0x1100 && r <= 0x115F) || (r >= 0xA960 && r <= 0xA97C))
        return H_L;
    if ((r >= 0x1160 && r <= 0x11A7) || (r >= 0xD7B0 && r <= 0xD7C6))
        return H_V;
    if ((r >= 0x11A8 && r <= 0x11FF) || (r >= 0xD7CB && r <= 0xD7FB))
        return H_T;
    if (r >= 0xAC00 && r <= 0xD7A3)
        return ((r - 0xAC00) % 28 == 0) ? H_LV : H_LVT;
    return H_NONE;
}

static bool is_pictographic(uint32_t r)
{
    if (r >= 0x1F000 && r <= 0x1FAFF)
        return true;
    if (r >= 0x2600 && r <= 0x27BF)
        return true;
    if (r >= 0x2300 && r <= 0x23FF)
        return true;
    if (r >= 0x2B00 && r <= 0x2BFF)
        return true;
    if (r >= 0x2190 && r <= 0x21FF)
        return true;
    if (r >= 0x25A0 && r <= 0x25FF)
        return true;
    switch (r) {
    case 0x00A9:
    case 0x00AE:
    case 0x203C:
    case 0x2049:
    case 0x2122:
    case 0x2139:
    case 0x3030:
    case 0x303D:
    case 0x3297:
    case 0x3299:
        return true;
    default:
        return false;
    }
}

static size_t skip_escape(const char *s, size_t i, size_t len)
{
    size_t j = i + 1;
    if (j >= len)
        return j;
    unsigned char c = (unsigned char)s[j];
    if (c == '[') {
        j++;
        while (j < len) {
            unsigned char x = (unsigned char)s[j++];
            if (x >= 0x40 && x <= 0x7E)
                break;
        }
        return j;
    }
    if (c == ']' || c == 'P' || c == 'X' || c == '^' || c == '_') {
        j++;
        while (j < len) {
            if (s[j] == '\a') {
                j++;
                break;
            }
            if ((unsigned char)s[j] == 0x1B && j + 1 < len && s[j + 1] == '\\') {
                j += 2;
                break;
            }
            j++;
        }
        return j;
    }
    j++;
    while (j < len && (unsigned char)s[j] >= 0x20 && (unsigned char)s[j] <= 0x2F)
        j++;
    if (j < len && (unsigned char)s[j] >= 0x30 && (unsigned char)s[j] <= 0x7E)
        j++;
    return j;
}

static int width_segment(const char *s, size_t len)
{
    size_t i = 0;
    int width = 0;
    int hs = H_NONE;
    bool ri_pending = false;
    bool prev_picto = false;
    bool saw_zwj = false;
    bool cluster_base = false;

    while (i < len) {
        unsigned char b = (unsigned char)s[i];
        if (b == 0x1B) {
            i = skip_escape(s, i, len);
            hs = H_NONE;
            ri_pending = false;
            prev_picto = false;
            saw_zwj = false;
            cluster_base = false;
            continue;
        }
        if (b < 0x20 || b == 0x7F || (b >= 0x80 && b <= 0x9F)) {
            i++;
            hs = H_NONE;
            ri_pending = false;
            prev_picto = false;
            saw_zwj = false;
            cluster_base = false;
            continue;
        }
        if (b < 0x80) {
            width += (i + 3 < len && (unsigned char)s[i + 1] == 0xEF &&
                      (unsigned char)s[i + 2] == 0xB8 &&
                      (unsigned char)s[i + 3] == 0x8F)
                         ? 2
                         : 1;
            i++;
            hs = H_NONE;
            ri_pending = false;
            prev_picto = false;
            saw_zwj = false;
            cluster_base = true;
            continue;
        }

        uint32_t r;
        size_t sz = utf8_decode((const unsigned char *)s + i, len - i, &r);
        if (sz == 1 && r == 0xFFFD) {
            unsigned char ib = (unsigned char)s[i];
            int iw = (ib >= 0xF5 || (ib >= 0x80 && ib <= 0xBF)) ? 0 : 1;
            width += iw;
            i++;
            hs = H_NONE;
            ri_pending = false;
            prev_picto = false;
            saw_zwj = false;
            cluster_base = false;
            continue;
        }
        i += sz;

        int rw = rune_display_width(r);
        bool has_vs16 = i + 2 < len && (unsigned char)s[i] == 0xEF &&
                        (unsigned char)s[i + 1] == 0xB8 &&
                        (unsigned char)s[i + 2] == 0x8F;
        if (rw != 2 && has_vs16 &&
            (rw != 0 || (is_combining_mark(r) && !cluster_base)))
            rw = 2;

        if (rw == 0) {
            if (r == 0x200D) {
                if (!prev_picto)
                    saw_zwj = false;
                else
                    saw_zwj = true;
            }
            continue;
        }

        if (is_spacing_mark(r) && cluster_base) {
            hs = H_NONE;
            ri_pending = false;
            prev_picto = false;
            saw_zwj = false;
            continue;
        }

        int hc = hangul_class(r);
        bool hangul_cont = false;
        if (hc != H_NONE) {
            switch (hc) {
            case H_L:
                hangul_cont = hs == H_L;
                break;
            case H_V:
                hangul_cont = hs == H_L || hs == H_V || hs == H_LV;
                break;
            case H_T:
                hangul_cont = hs == H_V || hs == H_T || hs == H_LV || hs == H_LVT;
                break;
            case H_LV:
            case H_LVT:
                hangul_cont = hs == H_L;
                break;
            default:
                break;
            }
        }
        if (hangul_cont) {
            hs = hc;
            prev_picto = false;
            saw_zwj = false;
            ri_pending = false;
            cluster_base = true;
            continue;
        }
        if (r >= 0x1F3FB && r <= 0x1F3FF && cluster_base) {
            hs = H_NONE;
            ri_pending = false;
            continue;
        }
        if (saw_zwj && is_pictographic(r)) {
            prev_picto = true;
            saw_zwj = false;
            hs = H_NONE;
            ri_pending = false;
            cluster_base = true;
            continue;
        }
        if (r >= 0x1F1E6 && r <= 0x1F1FF) {
            hs = H_NONE;
            prev_picto = false;
            saw_zwj = false;
            cluster_base = true;
            if (ri_pending) {
                ri_pending = false;
                continue;
            }
            ri_pending = true;
            width += rw;
            continue;
        }

        width += rw;
        hs = hc;
        ri_pending = false;
        prev_picto = is_pictographic(r);
        saw_zwj = false;
        cluster_base = true;
    }
    return width;
}

int display_width(const char *s)
{
    int max_width = 0;
    const char *p = s;
    for (;;) {
        const char *nl = strchr(p, '\n');
        if (!nl) {
            int w = width_segment(p, strlen(p));
            if (w > max_width)
                max_width = w;
            break;
        }
        int w = width_segment(p, (size_t)(nl - p));
        if (w > max_width)
            max_width = w;
        p = nl + 1;
    }
    return max_width;
}

/* ------------------------------------------------------------ render */

enum style_id {
    ST_BOLD,
    ST_FAINT,
    ST_UDP_HEAD,
    ST_TCP_HEAD,
};

static const char *style_code(enum style_id id, color_profile_t profile)
{
    if (profile == PROFILE_ASCII)
        return nullptr;
    switch (id) {
    case ST_BOLD:
        return "1";
    case ST_FAINT:
        return "2";
    case ST_UDP_HEAD:
        switch (profile) {
        case PROFILE_TRUECOLOR:
            return "1;38;2;251;191;36";
        case PROFILE_ANSI256:
            return "1;38;5;214";
        case PROFILE_ANSI:
            return "1;93";
        default:
            return nullptr;
        }
    case ST_TCP_HEAD:
        switch (profile) {
        case PROFILE_TRUECOLOR:
            return "1;38;2;34;211;238";
        case PROFILE_ANSI256:
            return "1;38;5;45";
        case PROFILE_ANSI:
            return "1;96";
        default:
            return nullptr;
        }
    }
    return nullptr;
}

static void sb_append_styled(sb_t *b, enum style_id id, color_profile_t profile,
                             const char *s, size_t n)
{
    const char *code = style_code(id, profile);
    if (!code) {
        sb_append_n(b, s, n);
        return;
    }
    sb_append(b, "\x1B[");
    sb_append(b, code);
    sb_append_char(b, 'm');
    sb_append_n(b, s, n);
    sb_append(b, "\x1B[0m");
}

static void sb_append_styled_pad(sb_t *b, enum style_id id,
                                 color_profile_t profile, const char *s,
                                 int width, bool right)
{
    int n = width - display_width(s);
    const char *code = style_code(id, profile);
    if (!code) {
        if (n > 0 && right)
            sb_append_repeat(b, " ", n);
        sb_append(b, s);
        if (n > 0 && !right)
            sb_append_repeat(b, " ", n);
        return;
    }
    sb_append(b, "\x1B[");
    sb_append(b, code);
    sb_append_char(b, 'm');
    if (n > 0 && right)
        sb_append_repeat(b, " ", n);
    sb_append(b, s);
    if (n > 0 && !right)
        sb_append_repeat(b, " ", n);
    sb_append(b, "\x1B[0m");
}

static void sb_append_pad(sb_t *b, const char *s, int width, bool right)
{
    int n = width - display_width(s);
    if (n > 0 && right)
        sb_append_repeat(b, " ", n);
    sb_append(b, s);
    if (n > 0 && !right)
        sb_append_repeat(b, " ", n);
}

char *render_rows(const rows_t *rows, color_profile_t profile)
{
    if (!rows || rows->len == 0) {
        sb_t b;
        sb_init(&b);
        sb_append(&b, "  ");
        sb_append_styled(&b, ST_BOLD, profile, "ports", 5);
        sb_append(&b, "  ");
        sb_append_styled(&b, ST_FAINT, profile, "no open ports", 13);
        return sb_take(&b);
    }

    int port_w = 4;
    int addr_w = 7;
    int fam_w = 6;
    int scope_w = 5;
    size_t udp_count = 0;
    size_t tcp_count = 0;

    for (size_t i = 0; i < rows->len; i++) {
        const ports_row *row = &rows->items[i];
        char pbuf[16];
        int n = snprintf(pbuf, sizeof pbuf, "%u", (unsigned)row->port);
        if (n > port_w)
            port_w = n;
        int w = display_width(row->addr);
        if (w > addr_w)
            addr_w = w;
        w = display_width(family_name(row->fam));
        if (w > fam_w)
            fam_w = w;
        w = display_width(scope_name(row->scope));
        if (w > scope_w)
            scope_w = w;
        if (row->proto == PROTO_UDP)
            udp_count++;
        else
            tcp_count++;
    }

    sb_t out;
    sb_init(&out);
    sb_append(&out, "  ");
    sb_append_styled(&out, ST_BOLD, profile, "ports", 5);
    sb_append(&out, "  ");
    char countbuf[64];
    snprintf(countbuf, sizeof countbuf, "%zu open", rows->len);
    sb_append_styled(&out, ST_FAINT, profile, countbuf, strlen(countbuf));
    sb_append_char(&out, '\n');

    sb_t header;
    sb_init(&header);
    sb_append_pad(&header, "PORT", port_w, true);
    sb_append(&header, "  ");
    sb_append_pad(&header, "ADDRESS", addr_w, false);
    sb_append(&header, "  ");
    sb_append_pad(&header, "FAMILY", fam_w, false);
    sb_append(&header, "  ");
    sb_append_pad(&header, "SCOPE", scope_w, false);
    sb_append(&header, "  OWNER");

    for (int pass = 0; pass < 2; pass++) {
        proto_t proto = pass == 0 ? PROTO_UDP : PROTO_TCP;
        size_t count = pass == 0 ? udp_count : tcp_count;
        if (count == 0)
            continue;

        char **lines = xmalloc(count * sizeof *lines);
        size_t nlines = 0;
        int section_w = display_width(header.data);

        for (size_t i = 0; i < rows->len; i++) {
            const ports_row *row = &rows->items[i];
            if (row->proto != proto)
                continue;
            sb_t line;
            sb_init(&line);
            char pbuf[16];
            snprintf(pbuf, sizeof pbuf, "%u", (unsigned)row->port);
            sb_append_styled_pad(&line, ST_BOLD, profile, pbuf, port_w, true);
            sb_append(&line, "  ");
            sb_append_pad(&line, row->addr, addr_w, false);
            sb_append(&line, "  ");
            sb_append_styled_pad(&line, ST_FAINT, profile,
                                 family_name(row->fam), fam_w, false);
            sb_append(&line, "  ");
            sb_append_styled_pad(&line, ST_FAINT, profile,
                                 scope_name(row->scope), scope_w, false);
            sb_append(&line, "  ");
            if (row->owner)
                sb_append(&line, row->owner);
            int lw = display_width(line.data ? line.data : "");
            if (lw > section_w)
                section_w = lw;
            lines[nlines++] = sb_take(&line);
        }

        sb_append_char(&out, '\n');
        sb_append(&out, "  ");
        const char *name = proto == PROTO_UDP ? "UDP" : "TCP";
        sb_append_styled(&out, proto == PROTO_UDP ? ST_UDP_HEAD : ST_TCP_HEAD,
                         profile, name, strlen(name));
        sb_append(&out, "  ");
        char scount[32];
        snprintf(scount, sizeof scount, "%zu", count);
        sb_append_styled(&out, ST_FAINT, profile, scount, strlen(scount));
        sb_append_char(&out, '\n');

        sb_append(&out, "  ");
        const char *faint = style_code(ST_FAINT, profile);
        if (!faint) {
            sb_append_repeat(&out, "\xE2\x94\x80", section_w);
        } else {
            sb_append(&out, "\x1B[");
            sb_append(&out, faint);
            sb_append_char(&out, 'm');
            sb_append_repeat(&out, "\xE2\x94\x80", section_w);
            sb_append(&out, "\x1B[0m");
        }
        sb_append_char(&out, '\n');

        sb_append(&out, "  ");
        sb_append_styled(&out, ST_FAINT, profile, header.data, header.len);
        sb_append_char(&out, '\n');

        for (size_t i = 0; i < nlines; i++) {
            sb_append(&out, "  ");
            sb_append(&out, lines[i]);
            sb_append_char(&out, '\n');
            free(lines[i]);
        }
        free(lines);
    }

    sb_free(&header);
    while (out.len > 0 && out.data[out.len - 1] == '\n')
        out.len--;
    if (out.data)
        out.data[out.len] = '\0';
    return sb_take(&out);
}

/* --------------------------------------------------------- profile */

static bool env_nonempty(const char *name)
{
    const char *v = getenv(name);
    return v && v[0] != '\0';
}

static bool env_equals(const char *name, const char *value)
{
    const char *v = getenv(name);
    return v && strcmp(v, value) == 0;
}

static bool ci_color_forced(void)
{
    const char *v = getenv("CLICOLOR_FORCE");
    return v && v[0] != '\0' && strcmp(v, "0") != 0;
}

static bool ascii_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb - 'A' + 'a');
        if (ca != cb)
            return false;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool env_no_color(void)
{
    return env_nonempty("NO_COLOR") ||
           (env_equals("CLICOLOR", "0") && !ci_color_forced());
}

static color_profile_t raw_color_profile(void)
{
    bool tty = false;
    if (!env_nonempty("CI"))
        tty = isatty(STDOUT_FILENO) != 0;
    if (!tty)
        return PROFILE_ASCII;

    if (env_equals("GOOGLE_CLOUD_SHELL", "true"))
        return PROFILE_TRUECOLOR;

    const char *term = getenv("TERM");
    if (!term)
        term = "";
    const char *colorterm = getenv("COLORTERM");
    if (!colorterm)
        colorterm = "";

    if (ascii_ieq(colorterm, "24bit") || ascii_ieq(colorterm, "truecolor")) {
        if (strncmp(term, "screen", 6) == 0 && !env_equals("TERM_PROGRAM", "tmux"))
            return PROFILE_ANSI256;
        return PROFILE_TRUECOLOR;
    }
    if (ascii_ieq(colorterm, "yes") || ascii_ieq(colorterm, "true"))
        return PROFILE_ANSI256;

    if (strcmp(term, "alacritty") == 0 || strcmp(term, "contour") == 0 ||
        strcmp(term, "rio") == 0 || strcmp(term, "wezterm") == 0 ||
        strcmp(term, "xterm-ghostty") == 0 || strcmp(term, "xterm-kitty") == 0)
        return PROFILE_TRUECOLOR;
    if (strcmp(term, "linux") == 0 || strcmp(term, "xterm") == 0)
        return PROFILE_ANSI;
    if (strstr(term, "256color"))
        return PROFILE_ANSI256;
    if (strstr(term, "color"))
        return PROFILE_ANSI;
    if (strstr(term, "ansi"))
        return PROFILE_ANSI;
    return PROFILE_ASCII;
}

color_profile_t detect_color_profile(void)
{
    if (env_no_color())
        return PROFILE_ASCII;
    color_profile_t p = raw_color_profile();
    if (ci_color_forced() && p == PROFILE_ASCII)
        return PROFILE_ANSI;
    return p;
}

/* ---------------------------------------------------------- CLI */

static const char usage[] =
    "Usage: ports [options]\n"
    "\n"
    "List every open UDP and TCP port on this machine, UDP first.\n"
    "\n"
    "Options:\n"
    "  -h, --help     print this help and exit\n"
    "  -V, --version  print the version and exit\n"
    "\n"
    "Exit status: 0 on success, 1 on failure, 2 on usage error.\n";

static bool parse_bool_value(const char *s, size_t n, bool *out)
{
    static const char *const trues[] = {"1", "t", "T", "TRUE", "true", "True"};
    static const char *const falses[] = {"0", "f", "F", "FALSE", "false", "False"};
    for (size_t i = 0; i < sizeof trues / sizeof trues[0]; i++) {
        if (strlen(trues[i]) == n && memcmp(trues[i], s, n) == 0) {
            *out = true;
            return true;
        }
    }
    for (size_t i = 0; i < sizeof falses / sizeof falses[0]; i++) {
        if (strlen(falses[i]) == n && memcmp(falses[i], s, n) == 0) {
            *out = false;
            return true;
        }
    }
    return false;
}

static bool is_nonprintable_nonascii(uint32_t r)
{
    if (r <= 0xFF)
        return r < 0x20 || (r >= 0x7F && r <= 0x9F) || r == 0xA0 ||
               r == 0xAD;
    if (r == 0x1680 || (r >= 0x2000 && r <= 0x200F) ||
        (r >= 0x2028 && r <= 0x202F) || (r >= 0x205F && r <= 0x2064) ||
        (r >= 0x2066 && r <= 0x206F) || r == 0x3000 || r == 0xFEFF ||
        (r >= 0xFFF9 && r <= 0xFFFB))
        return true;
    return false;
}

/* strconv.Quote for the strings Go's %q would produce. */
static char *go_quote(const char *s, size_t n)
{
    sb_t b;
    sb_init(&b);
    sb_append_char(&b, '"');
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            switch (c) {
            case '"':
                sb_append(&b, "\\\"");
                break;
            case '\\':
                sb_append(&b, "\\\\");
                break;
            case '\a':
                sb_append(&b, "\\a");
                break;
            case '\b':
                sb_append(&b, "\\b");
                break;
            case '\f':
                sb_append(&b, "\\f");
                break;
            case '\n':
                sb_append(&b, "\\n");
                break;
            case '\r':
                sb_append(&b, "\\r");
                break;
            case '\t':
                sb_append(&b, "\\t");
                break;
            case '\v':
                sb_append(&b, "\\v");
                break;
            default:
                if (c < 0x20 || c == 0x7F)
                    sb_appendf(&b, "\\x%02x", (unsigned)c);
                else
                    sb_append_char(&b, (char)c);
            }
            i++;
            continue;
        }
        uint32_t r;
        size_t sz = utf8_decode((const unsigned char *)s + i, n - i, &r);
        if (sz == 1 && r == 0xFFFD) {
            sb_appendf(&b, "\\x%02x", (unsigned)c);
            i++;
            continue;
        }
        if (is_nonprintable_nonascii(r)) {
            if (r <= 0xFFFF)
                sb_appendf(&b, "\\u%04x", r);
            else
                sb_appendf(&b, "\\U%08x", r);
        } else {
            sb_append_n(&b, s + i, sz);
        }
        i += sz;
    }
    sb_append_char(&b, '"');
    return sb_take(&b);
}

int ports_run(int argc, char **argv, FILE *out, FILE *err)
{
    bool want_help = false;
    bool want_version = false;
    int i = 1;
    char *parse_error = nullptr;

    for (; i < argc;) {
        const char *s = argv[i];
        size_t slen = strlen(s);
        if (slen < 2 || s[0] != '-')
            break;
        int num_minuses = 1;
        if (s[1] == '-') {
            num_minuses = 2;
            if (slen == 2) {
                i++;
                break;
            }
        }
        const char *name = s + num_minuses;
        size_t namelen = slen - (size_t)num_minuses;
        if (namelen == 0 || name[0] == '-' || name[0] == '=') {
            parse_error = xfmt("bad flag syntax: %s", s);
            break;
        }
        i++;
        bool has_value = false;
        const char *value = nullptr;
        size_t vlen = 0;
        for (size_t k = 1; k < namelen; k++) {
            if (name[k] == '=') {
                value = name + k + 1;
                vlen = namelen - k - 1;
                namelen = k;
                has_value = true;
                break;
            }
        }
        bool *target = nullptr;
        if (namelen == 1 && name[0] == 'h')
            target = &want_help;
        else if (namelen == 1 && name[0] == 'V')
            target = &want_version;
        else if (namelen == 4 && memcmp(name, "help", 4) == 0)
            target = &want_help;
        else if (namelen == 7 && memcmp(name, "version", 7) == 0)
            target = &want_version;

        if (!target) {
            parse_error =
                xfmt("flag provided but not defined: -%.*s", (int)namelen, name);
            break;
        }
        bool value_bool = true;
        if (has_value) {
            if (!parse_bool_value(value, vlen, &value_bool)) {
                char *q = go_quote(value, vlen);
                parse_error =
                    xfmt("invalid boolean value %s for -%.*s: parse error", q,
                         (int)namelen, name);
                free(q);
                break;
            }
        }
        *target = value_bool;
    }

    if (parse_error) {
        fprintf(err, "ports: %s\n\n%s", parse_error, usage);
        free(parse_error);
        return 2;
    }
    if (i < argc) {
        char *q = go_quote(argv[i], strlen(argv[i]));
        fprintf(err, "ports: unexpected argument %s\n\n%s", q, usage);
        free(q);
        return 2;
    }
    if (want_help) {
        fputs(usage, out);
        fflush(out);
        return 0;
    }
    if (want_version) {
        fprintf(out, "ports %s\n", PORTS_VERSION);
        fflush(out);
        return 0;
    }

    rows_t rows;
    strlist_t skipped;
    char errbuf[512];
    if (!read_tables(ports_kernel_tables, 4, &rows, &skipped, errbuf,
                     sizeof errbuf)) {
        fprintf(err, "ports: %s\n", errbuf);
        return 1;
    }
    for (size_t k = 0; k < skipped.len; k++)
        fprintf(err, "ports: warning: skipped %s\n", skipped.items[k]);

    char *output = render_rows(&rows, detect_color_profile());
    size_t olen = strlen(output);
    bool werr = false;
    int werrno = 0;
    errno = 0;
    if (fwrite(output, 1, olen, out) != olen ||
        fwrite("\n", 1, 1, out) != 1 || fflush(out) != 0) {
        werr = true;
        werrno = errno;
    }
    if (werr) {
        if (werrno == 0)
            werrno = EIO;
        fprintf(err, "ports: write /dev/stdout: %s\n", go_strerror(werrno));
    }
    free(output);
    rows_free(&rows);
    strlist_free(&skipped);
    return werr ? 1 : 0;
}
