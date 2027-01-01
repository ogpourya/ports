#define _POSIX_C_SOURCE 200809L

#include "../ports.h"
#include "render_expected.h"

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                      \
        }                                                                    \
    } while (0)

static void check_str(const char *actual, const char *expected, int line)
{
    if (!actual)
        actual = "(null)";
    if (!expected)
        expected = "(null)";
    if (strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL line %d:\n  actual:   %s\n  expected: %s\n",
                line, actual, expected);
        failures++;
    }
}

#define CHECK_STR(actual, expected) check_str((actual), (expected), __LINE__)

static char *dupstr(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (!p) {
        fprintf(stderr, "test oom\n");
        exit(1);
    }
    memcpy(p, s, n);
    return p;
}

static ports_row *add_row(rows_t *rows, proto_t proto, uint16_t port,
                          const char *addr, fam_t fam, scope_t scope,
                          const char *owner)
{
    ports_row *row = rows_append(rows);
    row->proto = proto;
    row->port = port;
    row->fam = fam;
    row->scope = scope;
    snprintf(row->addr, sizeof row->addr, "%s", addr);
    row->uid = dupstr("1000");
    row->inode = dupstr("1");
    row->owner = dupstr(owner ? owner : "");
    return row;
}

static void write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        exit(1);
    }
    fwrite(text, 1, strlen(text), f);
    fclose(f);
}

static void test_split_addr(void)
{
    struct {
        const char *in;
        const char *addr;
        fam_t fam;
        int port;
        bool ok;
    } cases[] = {
        {"0100007F:0035", "127.0.0.1", FAM_IPV4, 53, true},
        {"00000000:0016", "0.0.0.0", FAM_IPV4, 22, true},
        {"00000000000000000000000001000000:0050", "::1", FAM_IPV6, 80, true},
        {"00000000000000000000000000000000:1F90", "::", FAM_IPV6, 8080, true},
        {"0000000000000000FFFF00000100007F:0016", "127.0.0.1", FAM_IPV4, 22, true},
        {"0000000000000000000000000100007F:0016", "::7f00:1", FAM_IPV6, 22, true},
        {"B80D0120000000000000000001000000:0050", "2001:db8::1", FAM_IPV6, 80, true},
        {"B80D0120000000000000010001000000:0050", "2001:db8::1:0:0:1", FAM_IPV6, 80, true},
        {"B80D0120010000000100010001000100:0050", "2001:db8:0:1:1:1:1:1", FAM_IPV6, 80, true},
        {"00000120010000000000000001000000:0050", "2001:0:0:1::1", FAM_IPV6, 80, true},
        {"00000000000000000000000000000000:0000", "::", FAM_IPV6, 0, true},
        {"B80D0120000000000000000000000000:0050", "2001:db8::", FAM_IPV6, 80, true},
        {"000080FE000000000000000001000000:0050", "fe80::1", FAM_IPV6, 80, true},
        {"000002FF000000000000000001000000:0050", "ff02::1", FAM_IPV6, 80, true},
        {"02000100040003000600050008000700:0050", "1:2:3:4:5:6:7:8", FAM_IPV6, 80, true},
        {"02000100040003000600050000000700:0050", "1:2:3:4:5:6:7:0", FAM_IPV6, 80, true},
        {"000000FD000000000000000034120000:0050", "fd00::1234", FAM_IPV6, 80, true},
        {"0100007F:0000000000000035", "127.0.0.1", FAM_IPV4, 53, true},
        {"FFFFFFFF:FFFF", "255.255.255.255", FAM_IPV4, 65535, true},
        {"0100007F:0000", "127.0.0.1", FAM_IPV4, 0, true},
        {"0100007F:10000", nullptr, FAM_IPV4, 0, false},
        {"0100007F:-1", nullptr, FAM_IPV4, 0, false},
        {"0100007F:", nullptr, FAM_IPV4, 0, false},
        {":0050", nullptr, FAM_IPV4, 0, false},
        {"0100007F:0035:99", nullptr, FAM_IPV4, 0, false},
        {"1234:0050", nullptr, FAM_IPV4, 0, false},
        {"0100007G:0050", nullptr, FAM_IPV4, 0, false},
        {"0100007F:00g5", nullptr, FAM_IPV4, 0, false},
        {"0100007F:0x50", nullptr, FAM_IPV4, 0, false},
        {"not-an-address", nullptr, FAM_IPV4, 0, false},
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ip_info info;
        bool ok = split_addr(cases[i].in, &info);
        if (ok != cases[i].ok) {
            fprintf(stderr, "split_addr(%s) ok=%d want %d\n", cases[i].in, ok,
                    cases[i].ok);
            failures++;
            continue;
        }
        if (!ok)
            continue;
        if (info.port != cases[i].port || info.fam != cases[i].fam ||
            strcmp(info.text, cases[i].addr) != 0) {
            fprintf(stderr, "split_addr(%s) = %s port %u fam %d; want %s %d %d\n",
                    cases[i].in, info.text, info.port, info.fam, cases[i].addr,
                    cases[i].port, cases[i].fam);
            failures++;
        }
    }

    ip_info info;
    CHECK(!split_addr_n("0100007F:0035xyz", 16, &info));
    CHECK(split_addr_n("0100007F:0035", 13, &info));
}

static void test_scope_of(void)
{
    struct {
        const char *enc;
        const char *want;
    } cases[] = {
        {"00000000:0000", "all interfaces"},
        {"00000000000000000000000000000000:0000", "all interfaces"},
        {"0100007F:0000", "localhost"},
        {"00000000000000000000000001000000:0000", "localhost"},
        {"0000000000000000FFFF00000100007F:0000", "localhost"},
        {"000080FE000000000000000001000000:0000", "link-local"},
        {"FB0000E0:0000", "multicast"},
        {"000002FF000000000000000001000000:0000", "multicast"},
        {"0501A8C0:0000", ""},
        {"0201FEA9:0000", "link-local"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        ip_info info;
        CHECK(split_addr(cases[i].enc, &info));
        const char *got = scope_name(scope_of(&info));
        if (strcmp(got, cases[i].want) != 0) {
            fprintf(stderr, "scope(%s) = \"%s\"; want \"%s\"\n", cases[i].enc,
                    got, cases[i].want);
            failures++;
        }
    }
}

static void test_display_width(void)
{
    struct {
        const char *s;
        int width;
    } cases[] = {
        {"", 0},
        {"ports", 5},
        {"中文", 4},
        {"caf\xC3\xA9", 4},
        {"e\xCC\x81", 1},
        {"👨‍👩‍👧‍👦", 2},
        {"👍", 2},
        {"👍🏽", 2},
        {"a\xE2\x80\x8B" "b", 2},
        {"x\ty", 2},
        {"\x1B[31mred\x1B[0m", 3},
        {"\x1B[2m•\x1B[0m", 1},
        {"•", 1},
        {"└─", 2},
        {"❤️", 2},
        {"🇺🇸", 2},
        {"🇺🇸🇫🇷", 4},
        {"a\xE2\x80\x8D" "b", 2},
        {"Ａ", 2},
        {"ｱ", 1},
        {"가", 2},
        {"a\xFF" "b", 2},
        {"\xFF", 0},
        {"\xC3", 1},
        {"line1\nlonger-line", 11},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int w = display_width(cases[i].s);
        if (w != cases[i].width) {
            fprintf(stderr, "display_width case %zu = %d; want %d\n", i, w,
                    cases[i].width);
            failures++;
        }
    }
}

static const char sampleTable[] =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111\n"
    "   1: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 222\n"
    "   2: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 333\n";

static const char sampleTable2[] =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111\n"
    "   1: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 222\n"
    "   2: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 333\n"
    "   3: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 444\n"
    "   4: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 555\n"
    "   5: 0000000000000000FFFF00000100007F:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 666\n"
    "   6: 0000000000000000FFFF00000100007F:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 777\n"
    "   7: 0100007F:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 888\n"
    "   8: bad:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 999\n"
    "   9: 0000000000000000000000000100007F:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  0        0 889\n";

static const char udpTable[] =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 111\n"
    "   1: 0100007F:0036 0100007F:0035 07 00000000:00000000 00:00000000 00000000  1000        0 222\n"
    "   2: 0100007F:0037 00000000:0001 07 00000000:00000000 00:00000000 00000000  1000        0 333\n";

static void test_read_sockets(const char *dir)
{
    char path[512];
    snprintf(path, sizeof path, "%s/table", dir);
    write_text(path, sampleTable);

    rows_t tcp;
    rows_init(&tcp);
    char err[512] = "";
    CHECK(read_sockets(PROTO_TCP, path, &tcp, err, sizeof err) == 0);
    CHECK(tcp.len == 1);
    if (tcp.len == 1) {
        ports_row *r = &tcp.items[0];
        CHECK(r->proto == PROTO_TCP);
        CHECK(r->port == 53);
        CHECK_STR(r->addr, "127.0.0.1");
        CHECK(r->fam == FAM_IPV4);
        CHECK(r->scope == SCOPE_LOCALHOST);
        CHECK_STR(r->uid, "1000");
        CHECK_STR(r->inode, "111");
        CHECK(r->owner == nullptr);
    }
    rows_free(&tcp);

    rows_t udp;
    rows_init(&udp);
    CHECK(read_sockets(PROTO_UDP, path, &udp, err, sizeof err) == 0);
    CHECK(udp.len == 2);
    if (udp.len == 2) {
        CHECK(udp.items[0].port == 53);
        CHECK_STR(udp.items[0].addr, "127.0.0.1");
        CHECK(udp.items[1].port == 53);
        CHECK_STR(udp.items[1].addr, "0.0.0.0");
    }
    rows_free(&udp);

    snprintf(path, sizeof path, "%s/table2", dir);
    write_text(path, sampleTable2);
    rows_t tcp2;
    rows_init(&tcp2);
    CHECK(read_sockets(PROTO_TCP, path, &tcp2, err, sizeof err) == 0);
    CHECK(tcp2.len == 6);
    if (tcp2.len == 6) {
        CHECK_STR(tcp2.items[0].addr, "127.0.0.1");
        CHECK(tcp2.items[0].port == 53);
        CHECK_STR(tcp2.items[1].addr, "::1");
        CHECK(tcp2.items[1].port == 80);
        CHECK(tcp2.items[1].fam == FAM_IPV6);
        CHECK(tcp2.items[1].scope == SCOPE_LOCALHOST);
        CHECK_STR(tcp2.items[2].addr, "::");
        CHECK(tcp2.items[2].port == 8080);
        CHECK(tcp2.items[2].scope == SCOPE_ALL);
        CHECK_STR(tcp2.items[3].addr, "127.0.0.1");
        CHECK(tcp2.items[3].port == 22);
        CHECK(tcp2.items[3].fam == FAM_IPV4);
        CHECK_STR(tcp2.items[3].inode, "666");
        CHECK_STR(tcp2.items[4].inode, "777");
        CHECK_STR(tcp2.items[5].addr, "::7f00:1");
        CHECK(tcp2.items[5].fam == FAM_IPV6);
        CHECK(tcp2.items[5].scope == SCOPE_NONE);
    }
    rows_free(&tcp2);

    snprintf(path, sizeof path, "%s/udp", dir);
    write_text(path, udpTable);
    rows_t udp2;
    rows_init(&udp2);
    CHECK(read_sockets(PROTO_UDP, path, &udp2, err, sizeof err) == 0);
    CHECK(udp2.len == 1);
    if (udp2.len == 1)
        CHECK(udp2.items[0].port == 53);
    rows_free(&udp2);

    snprintf(path, sizeof path, "%s/absent", dir);
    rows_t none;
    rows_init(&none);
    CHECK(read_sockets(PROTO_TCP, path, &none, err, sizeof err) != 0);
    CHECK(strstr(err, "open ") != nullptr);
    CHECK(strstr(err, path) != nullptr);
    CHECK(strstr(err, "no such file or directory") != nullptr);
    CHECK(none.len == 0);
    rows_free(&none);

    rows_t dir_rows;
    rows_init(&dir_rows);
    CHECK(read_sockets(PROTO_TCP, dir, &dir_rows, err, sizeof err) != 0);
    CHECK(strstr(err, "read ") != nullptr);
    CHECK(strstr(err, "is a directory") != nullptr);
    rows_free(&dir_rows);

    /* A line of 65536 bytes trips bufio.Scanner's token limit. */
    snprintf(path, sizeof path, "%s/toolong", dir);
    {
        FILE *f = fopen(path, "wb");
        CHECK(f != nullptr);
        if (f) {
            fputs("header\n", f);
            for (int i = 0; i < 65536; i++)
                fputc('a', f);
            fputc('\n', f);
            fclose(f);
        }
    }
    rows_t long_rows;
    rows_init(&long_rows);
    CHECK(read_sockets(PROTO_TCP, path, &long_rows, err, sizeof err) != 0);
    CHECK_STR(err, "bufio.Scanner: token too long");
    rows_free(&long_rows);

    /* 65535 bytes is the largest token the scanner accepts. */
    snprintf(path, sizeof path, "%s/maxline", dir);
    {
        FILE *f = fopen(path, "wb");
        CHECK(f != nullptr);
        if (f) {
            fputs("header\n", f);
            for (int i = 0; i < 65535; i++)
                fputc('a', f);
            fputc('\n', f);
            fclose(f);
        }
    }
    rows_t max_rows;
    rows_init(&max_rows);
    CHECK(read_sockets(PROTO_TCP, path, &max_rows, err, sizeof err) == 0);
    CHECK(max_rows.len == 0);
    rows_free(&max_rows);
}

static void test_read_tables(const char *dir)
{
    char good[512];
    char missing[512];
    char absent_only[512];
    char sorted[512];
    snprintf(good, sizeof good, "%s/tcp", dir);
    snprintf(missing, sizeof missing, "%s/absent", dir);
    snprintf(absent_only, sizeof absent_only, "%s/absent-only", dir);
    write_text(good, sampleTable);

    char err[512];
    rows_t rows;
    strlist_t skipped;
    table_source only_missing[] = {{PROTO_TCP, absent_only}};
    CHECK(!read_tables(only_missing, 1, &rows, &skipped, err, sizeof err));
    CHECK(strstr(err, "cannot read any socket table: open ") != nullptr);
    CHECK(strstr(err, absent_only) != nullptr);
    CHECK(rows.len == 0);
    CHECK(skipped.len == 0);
    rows_free(&rows);
    strlist_free(&skipped);

    table_source mixed[] = {{PROTO_TCP, good}, {PROTO_TCP, missing}};
    CHECK(read_tables(mixed, 2, &rows, &skipped, err, sizeof err));
    CHECK(rows.len == 1);
    if (rows.len == 1) {
        CHECK(rows.items[0].port == 53);
        CHECK_STR(rows.items[0].addr, "127.0.0.1");
        CHECK(rows.items[0].owner != nullptr);
        CHECK(rows.items[0].owner && rows.items[0].owner[0] != '\0');
    }
    CHECK(skipped.len == 1);
    if (skipped.len == 1) {
        CHECK(strstr(skipped.items[0], missing) != nullptr);
        CHECK(strstr(skipped.items[0], "open ") != nullptr);
    }
    rows_free(&rows);
    strlist_free(&skipped);

    table_source twice[] = {{PROTO_TCP, good}, {PROTO_TCP, good}};
    CHECK(read_tables(twice, 2, &rows, &skipped, err, sizeof err));
    CHECK(rows.len == 1);
    CHECK(skipped.len == 0);
    rows_free(&rows);
    strlist_free(&skipped);

    snprintf(sorted, sizeof sorted, "%s/sorted", dir);
    write_text(sorted,
               "header\n"
               "0: 0100007F:14E9 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 10\n"
               "1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 11\n"
               "2: 00000000:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12\n"
               "3: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 13\n");
    table_source one_sorted[] = {{PROTO_TCP, sorted}};
    CHECK(read_tables(one_sorted, 1, &rows, &skipped, err, sizeof err));
    CHECK(rows.len == 4);
    if (rows.len == 4) {
        CHECK(rows.items[0].port == 22);
        CHECK(rows.items[1].port == 53);
        CHECK_STR(rows.items[1].addr, "0.0.0.0");
        CHECK(rows.items[2].port == 53);
        CHECK_STR(rows.items[2].addr, "127.0.0.1");
        CHECK(rows.items[3].port == 5353);
    }
    rows_free(&rows);
    strlist_free(&skipped);
}

static void test_user_lookup(void)
{
    const char *passwd =
        "root:x:0:0:root:/root:/bin/bash\n"
        "# comment\n"
        "  alice:x:1000:1000:Alice:/home/alice:/bin/sh\n"
        "bad:x:abc:0:::\n"
        "plus:x:+1:0:::\n"
        "nogid:x:42:zz:::\n"
        "-neg:x:43:43:::\n"
        "  \n"
        "bob:x:42:42::/:/bin/sh\n";
    size_t len = strlen(passwd);
    char *u = ports_lookup_user_from_passwd(passwd, len, "0");
    CHECK_STR(u, "root");
    free(u);
    u = ports_lookup_user_from_passwd(passwd, len, "1000");
    CHECK_STR(u, "alice");
    free(u);
    u = ports_lookup_user_from_passwd(passwd, len, "42");
    CHECK_STR(u, "bob");
    free(u);
    CHECK(ports_lookup_user_from_passwd(passwd, len, "999") == nullptr);
    CHECK(ports_lookup_user_from_passwd(passwd, len, "abc") == nullptr);
    CHECK(ports_lookup_user_from_passwd(passwd, len, "+0") == nullptr);
    CHECK(ports_lookup_user_from_passwd(passwd, len, "43") == nullptr);

    u = lookup_user_name("not-a-uid");
    CHECK_STR(u, "uid not-a-uid");
    free(u);
}

static void build_render_rows(rows_t *rows)
{
    rows_init(rows);
    add_row(rows, PROTO_UDP, 5353, "0.0.0.0", FAM_IPV4, SCOPE_ALL, "avahi");
    add_row(rows, PROTO_UDP, 53, "127.0.0.53", FAM_IPV4, SCOPE_LOCALHOST,
            "systemd-resolve");
    add_row(rows, PROTO_TCP, 22, "::", FAM_IPV6, SCOPE_ALL, "sshd");
}

static void test_render(void)
{
    rows_t rows;
    build_render_rows(&rows);
    char *out = render_rows(&rows, PROFILE_ASCII);
    CHECK_STR(out, expected_p3);
    free(out);
    out = render_rows(&rows, PROFILE_ANSI);
    CHECK_STR(out, expected_p2);
    free(out);
    out = render_rows(&rows, PROFILE_ANSI256);
    CHECK_STR(out, expected_p1);
    free(out);
    out = render_rows(&rows, PROFILE_TRUECOLOR);
    CHECK_STR(out, expected_p0);
    free(out);
    rows_free(&rows);

    rows_t empty;
    rows_init(&empty);
    out = render_rows(&empty, PROFILE_ASCII);
    CHECK_STR(out, expected_empty);
    free(out);
    out = render_rows(nullptr, PROFILE_TRUECOLOR);
    CHECK_STR(out,
              "  \x1B[1mports\x1B[0m  \x1B[2mno open ports\x1B[0m");
    free(out);
    rows_free(&empty);

    rows_t unicode;
    rows_init(&unicode);
    add_row(&unicode, PROTO_TCP, 80, "::1", FAM_IPV6, SCOPE_LOCALHOST,
            "caf\xC3\xA9" "中");
    out = render_rows(&unicode, PROFILE_ASCII);
    CHECK_STR(out, expected_unicode);
    free(out);
    rows_free(&unicode);

    rows_t edge;
    rows_init(&edge);
    add_row(&edge, PROTO_TCP, 1, "fe80::1", FAM_IPV6, SCOPE_LINK_LOCAL, "");
    add_row(&edge, PROTO_UDP, 65535, "224.0.0.251", FAM_IPV4, SCOPE_MULTICAST,
            "x");
    out = render_rows(&edge, PROFILE_ASCII);
    CHECK_STR(out, expected_edge);
    free(out);
    rows_free(&edge);

    /* Rule width spans the widest line of each section. */
    build_render_rows(&rows);
    out = render_rows(&rows, PROFILE_ASCII);
    char *copy = dupstr(out);
    bool in_section = false;
    int widest = 0;
    int rule_width = 0;
    for (char *line = copy; line && *line;) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        if (strstr(line, "\xE2\x94\x80")) {
            in_section = true;
            widest = 0;
            rule_width = display_width(line);
        } else if (in_section) {
            if (*line == '\0') {
                in_section = false;
                CHECK(rule_width == widest);
            } else {
                int w = display_width(line);
                if (w > widest)
                    widest = w;
            }
        }
        if (!nl)
            break;
        line = nl + 1;
    }
    if (in_section)
        CHECK(rule_width == widest);
    free(copy);
    free(out);
    rows_free(&rows);
}

typedef struct {
    int code;
    char *out;
    char *err;
} run_result;

static run_result run_args(size_t nargs, const char *const *args)
{
    char **argv = malloc((nargs + 1) * sizeof *argv);
    if (!argv) {
        fprintf(stderr, "oom\n");
        exit(1);
    }
    argv[0] = dupstr("ports");
    for (size_t i = 0; i < nargs; i++)
        argv[i + 1] = dupstr(args[i]);
    char *obuf = nullptr;
    char *ebuf = nullptr;
    size_t olen = 0;
    size_t elen = 0;
    FILE *of = open_memstream(&obuf, &olen);
    FILE *ef = open_memstream(&ebuf, &elen);
    CHECK(of != nullptr && ef != nullptr);
    int code = ports_run((int)nargs + 1, argv, of, ef);
    fflush(of);
    fflush(ef);
    fclose(of);
    fclose(ef);
    for (size_t i = 0; i < nargs + 1; i++)
        free(argv[i]);
    free(argv);
    run_result res = {code, obuf, ebuf};
    return res;
}

static void free_result(run_result *r)
{
    free(r->out);
    free(r->err);
}

static const char usage_text[] =
    "Usage: ports [options]\n"
    "\n"
    "List every open UDP and TCP port on this machine, UDP first.\n"
    "\n"
    "Options:\n"
    "  -h, --help     print this help and exit\n"
    "  -V, --version  print the version and exit\n"
    "\n"
    "Exit status: 0 on success, 1 on failure, 2 on usage error.\n";

static void check_help(const char **args, size_t nargs)
{
    run_result r = run_args(nargs, args);
    CHECK(r.code == 0);
    CHECK_STR(r.out, usage_text);
    CHECK_STR(r.err, "");
    free_result(&r);
}

static void test_run_flags(void)
{
    const char *h[] = {"-h"};
    check_help(h, 1);
    const char *help[] = {"--help"};
    check_help(help, 1);
    const char *h2[] = {"-help"};
    check_help(h2, 1);
    const char *ht[] = {"-h=TRUE"};
    check_help(ht, 1);
    const char *h1[] = {"--help=1"};
    check_help(h1, 1);
    const char *hv[] = {"-h", "-V"};
    check_help(hv, 2);
    const char *vh[] = {"-V", "-h"};
    check_help(vh, 2);
    const char *vfh[] = {"-V=false", "-h"};
    check_help(vfh, 2);

    struct {
        const char *args[2];
        size_t n;
    } versions[] = {
        {{"-V", nullptr}, 1},
        {{"--version", nullptr}, 1},
        {{"-V=t", nullptr}, 1},
        {{"-h=0", "-V=1"}, 2},
    };
    for (size_t i = 0; i < sizeof versions / sizeof versions[0]; i++) {
        run_result r = run_args(versions[i].n, versions[i].args);
        CHECK(r.code == 0);
        CHECK_STR(r.out, "ports 1.0.0\n");
        CHECK_STR(r.err, "");
        free_result(&r);
    }

    struct {
        const char *args[2];
        size_t n;
        const char *err;
    } errors[] = {
        {{"extra"}, 1, "ports: unexpected argument \"extra\"\n\n"},
        {{"a\"b"}, 1, "ports: unexpected argument \"a\\\"b\"\n\n"},
        {{"-"}, 1, "ports: unexpected argument \"-\"\n\n"},
        {{"--", "extra"}, 2, "ports: unexpected argument \"extra\"\n\n"},
        {{"-h", "extra"}, 2, "ports: unexpected argument \"extra\"\n\n"},
        {{"a", "b"}, 2, "ports: unexpected argument \"a\"\n\n"},
        {{"--bogus"}, 1, "ports: flag provided but not defined: -bogus\n\n"},
        {{"-bogus=1"}, 1, "ports: flag provided but not defined: -bogus\n\n"},
        {{"---help"}, 1, "ports: bad flag syntax: ---help\n\n"},
        {{"-=x"}, 1, "ports: bad flag syntax: -=x\n\n"},
        {{"-h=xyz"}, 1,
         "ports: invalid boolean value \"xyz\" for -h: parse error\n\n"},
        {{"-V="}, 1,
         "ports: invalid boolean value \"\" for -V: parse error\n\n"},
        {{"-h=yes"}, 1,
         "ports: invalid boolean value \"yes\" for -h: parse error\n\n"},
    };
    for (size_t i = 0; i < sizeof errors / sizeof errors[0]; i++) {
        run_result r = run_args(errors[i].n, errors[i].args);
        char *want = malloc(strlen(errors[i].err) + strlen(usage_text) + 1);
        sprintf(want, "%s%s", errors[i].err, usage_text);
        if (r.code != 2) {
            fprintf(stderr, "error case %zu code=%d want 2\n", i, r.code);
            failures++;
        }
        if (strcmp(r.err, want) != 0) {
            fprintf(stderr, "error case %zu stderr:\n  actual:   %s\n  expected: %s\n",
                    i, r.err, want);
            failures++;
        }
        if (strcmp(r.out, "") != 0) {
            fprintf(stderr, "error case %zu wrote stdout: %s\n", i, r.out);
            failures++;
        }
        free(want);
        free_result(&r);
    }

    /* A newline inside an argument is escaped by Go's %q. */
    const char *nl[] = {"a\nb"};
    run_result r = run_args(1, nl);
    CHECK(r.code == 2);
    CHECK(strstr(r.err, "ports: unexpected argument \"a\\nb\"\n\n") != nullptr);
    free_result(&r);

    /* Running with no arguments against the live /proc tables. */
    if (access("/proc/net/tcp", R_OK) == 0) {
        run_result live = run_args(0, nullptr);
        CHECK(live.code == 0);
        CHECK(strstr(live.out, "  ports") != nullptr);
        CHECK(live.err[0] == '\0' || strstr(live.err, "ports: warning: skipped") != nullptr);
        free_result(&live);
    }

    FILE *full = fopen("/dev/full", "w");
    if (full) {
        char **argv = malloc(sizeof *argv);
        argv[0] = dupstr("ports");
        char *ebuf = nullptr;
        size_t elen = 0;
        FILE *ef = open_memstream(&ebuf, &elen);
        int code = ports_run(1, argv, full, ef);
        fflush(ef);
        fclose(ef);
        CHECK(code == 1);
        CHECK(strstr(ebuf, "ports: write /dev/stdout:") != nullptr);
        free(ebuf);
        free(argv[0]);
        free(argv);
        fclose(full);
    }
}

int main(void)
{
    char tmpl[] = "/tmp/opencode/ports-test-XXXXXX";
    char *dir = mkdtemp(tmpl);
    if (!dir) {
        char fallback[] = "/tmp/ports-test-XXXXXX";
        dir = mkdtemp(fallback);
        if (!dir) {
            fprintf(stderr, "cannot create temp dir\n");
            return 1;
        }
    }

    test_split_addr();
    test_scope_of();
    test_display_width();
    test_read_sockets(dir);
    test_read_tables(dir);
    test_user_lookup();
    test_render();
    test_run_flags();

    const char *names[] = {"table", "table2", "udp", "toolong", "maxline",
                           "tcp",  "sorted", "absent"};
    char path[600];
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, names[i]);
        unlink(path);
    }
    rmdir(dir);

    if (failures == 0) {
        puts("all tests passed");
        return 0;
    }
    fprintf(stderr, "%d test(s) failed\n", failures);
    return 1;
}
