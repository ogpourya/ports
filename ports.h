#ifndef PORTS_H
#define PORTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef PORTS_VERSION
#define PORTS_VERSION "1.0.0"
#endif

typedef enum { PROTO_UDP = 0, PROTO_TCP = 1 } proto_t;
typedef enum { FAM_IPV4 = 4, FAM_IPV6 = 6 } fam_t;
typedef enum {
    SCOPE_NONE = 0,
    SCOPE_ALL,
    SCOPE_LOCALHOST,
    SCOPE_LINK_LOCAL,
    SCOPE_MULTICAST
} scope_t;

typedef enum {
    PROFILE_TRUECOLOR = 0,
    PROFILE_ANSI256 = 1,
    PROFILE_ANSI = 2,
    PROFILE_ASCII = 3
} color_profile_t;

#define PORTS_ADDR_MAX 46

typedef struct {
    char text[PORTS_ADDR_MAX];
    fam_t fam;
    uint16_t port;
    bool is_v4;
    uint8_t bytes[16];
} ip_info;

typedef struct {
    proto_t proto;
    uint16_t port;
    fam_t fam;
    scope_t scope;
    char addr[PORTS_ADDR_MAX];
    char *uid;
    char *inode;
    char *owner;
} ports_row;

typedef struct {
    ports_row *items;
    size_t len;
    size_t cap;
} rows_t;

typedef struct {
    char **items;
    size_t len;
    size_t cap;
} strlist_t;

typedef struct {
    proto_t proto;
    const char *path;
} table_source;

void rows_init(rows_t *rows);
ports_row *rows_append(rows_t *rows);
void rows_free(rows_t *rows);
void strlist_free(strlist_t *list);

bool split_addr(const char *s, ip_info *out);
bool split_addr_n(const char *s, size_t len, ip_info *out);
scope_t scope_of(const ip_info *ip);
const char *proto_name(proto_t proto);
const char *scope_name(scope_t scope);
const char *family_name(fam_t fam);

[[nodiscard]] int read_sockets(proto_t proto, const char *path, rows_t *out,
                               char *err, size_t errsz);
[[nodiscard]] bool read_tables(const table_source *sources, size_t nsources,
                               rows_t *out, strlist_t *skipped,
                               char *err, size_t errsz);

[[nodiscard]] char *lookup_user_name(const char *uid);
[[nodiscard]] char *ports_lookup_user_from_passwd(const char *passwd, size_t len,
                                                  const char *uid);

[[nodiscard]] char *render_rows(const rows_t *rows, color_profile_t profile);
color_profile_t detect_color_profile(void);
int display_width(const char *s);

int ports_run(int argc, char **argv, FILE *out, FILE *err);

extern const table_source ports_kernel_tables[4];

#endif
