CC ?= cc
CSTD ?= -std=c23
OPT ?= -Oz
LTO ?= -flto
WARN = -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wundef
SIZE_CFLAGS = -fno-plt -ffunction-sections -fdata-sections \
	-fno-asynchronous-unwind-tables -fno-unwind-tables
SIZE_LDFLAGS = -Wl,--gc-sections -Wl,--build-id=none \
	-Wl,-z,noseparate-code -Wl,-O1
CFLAGS ?= $(OPT) $(CSTD) $(WARN) $(LTO) $(SIZE_CFLAGS)
LDFLAGS ?= -pie -Wl,-z,relro,-z,now -s $(SIZE_LDFLAGS)
HARDEN_CFLAGS ?= -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE
VERSION ?= 1.0.0
UPX_BIN ?= upx
UPX_FLAGS ?= --best
PORTS_CPPFLAGS = -D_POSIX_C_SOURCE=200809L -DPORTS_VERSION=\"$(VERSION)\"

OBJPORTS = ports.o main.o

.PHONY: all test upx clean

all: ports

ports: $(OBJPORTS)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) $(LDFLAGS) -o $@ $(OBJPORTS)

ports.o: ports.c ports.h width_table.h
	$(CC) $(CPPFLAGS) $(PORTS_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ ports.c

main.o: main.c ports.h
	$(CC) $(CPPFLAGS) $(PORTS_CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -c -o $@ main.c

tests/test_ports: tests/test_ports.c tests/render_expected.h ports.c ports.h width_table.h
	$(CC) $(CPPFLAGS) $(PORTS_CPPFLAGS) $(CFLAGS) -fPIE -g -o $@ tests/test_ports.c ports.c

test: tests/test_ports
	./tests/test_ports

upx: ports
	$(UPX_BIN) $(UPX_FLAGS) -q ports

clean:
	rm -f ports $(OBJPORTS) tests/test_ports
