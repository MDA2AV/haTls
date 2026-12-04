# SPDX-License-Identifier: GPL-2.0
KDIR ?= /lib/modules/$(shell uname -r)/build

TOOL_CFLAGS ?= -O2 -g -Wall -Wextra
GO ?= go

all: module tools

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/module W=1 modules

tools: tools/hatls_server tools/hatls_uring tools/goclient/hatls-goclient

SIGNER := tools/signer.c tools/signer.h include/hatls.h

# A thread per connection, blocking read()/write().
tools/hatls_server: tools/hatls_server.c $(SIGNER)
	$(CC) $(TOOL_CFLAGS) -Iinclude -o $@ $< tools/signer.c -lcrypto -lpthread

# One thread, one io_uring: connections and the signer.
tools/hatls_uring: tools/hatls_uring.c $(SIGNER)
	$(CC) $(TOOL_CFLAGS) -Iinclude -o $@ $< tools/signer.c -lcrypto -luring

# Go's own TLS stack, a second client implementation for the tests.
tools/goclient/hatls-goclient: tools/goclient/main.go tools/goclient/go.mod
	cd tools/goclient && CGO_ENABLED=0 $(GO) build -o hatls-goclient .

# Boot the host kernel in a VM, load haTls, run the tests, unload.
vm-test:
	scripts/vm.sh test

vm-shell:
	scripts/vm.sh shell

# Kernel coding style. One warning is expected: hatls_ops can't be const,
# it is a copy of inet_stream_ops made at load time (kTLS does the same).
CHECK_FILES := module/main.c module/dev.c module/handshake.c module/record.c \
	module/keys.c module/internal.h include/hatls.h
check:
	@for f in $(CHECK_FILES); do \
		$(KDIR)/scripts/checkpatch.pl --no-tree --strict --terse -f $$f; \
	done

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/module clean
	rm -f tools/hatls_server tools/hatls_uring tools/goclient/hatls-goclient

.PHONY: all module tools vm-test vm-shell check clean
