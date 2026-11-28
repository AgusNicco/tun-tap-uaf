CFLAGS ?= -O2 -Wall -Wextra

all: tun_nfqueue_uaf tap_nfqueue_uaf

clean:
	rm -f tun_nfqueue_uaf tap_nfqueue_uaf

.PHONY: all clean
