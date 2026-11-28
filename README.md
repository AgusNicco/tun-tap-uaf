# tun/tap: use-after-free of the socket's file

tun and tap store the opened file in a socket embedded in their own object and never clear the pointer. A frame written to the fd keeps that socket alive after `close()`, so code that follows `sk->sk_socket->file` for the frame reads a freed `struct file`. This repo has reproducers for these bugs and the KASAN logs they triggered.

## Files

| file | what it is |
|---|---|
| `tun_nfqueue_uaf.c` | Reproducer for tun. Runs as any user. |
| `tap_nfqueue_uaf.c` | Reproducer for tap (macvtap). Runs as root. |
| `Makefile` | `make` builds both. They need nothing but libc. |
| `kasan-tun.txt` | Full KASAN report from the tun reproducer, mainline `f4585067150b`. |
| `kasan-tap.txt` | Full KASAN report from the tap reproducer, same kernel. |

Each reproducer queues one frame to nfnetlink_queue, closes the fd, and requeues the frame so that the freed file is read. It exits 0 if the freed file was read, 1 if it was not, and 2 if the test could not be set up.

The KASAN report needs `CONFIG_KASAN` and `CONFIG_SLUB_RCU_DEBUG`.
