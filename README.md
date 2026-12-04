# haTls

TLS 1.3 in the Linux kernel, handshake included.

Linux's kTLS only does the record layer. A userspace library runs the handshake, hands the keys to the kernel, and then both of them own the same byte stream. Most of kTLS's rough edges come from that split:

- **The handoff race.** Bytes the library already read when the keys move to the kernel are lost to it.
- **KeyUpdate.** The application has to handle it itself. When it doesn't, a client's KeyUpdate ends the connection on receive, and `update_requested` goes unanswered on send.
- **Alerts.** close_notify and other alerts come back as `-EIO` unless every read passes a cmsg buffer.
- **Handshake results.** Every binding has to pass on results like ALPN itself.

haTls owns the connection from its first byte to its last. It takes the socket before the ClientHello arrives, runs the handshake in the kernel, and handles KeyUpdate, alerts and close_notify itself. The application only ever reads and writes plaintext.

Nothing the application calls ever waits on the handshake or the signer. The kernel runs the handshake on a work item as soon as `accept()` hands the connection out. Blocking sockets sleep until there is plaintext, and non-blocking ones get `EAGAIN`. `poll()`, epoll and io_uring see the socket become readable when there is plaintext to read.

**Status: v1, non-blocking and io_uring.** It is a learning project and not hardened. Don't expose it to untrusted networks yet.

## How a server uses it

```c
int dev = open("/dev/hatls", O_RDWR);
ioctl(dev, HATLS_IOC_SET_CERT, &cert);                 /* the chain, DER, leaf first */

int ls = socket(AF_INET, SOCK_STREAM, 0);
bind(ls, ...);
setsockopt(ls, SOL_TCP, TCP_ULP, "hatls", sizeof("hatls"));
setsockopt(ls, SOL_HATLS, HATLS_CONFIG, &dev, sizeof(dev));
listen(ls, 1024);

int c = accept(ls, NULL, NULL);                        /* the kernel starts the handshake */
read(c, buf, sizeof(buf));                             /* plaintext, once the handshake is done */
write(c, reply, len);                                  /* encrypted by the kernel */
close(c);                                              /* sends close_notify */
```

**The private key never enters the kernel.** When a handshake reaches CertificateVerify, it queues a `struct hatls_sign_req` holding the transcript hash on the `/dev/hatls` fd and goes back to waiting. The server `read()`s requests (several per read), signs them and `write()`s a `struct hatls_sign_resp` back for each; the answer schedules the handshake again. The signer can be a thread, an epoll loop, the same io_uring as the connections, or another process holding the fd. `tools/signer.c` does the signing in about 40 lines of OpenSSL. The API is in [include/hatls.h](include/hatls.h).

## What v1 does

| | |
|---|---|
| Protocol | TLS 1.3 only, server side |
| Cipher suite | TLS_AES_128_GCM_SHA256 (the kernel's AES-NI GCM) |
| Key exchange | X25519, from the kernel's formally verified curve25519 code (as in WireGuard) |
| Certificates | one chain per `/dev/hatls` fd, ECDSA P-256, RSA (RSA-PSS) or Ed25519 |
| Handshake | in the kernel, on a work item, started by `accept()`; never in the application's calls |
| After the handshake | the client's KeyUpdate (answered with ours when it asks), alerts, close_notify on `close()`/`shutdown()`, EOF on the peer's close_notify |
| Errors | protocol error: `EPROTO`, after haTls sends the alert; fatal alert from the peer: `ECONNRESET`; signer refused: `EKEYREJECTED`; signer too slow: `ETIMEDOUT` |
| Sockets | IPv4. Set the ULP on a listener (children inherit it) or on a freshly accepted socket |

Not yet: HelloRetryRequest (a client with no X25519 share is refused), P-256 key exchange, AES-256-GCM and ChaCha20-Poly1305, ALPN and SNI, session tickets, client certificates, IPv6.

## Blocking, non-blocking, io_uring

- **The handshake is the kernel's.** TCP's callbacks schedule a work item when bytes arrive or TCP has room again, and so does the signer's answer. Each step goes as far as it can and stops when it needs something that isn't there yet. Partial records and a slow client cost nothing but buffer space.
- **`recv()` and `send()` wait for its end.** A blocking socket sleeps (honouring `SO_RCVTIMEO`/`SO_SNDTIMEO` and signals); a non-blocking one, or io_uring's first try, gets `EAGAIN`. A server may write first: the write waits for the handshake.
- **`poll()` tells the truth.** Readable means plaintext, a whole record, an end or an error, never just TCP bytes. haTls sets TCP's receive low-water mark to the rest of the current record, so readers are not woken for every segment of it. Writable means the handshake is done and TCP has room.
- **Writes never block on TCP.** Records TCP has no room for stay queued, and TCP's write-space callback pushes them. `shutdown()` and `close()` hand the rest to TCP, close_notify last, without waiting.
- **The signer** can wait however it likes. `read()` and `write()` on `/dev/hatls` honour `O_NONBLOCK` and io_uring's `IOCB_NOWAIT`, so io_uring never needs a worker thread for it. A handshake gives up after `sign_timeout_ms` (a module parameter, 10 s by default).
- **io_uring**: multishot accept and recv with provided buffers, plain sends, splice and close all work without io-wq. `IORING_OP_SEND_ZC` is refused with `EOPNOTSUPP` on every socket with a TCP ULP, kTLS included: TLS puts ciphertext on the wire, never the caller's pages. Use `IORING_OP_SEND`; the copy happens during encryption anyway.
- Each record is copied in and out of a per-socket buffer: a connection costs about 64 KB of kernel memory. `MSG_PEEK`, `MSG_OOB`, TCP zerocopy receive and an `SO_RCVLOWAT` above 1 are refused.

## Requirements

- Linux on x86_64. Built and tested on 6.14; nearby kernels may need small API changes.
- Headers for the running kernel: `sudo apt install linux-headers-$(uname -r)`
- `gcc`, `make`, `libssl-dev`, Go (for the test client), and virtme-ng for the test VM: `sudo apt install build-essential libssl-dev golang virtme-ng`
- On Ubuntu, virtme-ng has to read the kernel image. Redo this after every kernel update: `sudo chmod 644 /boot/vmlinuz-$(uname -r)`

## Build and test

```sh
make            # module/hatls.ko, tools/hatls_server, tools/hatls_uring, tools/goclient/hatls-goclient
make vm-test    # boots your kernel in a throwaway VM, loads haTls, runs scripts/tests.sh
make check      # kernel coding style; one expected warning (hatls_ops can't be const)
```

`make vm-test` loads the module and starts two kinds of test server: `hatls_server`, a blocking thread per connection, and `hatls_uring`, one thread on one io_uring with the signer on the same ring. Then it runs 37 checks against them:
- curl, and an `openssl s_client` handshake check, with ECDSA, RSA and Ed25519 certificates
- 50 MB downloads, Python echoing 1 byte to 8 MB, 640 concurrent handshakes, Go's own TLS stack
- KeyUpdate in both modes
- the failure cases: TLS 1.2 clients, missing X25519 or AES-128-GCM, an untrusted certificate, a signer that refuses, plain HTTP on the TLS port, and socket option errors
- nothing blocks: a client that sends everything in 7-byte pieces, a server that speaks first, a 40 KB certificate through a 4 KB send buffer, 50 connections that never say hello next to real requests
- io_uring: multishot accept and recv, `SEND_ZC` refused and the fallback, 40 handshakes whose signatures each take 300 ms finishing together, a signer that never answers failing at the deadline, and no io-wq worker thread ever started

It then unloads the module and fails on any kernel warning or new taint flag. Set `HATLS_VM_PIN=16-31` to run QEMU on chosen host CPUs.

To poke at it by hand, `make vm-shell` opens a root shell in the VM:

```sh
modprobe -a libcurve25519-generic curve25519-x86_64
insmod module/hatls.ko dyndbg=+p        # +p: log why handshakes fail
tools/hatls_uring -m http cert.pem key.pem &      # or tools/hatls_server
curl --cacert cert.pem https://127.0.0.1:8443/
```

## Load on the host

Do this only after `make vm-test` passes: on the host, a bug in the module crashes the whole machine.

```sh
sudo modprobe -a libcurve25519-generic curve25519-x86_64
sudo insmod module/hatls.ko
```

Loading taints the kernel with `O` and `E` (out-of-tree, unsigned). With Secure Boot on, the module has to be signed with a MOK key. `/dev/hatls` is root-only by default. `rmmod hatls` works once no socket and no `/dev/hatls` fd uses it.

## Layout

- `module/main.c`: the `hatls` TCP ULP, the socket functions it swaps in (accept, recvmsg, sendmsg, poll, shutdown, close), TCP's callbacks and the work item
- `module/handshake.c`: the TLS 1.3 server handshake, step by step, and KeyUpdate
- `module/record.c`: records, AES-128-GCM, the TX queue, alerts
- `module/keys.c`: the key schedule (HMAC, HKDF), checked at load time against RFC 8448
- `module/dev.c`: `/dev/hatls`, the certificate and the signer queue
- `include/hatls.h`: the userspace API
- `tools/`: the test servers (`hatls_server`, `hatls_uring`), their signer (`signer.c`) and a Go client
- `scripts/`: the tests, the Python clients and the VM harness

[docs/design.md](docs/design.md) explains the design decisions and the next steps.
