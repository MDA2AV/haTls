# haTls

TLS 1.3 in the Linux kernel, handshake included.

Linux's kTLS only does the record layer. A userspace library runs the handshake, hands the keys to the kernel, and then both of them own the same byte stream. Most of kTLS's rough edges come from that split:

- **The handoff race.** Bytes the library already read when the keys move to the kernel are lost to it.
- **KeyUpdate.** The application has to handle it itself. When it doesn't, a client's KeyUpdate ends the connection on receive, and `update_requested` goes unanswered on send.
- **Alerts.** close_notify and other alerts come back as `-EIO` unless every read passes a cmsg buffer.
- **Handshake results.** Every binding has to pass on results like ALPN itself.

haTls owns the connection from its first byte to its last. It takes the socket before the ClientHello arrives, runs the handshake in the kernel, and handles KeyUpdate, alerts and close_notify itself. The application only ever reads and writes plaintext.

**Status: v0, the smallest version that works with a real certificate.** It is a learning project and not hardened. Don't expose it to untrusted networks yet.

## How a server uses it

```c
int dev = open("/dev/hatls", O_RDWR);
ioctl(dev, HATLS_IOC_SET_CERT, &cert);                 /* the chain, DER, leaf first */

int ls = socket(AF_INET, SOCK_STREAM, 0);
bind(ls, ...);
setsockopt(ls, SOL_TCP, TCP_ULP, "hatls", sizeof("hatls"));
setsockopt(ls, SOL_HATLS, HATLS_CONFIG, &dev, sizeof(dev));
listen(ls, 1024);

int c = accept(ls, NULL, NULL);
read(c, buf, sizeof(buf));                             /* plaintext; the handshake ran in here */
write(c, reply, len);                                  /* encrypted by the kernel */
close(c);                                              /* sends close_notify */
```

**The private key never enters the kernel.** When a handshake reaches CertificateVerify, `read()` on the `/dev/hatls` fd returns a `struct hatls_sign_req` holding the transcript hash. The server signs it and `write()`s a `struct hatls_sign_resp` back. The signer can be the server itself, on a thread of its own, or another process holding the fd. `tools/hatls_server.c` does it in about 40 lines of OpenSSL. The API is in [include/hatls.h](include/hatls.h).

## What v0 does

| | |
|---|---|
| Protocol | TLS 1.3 only, server side |
| Cipher suite | TLS_AES_128_GCM_SHA256 (the kernel's AES-NI GCM) |
| Key exchange | X25519, from the kernel's formally verified curve25519 code (as in WireGuard) |
| Certificates | one chain per `/dev/hatls` fd, ECDSA P-256, RSA (RSA-PSS) or Ed25519 |
| After the handshake | the client's KeyUpdate (answered with ours when it asks), alerts, close_notify on `close()`/`shutdown()`, EOF on the peer's close_notify |
| Errors | protocol error: `EPROTO`, after haTls sends the alert; fatal alert from the peer: `ECONNRESET`; signer refused: `EKEYREJECTED` |
| Sockets | IPv4. Set the ULP on a listener (children inherit it) or on a freshly accepted socket |

Not yet: HelloRetryRequest (a client with no X25519 share is refused), P-256 key exchange, AES-256-GCM and ChaCha20-Poly1305, ALPN and SNI, session tickets, client certificates, IPv6.

v0 is for blocking servers:

- The handshake runs inside the first `recv()` or `send()`. Its reads respect `O_NONBLOCK`. The wait for the signer (at most 10 s) and record writes block even on non-blocking sockets.
- Each record is copied in and out of a per-socket buffer. A connection costs about 64 KB of kernel memory.
- `MSG_PEEK`, `MSG_OOB` and TCP zerocopy receive are refused.

## Requirements

- Linux on x86_64. Built and tested on 6.14; nearby kernels may need small API changes.
- Headers for the running kernel: `sudo apt install linux-headers-$(uname -r)`
- `gcc`, `make`, `libssl-dev`, Go (for the test client), and virtme-ng for the test VM: `sudo apt install build-essential libssl-dev golang virtme-ng`
- On Ubuntu, virtme-ng has to read the kernel image. Redo this after every kernel update: `sudo chmod 644 /boot/vmlinuz-$(uname -r)`

## Build and test

```sh
make            # module/hatls.ko, tools/hatls_server, tools/goclient/hatls-goclient
make vm-test    # boots your kernel in a throwaway VM, loads haTls, runs scripts/tests.sh
make check      # kernel coding style; one expected warning (hatls_ops can't be const)
```

`make vm-test` loads the module and starts test servers with ECDSA, RSA and Ed25519 certificates. Then it runs these clients against them:
- curl, and an `openssl s_client` handshake check
- a 50 MB download
- Python echoing 1 byte to 8 MB, and 640 concurrent handshakes
- Go's own TLS stack
- KeyUpdate in both modes
- the failure cases: TLS 1.2 clients, missing X25519 or AES-128-GCM, an untrusted certificate, a signer that refuses, plain HTTP on the TLS port, and socket option errors

It then unloads the module and fails on any kernel warning or new taint flag. Set `HATLS_VM_PIN=16-31` to run QEMU on chosen host CPUs.

To poke at it by hand, `make vm-shell` opens a root shell in the VM:

```sh
modprobe -a libcurve25519-generic curve25519-x86_64
insmod module/hatls.ko dyndbg=+p        # +p: log why handshakes fail
tools/hatls_server -m http cert.pem key.pem &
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

- `module/main.c`: the `hatls` TCP ULP and the socket functions it swaps in (recvmsg, sendmsg, poll, shutdown, close)
- `module/handshake.c`: the TLS 1.3 server handshake and KeyUpdate
- `module/record.c`: records, AES-128-GCM, alerts
- `module/keys.c`: the key schedule (HMAC, HKDF), checked at load time against RFC 8448
- `module/dev.c`: `/dev/hatls`, the certificate and the signer queue
- `include/hatls.h`: the userspace API
- `tools/`, `scripts/`: the test server, the test clients and the VM harness

[docs/design.md](docs/design.md) explains the design decisions and the next steps.
