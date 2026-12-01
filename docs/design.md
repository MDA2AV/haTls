# haTls design notes

## One owner for the byte stream

kTLS splits a TLS connection between two owners. A userspace library runs the handshake and the kernel runs the records. Every message that crosses the line between them is a source of bugs: the first application record that arrives while the keys are moving, KeyUpdate, NewSessionTicket, alerts, close_notify.

haTls has one owner, the kernel. The `hatls` ULP goes on the listening socket. Its `clone()` hook gives each new connection a context as TCP creates it, before the connection's first byte is read. From then on every byte goes through haTls: the ClientHello, the handshake, application data, KeyUpdate and alerts. Nothing is handed back and forth.

A ULP on a listener needs a `clone()` hook. kTLS has none, so it can't sit on a listener. Two details matter:
- `tcp_cleanup_ulp()` drops a module reference for every socket. `clone()` therefore takes one for each child.
- A child is allocated through haTls' copy of `tcp_prot`, so `clone()` points the child's `sk_prot_creator` back at `tcp_prot`. Otherwise freeing the socket later would read this module's memory, possibly after the module has been unloaded.

## Where the handshake runs

The handshake runs in the context of the application's first `recv()` or `send()` on the connection (a "pull" model):
- There are no work items and no asynchronous socket lifetimes to get wrong.
- The CPU time is charged to the application's process and cgroup, the same as kTLS decryption.

The cost is that something has to call `recv()` or `send()` for the handshake to move. Event-driven servers wait for `EPOLLIN`, which the ClientHello triggers, so they already do. `poll()` also reports `EPOLLIN` when plaintext is buffered in haTls rather than in TCP.

## The private key stays in userspace

The kernel never sees the private key or parses X.509:
- The certificate chain is opaque DER that it sends as given.
- For CertificateVerify, it sends the transcript hash up `/dev/hatls` and gets the signature back (Cloudflare's "Keyless SSL" model).
- The signer builds the signed content itself (RFC 8446, 4.4.3), so it is not a signing oracle for arbitrary data.

The reasons:
- The kernel has no ECDSA signing, only verification.
- Keeping private keys out of kernel memory limits what a kernel bug can leak.
- Userspace signing libraries are hardened against timing side channels; the kernel's bignum code was never meant for millions of signatures on attacker-chosen input.

## What the kernel does do

- **Parsing.** It parses the ClientHello with a bounds-checked reader. Messages are capped at 16 KB and duplicate extensions are refused.
- **Key exchange.** X25519 uses `lib/crypto/curve25519`, the formally verified implementation WireGuard uses. An all-zero shared secret is refused.
- **Key schedule.** HKDF over the kernel's SHA-256 library; 6.14 has no HKDF helper. At load time it is checked against the known answers in RFC 8448, so a broken build refuses to load.
- **Records.** The crypto API's `gcm(aes)`, which is AES-NI on x86. Records are read from TCP exactly, a 5-byte header and then the body, so haTls never takes bytes it can't account for. A first header that isn't TLS fails at once instead of waiting for a body that never comes.

## Next steps

Roughly in this order:

1. **Non-blocking and io_uring.** Return `-EAGAIN` while the signer works and wake the socket when it answers. Keep a partly sent record and push it from `sk_write_space`.
2. **ALPN and SNI.** A protocol list on the config and a `getsockopt` for the result, then one certificate per server name. This is what h2 needs.
3. **HelloRetryRequest and P-256 key exchange**, so every TLS 1.3 client connects.
4. **AES-256-GCM and ChaCha20-Poly1305.**
5. **Zero copy.** Decrypt from the TCP receive queue straight into the user's buffer, encrypt into pages spliced into skbs, and stop keeping 64 KB per connection. Then benchmark against kTLS and OpenSSL.
6. **Session tickets** (resumption) and **IPv6**.
7. **Hardening.** Build the parser in userspace and fuzz it, run tlsfuzzer against the VM, and use a KASAN kernel.
