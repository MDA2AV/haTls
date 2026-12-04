# haTls design notes

## One owner for the byte stream

kTLS splits a TLS connection between two owners. A userspace library runs the handshake and the kernel runs the records. Every message that crosses the line between them is a source of bugs: the first application record that arrives while the keys are moving, KeyUpdate, NewSessionTicket, alerts, close_notify.

haTls has one owner, the kernel. The `hatls` ULP goes on the listening socket. Its `clone()` hook gives each new connection a context as TCP creates it, before the connection's first byte is read. From then on every byte goes through haTls: the ClientHello, the handshake, application data, KeyUpdate and alerts. Nothing is handed back and forth.

A ULP on a listener needs a `clone()` hook. kTLS has none, so it can't sit on a listener. Two details matter:
- `tcp_cleanup_ulp()` drops a module reference for every socket. `clone()` therefore takes one for each child.
- A child is allocated through haTls' copy of `tcp_prot`, so `clone()` points the child's `sk_prot_creator` back at `tcp_prot`. Otherwise freeing the socket later would read this module's memory, possibly after the module has been unloaded.

## Where the handshake runs

v0 ran the handshake inside the application's first `recv()` or `send()` (a "pull" model). That was simple, but something had to call `recv()` for the handshake to move, and the wait for the signer blocked that call even on a non-blocking socket. An io_uring or epoll server can't afford either.

v1 runs it on a work item of the connection's own (a "push" model):

- `accept()` hands the connection out, and haTls takes over three of its TCP callbacks: data ready, write space and state change. Each one only schedules the work (they run in softirq context with the socket spinlock held). The signer's answer schedules it too, and so does a timer at the signer's deadline.
- Each run goes as far as the handshake can without waiting: `WAIT_CH`, `WAIT_SIGN`, `SEND_FLIGHT`, `WAIT_FIN`, then `OPEN` or `BROKEN`. A step that needs bytes, an answer or room in TCP returns `-EAGAIN`, and the run ends. The next run picks up where it stopped.
- The handshake doesn't start before `accept()`. Until then the child socket has no `struct socket`, and TCP's send path dereferences it when its buffer is full. The ClientHello waits in TCP's queue, which costs nothing.
- When the handshake ends, the work wakes everyone waiting on the socket with `EPOLLIN | EPOLLOUT`. `recv()` and `send()` never drive the handshake; they wait for its end.
- The CPU time is no longer charged to the application but to a kworker on the CPU that received the packet, which keeps the work next to the socket's data.

One detail mattered for latency: TLS servers usually send a NewSessionTicket right after the client's Finished, and the client's TCP ACK rides along with it. A client with Nagle's algorithm on (Python's sockets, for one) holds its first request back until that ACK. haTls has no tickets yet, so when the handshake opens it ACKs straight away (`tcp_sock_set_quickack()`). Without that, every request from such a client waited 40 ms for TCP's delayed-ACK timer.

## Never blocking

The rule: no lock in haTls is held across a wait, and nothing waits inside the kernel on the application's behalf.

- **Reads** take what TCP has, up to the end of the current record, and keep a partial record in the socket's buffer. haTls then sets TCP's receive low-water mark (`sk_rcvlowat`) to the bytes the record still needs. TCP calls the data-ready callback only once that many bytes are queued, so neither a reader nor the handshake is woken for every segment of a 16 KB record. `poll()` uses the same number: readable means plaintext, a whole record, an end or an error, never just "TCP has bytes".
- **Writes** seal records into a small queue, one full record plus room for a KeyUpdate and an alert, and hand it to TCP with `MSG_DONTWAIT`. A new data record is sealed only when the queue is empty, so TCP's send buffer is all the buffering there is. What TCP has no room for stays queued, and the write-space callback pushes it: the application may have nothing more to send and never come back. One exception: if a blocking `send()` is already waiting for room, the callback leaves the push to it. Otherwise the work would take the room first, the writer would find TCP full again, and the connection would idle until the peer's delayed ACK.
- **KeyUpdate** is answered from the receive side. Our KeyUpdate is queued at once if there is room, or owed until there is, and it always goes out before our next application data.
- **`shutdown()` and `close()`** hand the queued records and close_notify to TCP without waiting. TCP's FIN must not overtake records the application already sent, and `close()` from an io_uring loop must not block it, so haTls stretches TCP's send buffer for those few bytes.
- **Waiting.** A blocking `recv()` or `send()` sleeps on the socket's wait queue for the condition `poll()` checks, outside every haTls lock, honouring `SO_RCVTIMEO`/`SO_SNDTIMEO` and signals. A non-blocking call gets `-EAGAIN`.

## io_uring

io_uring first tries an operation non-blocking (`MSG_DONTWAIT`, `IOCB_NOWAIT`). On `-EAGAIN` it arms a poll on the file and retries when woken. If a file can't do non-blocking, io_uring hands the operation to an io-wq worker thread, which blocks for it. So proper io_uring support means three things:

1. **Honest `-EAGAIN`s.** Every socket call returns at once. `/dev/hatls` implements `read_iter`/`write_iter`, honours `IOCB_NOWAIT` and sets `FMODE_NOWAIT`, so reading signature requests never needs a worker either. One read returns as many requests as fit.
2. **An exact `poll()`.** A wakeup that carries `EPOLLIN` makes io_uring retry the receive without asking `poll()` again. Every spurious one costs a retry, which is why the low-water mark matters.
3. **Wakeups for every change of state:** TCP data or room (TCP's callbacks), the end of the handshake (the work), and a signature request (the signer's wait queue).

The test server `tools/hatls_uring.c` uses one thread and one ring for everything: multishot accept, multishot recv into provided buffers, sends, the signer's reads and writes, and timeouts for a slow signer. The tests check that it never starts an io-wq worker.

`IORING_OP_SEND_ZC` is refused with `-EOPNOTSUPP`. TCP clears `SOCK_SUPPORT_ZC` on every socket that gets a ULP, kTLS included, and rightly so: TLS puts ciphertext on the wire, never the caller's pages, so there is nothing to send in place. A plain send costs the same here, because the plaintext is copied during encryption anyway.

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

1. **ALPN and SNI.** A protocol list on the config and a `getsockopt` for the result, then one certificate per server name. This is what h2 needs.
2. **HelloRetryRequest and P-256 key exchange**, so every TLS 1.3 client connects.
3. **AES-256-GCM and ChaCha20-Poly1305.**
4. **Fewer copies.** Decrypt from TCP's receive queue straight into the user's buffer and encrypt into pages handed to TCP, which also drops the 64 KB of buffers per connection. Then benchmark against kTLS and OpenSSL.
5. **Session tickets** (resumption), which also bring the ACK of the client's Finished back for free, and **IPv6**.
6. **Hardening.** Build the parser in userspace and fuzz it, run tlsfuzzer against the VM, use a KASAN and lockdep kernel, and add a handshake deadline for clients that stop halfway.
