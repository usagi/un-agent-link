# zenoh-link-tls (temporary workspace patch)

Vendored copy of `zenoh-link-tls 1.10.2` (`EPL-2.0 OR Apache-2.0`, Apache-2.0 selected).

## Local modification

- `src/unicast.rs` splits TLS streams with Tokio to serialize access to shared connection state while allowing concurrent sends and receives. Explicit close uses the TLS writer. Dropping the halves releases the socket.

- `src/utils.rs` (`TlsClientConfig::new`): when a custom `root_ca_certificate` /
  `root_ca_certificate_base64` is configured, load only that CA into `RootCertStore`
  instead of merging `webpki_roots::TLS_SERVER_ROOTS`.

## Removal condition

Remove this directory and `[patch.crates-io]` once upgrading to an Eclipse Zenoh
release that provides safe full-duplex TLS access and includes upstream PR #2766 (`transport.link.tls.use_public_pki = false`).
