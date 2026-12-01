# Signed native EROFS prototype

This Linux proof of concept accepts the draft layer media type
`application/vnd.erofs.layer.v1+dmverity`. It does not discover referrers,
select images, or require signatures on ordinary images. An OCI index can
advertise a regular `linux/amd64` child alongside one with
`os.features: ["erofs-signed"]`; opt in with the existing
`linux(+erofs-signed)/amd64` runtime platform and the `erofs` snapshotter.

The Prism v3 format is an uncompressed, single-device EROFS image padded to
4 KiB, a SHA-256 dm-verity superblock and hash tree, a detached DER PKCS#7
signature of the 64 lowercase ASCII hex characters of the root hash
(no newline), and a 96-byte `EROFSVS3` trailer. The runtime checks that
dm-verity covers the whole padded filesystem and confirms its superblock
through the verified device before mounting. This format does not attest
to the source tar DiffID; the binding-era draft is rejected rather than
opened as a plain layer. The DiffID is the digest of the *entire* layer, including the
signature and trailer; ordinary OCI ChainIDs therefore distinguish signatures.
The signed media type has no transport-compression suffix.

## Local configuration

```toml
[plugins."io.containerd.differ.v1.erofs"]
  signed_dmverity_erofs = true  # default: false (new signed-layer ingestion)
  enable_dmverity = false       # local unsigned formatting is independent

[plugins."io.containerd.snapshotter.v1.erofs"]
  dmverity_mode = "auto"
```

Use the EROFS snapshotter and leave the EROFS mount handler and mount manager
enabled. If using the generic diff service, order `erofs` before `walking` in
`[plugins."io.containerd.service.v1.diff-service"]`. To prefer the signed child
of a mixed index, use the existing CRI runtime-platform setting in the active
containerd config. On ACL, put it in the EROFS profile imported at boot, not
in the generated config. For an amd64 node using the `runc` handler:

```toml
[plugins."io.containerd.cri.v1.images".runtime_platforms.runc]
  platform = "linux(+erofs-signed)/amd64"
  snapshotter = "erofs"
```

Use the configured handler name and node architecture. This preference requires
CRI runtime-platform selection support; it is not needed for an explicit
native-child digest. The legacy `enable_dmverity_referrers` snapshotter setting
is separate and does not enable signed-native ingestion.

| Layer | `dmverity_mode = "off"` | `dmverity_mode = "auto"` | `dmverity_mode = "on"` |
|---|---|---|---|
| Upstream unsigned native EROFS or tar-derived EROFS | Normal unsigned path | Use upstream `.dmverity` sidecar if present | Upstream `.dmverity` sidecar required |
| Signed native v3 (ingestion opted in) | Reject at snapshot commit/mount | Signature-required mapping on activation | Same signature-required mapping; no unsigned sidecar needed |

Pull and commit check the descriptor and framing, not the signer. Activation
needs a Linux EROFS driver, loop and device-mapper support (including
`CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG`), device nodes, a usable thread keyring,
and a signer trusted by the kernel's configured dm-verity verification keyring.
The handler uses one fresh read-only mapper per backing mount with
`root_hash_sig_key_desc`; it checks the mapper identity and reads the superblock
through that mapper before mounting. Outside active IPE audit mode, signature
rejections fail closed. Missing support and block verification failures are
errors in any mode.
No IPE policy or trust enrollment is supplied by the prototype.

On nodes already running an active IPE policy in audit mode (`enforce=0`),
containerd automatically allows IPE to audit executions from layers whose
signature is malformed or rejected. A malformed outer DER
wrapper is not sent to the kernel. Otherwise, only `EBADMSG`, `ENOKEY`, or
`EKEYREJECTED` from loading the signed table is eligible, after successful
cleanup. The fallback uses the same root hash in a fresh read-only dm-verity
mapper without a signature descriptor. It preserves block integrity against
that root hash but does not authenticate it or grant `dmverity_signature=TRUE`.

The differ checks the entire blob's digest and the envelope layout before
storing it; a malformed signature can be retained as opaque bytes, but a
strict snapshot still rejects malformed signature framing. Invalid envelope
geometry, missing signature bytes, block verification failures, missing
audit state, and enforcing IPE do not permit unsigned mounts. There is no
raw-file, tar, or overlayfs fallback.

The 2.3 mount manager gives each distinct activation a private mount target
and does not share backing mounts by spec. It refuses to reuse an active name
if either activation requires a signed mount, including after daemon restart.
Delete the prior task/activation before starting a replacement with that name.
Audit state is rechecked before the retry and again immediately before
mounting; this does not synchronize with IPE policy changes or retire existing mounts. Drain and recreate
audit-only workloads before relying on signer enforcement after a mode change.
Drain signed workloads before rolling back to a daemon without this support.
Ordinary EROFS layers and the overlayfs snapshotter are unchanged.

The differ keeps a local `.signed` marker so a missing or damaged footer in an
ingested snapshot is rejected. Signed layers use individual mounts: the
userspace EROFS fsview and merged fsmeta cannot expose their raw bytes. This is
not a signature-enforcing image-selection or admission policy; unsigned OCI
images remain supported.
