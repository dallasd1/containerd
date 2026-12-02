# Signed native EROFS for ACL

This is the proposed Azure Container Linux (ACL) deployment on Azure Linux
containerd 2.3.7, not an upstream submission or a qualified production build.
Use two RPM patches: a generic CRI platform prerequisite and a signed EROFS
patch containing ingestion, activation, audit behavior, and mapper recovery.
Keep the legacy referrer route during migration; native ingestion does not use it.

## CRI platform selection from pull through start

1. **Publish:** The release publisher uses a mixed OCI index under the normal
   release tag. It keeps the original tar child unchanged and sets
   `platform["os.features"] = ["erofs-signed"]` on the signed EROFS child
   descriptor.
2. **Configure:** The ACL EROFS profile sets `linux(+erofs-signed)/amd64` as
   the preferred image platform for the existing default containerd handler
   (`runc` in the [example below](#acl-profile-and-qualification)).
   `erofs-signed` is an OCI platform feature, not a handler name. No new
   Kubernetes `RuntimeClass` or Pod spec change is needed.
3. **Select and start:** On pull, containerd matches the index's child
   descriptors and prefers the signed child for the configured platform.
   When starting a workload or the `pause` sandbox, CRI reopens the manifest
   that matches the resolved image config ID and the saved platform.

This is a preference, not a requirement that the image be signed. ACL can
select a compatible tar child if there is no matching signed child. Ordinary
overlayfs clients without the preference select tar from the same reference.
The feature marker does not verify a signature; the kernel checks signer
trust when the signed layer is activated.

[Upstream containerd/containerd#14314](https://github.com/containerd/containerd/pull/14314)
honors the configured runtime platform in both CRI pull paths and records it
for CRI image metadata and readiness checks. The backport keeps Azure Linux's
snapshotter override and upstream's startup validation of `runtime_platforms`
handler names.
The ACL start fix adapts the manifest selection and retry-unpack behavior
from the draft [containerd/containerd#14605](https://github.com/containerd/containerd/pull/14605),
without importing its per-handler image store and lifecycle. When reopening
an image for a workload or sandbox, CRI looks for the resolved config ID
within the platform recorded in `io.cri-containerd.image.platform`. Default
matching still applies to unlabeled records. If no compatible manifest
matches that config ID, creation fails rather than starting a different
variant. Retry-unpack uses the selected manifest without reselecting from
the index. The persisted image target is unchanged.

The label stores the requested platform on the local image reference, not a
child digest or a separate selection per runtime handler. A preload that lacks
the recorded preference does not acquire it just by enabling the profile.
Qualify offline startup using the actual baked `pause` image and cache.

## Signed native layer ingestion and verified mounts

The differ accepts the draft layer media type
`application/vnd.erofs.layer.v1+dmverity`.
The Prism v3 format is an uncompressed, single-device EROFS image padded to
4 KiB, a SHA-256 dm-verity superblock and hash tree, a detached DER PKCS#7
signature of the 64 lowercase ASCII hex characters of the root hash
(no newline), and a 96-byte `EROFSVS3` trailer. The runtime checks that
dm-verity covers the whole padded filesystem and confirms its superblock
through the verified device before mounting. This format does not attest
to the source tar DiffID; the binding-era draft is rejected rather than
opened as a plain layer. The DiffID is the digest of the *entire* layer,
including the signature and trailer; ordinary OCI ChainIDs therefore
distinguish signatures.
The signed media type has no transport-compression suffix. `EROFSVS3` is a
prototype identifier. Before merge, set the envelope version to v1 in both
Prism and containerd, use a marker distinct from the earlier incompatible
drafts, and regenerate and revalidate the fixtures.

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
rejections fail closed. Missing support and block verification failures are errors in any mode.
No IPE policy or trust enrollment is supplied by this patch.

The differ keeps a local `.signed` marker so a missing or damaged footer in an
ingested snapshot is rejected. Signed layers use individual mounts: the
userspace EROFS fsview and merged fsmeta cannot expose their raw bytes. This is
not a signature-enforcing image-selection or admission policy; unsigned OCI
images remain supported.

## IPE audit-only integrity fallback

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

Audit state is rechecked before the retry and again immediately before
mounting; this does not synchronize with IPE policy changes or retire existing
mounts. Drain and recreate audit-only workloads before relying on signer
enforcement after a mode change.

## Mapper ownership and restart recovery

The 2.3 mount manager gives each distinct activation a private mount target
and does not share backing mounts by spec. It refuses to reuse an active name
if either activation requires a signed mount, including after daemon restart.
Delete the prior task/activation before starting a replacement with that name.

Before creating a mapper, record its UUID in the private activation directory.
The existing mount-manager cleanup can recover an orphan or retry teardown
using that UUID after restart, even if the mount never completed. Cleanup runs
after unmount, treats an absent device as cleaned up, and retains the record
on removal failure (including a busy device). It never identifies ownership by
the device name alone. The verified and audit-only attempts use distinct UUIDs.
Drain signed workloads before rolling back to a daemon without this support.
Ordinary EROFS layers and the overlayfs snapshotter are unchanged.

## ACL profile and qualification

Put the opt-ins in the existing ACL EROFS profile layered over AgentBaker's
base config, not in the generated config or the ordinary overlayfs profile.
The following assumes an amd64 node with the `runc` handler and the existing
ACL EROFS snapshotter selection. Merge these keys into the profile; retain
its existing referrer and SELinux mount settings.

```toml
[plugins."io.containerd.differ.v1.erofs"]
  signed_dmverity_erofs = true  # default: false

[plugins."io.containerd.snapshotter.v1.erofs"]
  dmverity_mode = "auto"

[plugins."io.containerd.cri.v1.images".runtime_platforms.runc]
  platform = "linux(+erofs-signed)/amd64"
  snapshotter = "erofs"
```

Use the configured handler and node architecture. Keep the EROFS mount
handler and mount manager enabled. If using the generic diff service, order
`erofs` before `walking` in `[plugins."io.containerd.service.v1.diff-service"]`.
An explicit native-child digest does not need the platform preference. The
legacy `enable_dmverity_referrers` setting does not enable native ingestion.

The local guest verified mixed-index selection, ordinary overlayfs after
restart, unknown-key rejection, and mapper cleanup. Before rollout, qualify
the exact RPM and effective profile, trusted execution and audit controls,
offline baked `pause`, legacy referrer compatibility, and rollback on the
actual ACL image. Audit success is not enforcing-IPE qualification.
