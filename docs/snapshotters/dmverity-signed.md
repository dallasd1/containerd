# Signed dm-verity EROFS

Containerd uses its existing CRI runtime-handler platform settings and OCI
`os.features` to select signed EROFS images. A Kubernetes RuntimeClass can
select a handler configured for `linux(+erofs-signed)/amd64` and the `erofs`
snapshotter.

The image publisher adds a signed child to the OCI index without changing the
original tar image. The updated index gets a new digest, but nodes can still
pull from the same tag:

```text
Before: ordinary OCI index
  image:tag --> original index --> tar image (linux/amd64)

After: mixed OCI index
  image:tag --> new index
                |-- unchanged tar image (linux/amd64)
                |   selected by ordinary runtimes
                `-- signed EROFS image (os.features: erofs-signed)
                    preferred by the configured EROFS handler
```

The feature is a preference: if there is no matching signed image,
containerd can select the ordinary image.

Signed layers use the `application/vnd.erofs.layer.v1+dmverity` media type.
The format contains an uncompressed EROFS image padded to 4 KiB, a SHA-256
dm-verity superblock and hash tree, a detached DER PKCS#7 signature of the 64
lowercase ASCII hex characters of the root hash, and a 68-byte
`EROFSVS1` footer. Before mounting, containerd checks that dm-verity covers
the whole padded filesystem and reads its EROFS superblock through the
verified mapper.

## Layer byte layout

```text
0                  D                            H           S            F        EOF
| EROFS + padding  | dm-verity superblock block | hash tree | PKCS#7 DER | footer |
```

Offsets are relative to the start of the blob:

- `D` (`HashOffset`): start of the dm-verity superblock, immediately after the
  padded EROFS data.
- `H`: start of the hash tree, one dm-verity hash block after `D`.
- `S` (`SignatureOffset`): start of the detached PKCS#7 signature.
- `F`: start of the 68-byte footer (`EOF - 68`).
- `EOF`: end of the blob. The local `.signed` marker is not part of the blob.

Footer integers are little-endian:

| Bytes within footer | Field |
|---|---|
| `[0, 8)` | `EROFSVS1` magic |
| `[8, 12)` | Version (`1`) |
| `[12, 20)` | `HashOffset` |
| `[20, 28)` | `SignatureOffset` |
| `[28, 36)` | Signature length |
| `[36, 68)` | SHA-256 root hash (32 raw bytes; signed as lowercase ASCII hex) |

## Local configuration

```toml
[plugins."io.containerd.differ.v1.erofs"]
  signed_dmverity_erofs = true  # default: false (new signed-layer ingestion)
  enable_dmverity = false      # local unsigned formatting is independent

[plugins."io.containerd.snapshotter.v1.erofs"]
  dmverity_mode = "auto"
```

Use the EROFS snapshotter and leave the EROFS mount handler and mount manager
enabled. If using the generic diff service, order `erofs` before `walking` in
`[plugins."io.containerd.service.v1.diff-service"]`. To prefer the signed child
of a mixed index, use the existing CRI runtime-platform setting in the active
containerd config.

```toml
[plugins."io.containerd.cri.v1.images".runtime_platforms.runc]
  platform = "linux(+erofs-signed)/amd64"
  snapshotter = "erofs"
```

Use the configured handler name and node architecture. This preference requires
CRI runtime-platform selection support.

| Layer | `dmverity_mode = "off"` | `dmverity_mode = "auto"` | `dmverity_mode = "on"` |
|---|---|---|---|
| Upstream unsigned native EROFS or tar-derived EROFS | Normal unsigned path | Use `.dmverity` sidecar if present | `.dmverity` sidecar is required |
| Signed native v1 (ingestion opted in) | Reject at mount | Signature-required mapping on activation | Same signature-required mapping |

## Unpack and mount verification

**At unpack:** The differ checks the descriptor's size and digest and validates
the layer layout. It does not check signature encoding or signer trust.

**At mount:** The handler creates a fresh read-only dm-verity mapper with
`root_hash_sig_key_desc`. The kernel verifies the signature when activating the
mapper. Before mounting, the handler confirms the mapper's identity and reads
the EROFS superblock through it. Missing kernel support, a rejected signature,
or a block verification error stops the mount.

**Kernel requirements:** Linux EROFS, loop and device-mapper support (including
`CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG`), device nodes, a usable thread keyring,
and a signer trusted by the kernel's dm-verity verification keyring. Containerd
does not install an IPE policy or enroll keys.

## Cached snapshots and rollback

- **Reopening a layer:** The local `.signed` marker makes a missing or damaged
  footer an error. Without the marker, containerd checks for both the footer
  and the dm-verity superblock; footer magic alone is not enough.
- **Reading signed layers:** Each signed layer mounts separately. The userspace
  EROFS fsview and merged fsmeta paths do not read signed layers as raw devices.
- **Replacing a task:** A new activation creates a fresh mapper, but retrying
  the same task ID can reuse an existing activation without comparing mount
  specs or rechecking the signature. Remove the old task and deactivate its
  mounts before replacing it under the same ID.
- **Rolling back:** Drain signed workloads before switching to a daemon
  without signed-layer support.

Signed-layer verification is not an image admission policy. Unsigned OCI
images remain supported, and ordinary EROFS and overlayfs paths are unchanged.

## ACL IPE audit fallback

When an IPE policy is active in audit mode, an eligible kernel signature
rejection can retry with block integrity verification only. The retry requires
successful cleanup of the first mapper. It does not verify signer trust;
missing kernel support and block verification errors still stop the mount.

## Mapper lifetime and crash recovery

Ordinary EROFS dm-verity mounts can share a mapper named by snapshot ID.
Each new signed-layer activation instead creates a private mapper so the
kernel checks the signature rather than reusing a mapper with the same root
hash. Strict activation must not reuse an integrity-only audit mapper.

If containerd crashes after creating a mapper but before mounting it, there
is no mount to look up. To recover, containerd records the mapper UUID in
`.signed-verity-uuid` in the mount target directory before creating the
mapper. Cleanup can then remove the orphan by UUID. Ordinary dm-verity keeps
its existing name-based cleanup.

The mount manager deletes the record with the activation directory after
successful teardown. If unmounting or mapper removal fails, it keeps the
record so garbage collection can retry.
