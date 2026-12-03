# Signed dm-verity EROFS

Unsigned dm-verity uses a hash tree to verify layer data as it is read, but does
not authenticate the tree's root hash. Signed dm-verity adds a publisher
signature over that root hash. The kernel verifies the signature against its
trusted keys when activating the device. That extends verification beyond
pull time: the kernel can detect changes to a layer stored on disk when it
is used, without pulling the image again.

Containerd uses its existing CRI runtime-handler platform settings and
`platform.os.features` on OCI index descriptors to select signed EROFS images.
A Kubernetes RuntimeClass can select a handler configured for
`linux(+erofs-signed)/amd64` and the `erofs` snapshotter.

The publisher adds a signed EROFS image to the OCI index without changing the
original tar image. The updated index gets a new digest, but nodes can still pull
from the same tag:

```text
Before: ordinary OCI index
  image:tag --> original index --> tar image (linux/amd64)

After: mixed OCI index
  image:tag --> new index
                |--> same tar image (linux/amd64)
                |    selected by ordinary runtimes
                `--> signed EROFS image (linux/amd64, platform.os.features = ["erofs-signed"])
                     selected by containerd if the `erofs-signed` feature is requested
```

The feature is a preference: if there is no matching signed image,
containerd selects the ordinary image.

Signed layers use the `application/vnd.erofs.layer.v1+dmverity` media type.
The format contains an uncompressed EROFS image padded to 4 KiB, a SHA-256
dm-verity superblock and hash tree, a detached DER PKCS#7 signature of the 64
lowercase ASCII hex characters of the root hash, and a 68-byte
`EROFSVS1` footer. Before mounting, containerd checks that dm-verity covers
the whole padded filesystem and reads its EROFS superblock through the
verified mapper.

## Layer byte layout

```text
0                  D                      H           S            F        EOF
| EROFS + padding  | dm-verity superblock | hash tree | PKCS#7 DER | footer |
```

Offsets are relative to the start of the blob:

- `D` (`HashOffset`): start of the dm-verity superblock, immediately after the
  padded EROFS data.
- `H`: start of the hash tree, one dm-verity hash block after `D`.
- `S` (`SignatureOffset`): start of the detached PKCS#7 signature.
- `F`: start of the 68-byte footer (`EOF - 68`).
- `EOF`: end of the blob.

Footer integers are little-endian:

| Bytes within footer | Field |
|---|---|
| `[0, 8)` | `EROFSVS1` magic |
| `[8, 12)` | Version (`1`) |
| `[12, 20)` | `HashOffset` |
| `[20, 28)` | `SignatureOffset` |
| `[28, 36)` | Signature length |
| `[36, 68)` | SHA-256 root hash (32 raw bytes) |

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
`[plugins."io.containerd.service.v1.diff-service"]`. To prefer the signed EROFS
image in a mixed index, use the existing CRI runtime-platform setting in the
active containerd config.

```toml
[plugins."io.containerd.cri.v1.images".runtime_platforms.runc]
  platform = "linux(+erofs-signed)/amd64"
  snapshotter = "erofs"
```

Use the configured handler name and node architecture. This preference requires
CRI runtime-platform selection support.

| Layer | `dmverity_mode = "off"` | `dmverity_mode = "auto"` | `dmverity_mode = "on"` |
|---|---|---|---|
| Unsigned native EROFS or tar-derived EROFS | Unsigned path | Use the `.dmverity` metadata file if present | The `.dmverity` metadata file is required |
| Signed native EROFS | Reject at mount | Signature-required mapping on activation | Same signature-required mapping |

## Unpack and mount verification

Both paths use the EROFS snapshotter. The unsigned path shown here is
tar-derived EROFS with local dm-verity enabled (`enable_dmverity = true`).
The `erofs-signed` OS feature guides image selection. The layer media type
determines how the EROFS differ unpacks each layer.

```mermaid
flowchart TD
    I["Mixed OCI index"]
    I -->|"Ordinary platform"| RP["CRI selects the tar image without the erofs-signed OS feature"]
    I -->|"Signed EROFS preference"| SP["CRI selects the EROFS image with the erofs-signed OS feature"]
    RP --> RF["Pull: Transfer or local pull fetches layers"]
    SP --> SF["Pull: Transfer or local pull fetches layers"]
    RF --> RU["Unpack: EROFS differ applies layer"]
    SF --> SU["Unpack: EROFS differ applies layer"]
    RU -->|"Write layer.erofs: convert tar and generate the verity tree"| RS["Commit EROFS snapshot"]
    SU -->|"Write layer.erofs: preserve the validated signed blob"| SS["Commit EROFS snapshot"]
    SS -.- M[".signed: empty marker file recording that the layer was unpacked as signed"]
    RS --> RO["Snapshotter: request a dm-verity mount with the .dmverity file"]
    SS --> SO["Snapshotter: inspect the cached layer and request a signed dm-verity mount"]
    RO --> RM["Mount manager: EROFS handler activates a dm-verity mapper"]
    SO --> SM["Mount manager: EROFS handler activates a signature-required dm-verity mapper"]
    RM --> W["Read-only EROFS lower layer with kernel block verification on read"]
    SM -->|"Kernel verifies the root-hash signature at activation"| W
    W --> C["Container root filesystem: use EROFS mounts as OverlayFS lowerdirs"]
```

In both paths shown, `layer.erofs` contains the verity superblock and hash
tree. The unsigned differ appends them at unpack, while the signed differ
preserves them from the publisher's blob.

| Difference | Unsigned dm-verity (tar-derived EROFS) | Signed dm-verity (native EROFS) |
|---|---|---|
| Who creates the verity tree? | The EROFS differ at unpack | The publisher before distribution |
| Where are the root hash and superblock offset? | The JSON file `layer.erofs.dmverity` | The `layer.erofs` footer, which also locates the embedded signature |
| What does the kernel verify? | Data blocks on read against the locally generated root hash | The root-hash signature at activation, then data blocks on read |
| Can a new activation reuse a mapper? | Can reuse the mapper for the same snapshot | Creates a private mapper so the kernel checks the signature |

Container and sandbox creation reuse the platform selection saved at pull.
If there is no matching signed EROFS image, CRI can select the tar image without
changing the snapshotter. Whether tar-derived layers get dm-verity is still
controlled by the ordinary EROFS configuration.

**At signed unpack:** The differ checks the descriptor's size and digest and
validates the layer layout. It does not check signature encoding or signer
trust.

**At signed mount:** The handler reads the dm-verity superblock and footer,
then passes the dm-verity parameters explicitly when creating a fresh read-only
mapper with `root_hash_sig_key_desc`. The kernel verifies the signature when
activating the mapper. Before mounting, the handler confirms the mapper's
identity and reads the EROFS superblock through it. If verification fails or
the kernel lacks support, the normal signed mount fails without selecting the
tar image.

**Kernel requirements:** Linux EROFS, loop and device-mapper support (including
`CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG`), device nodes, a usable thread keyring,
and a signer trusted by the kernel's dm-verity verification keyring.

## Cached Snapshots

- **Reopening a layer:** The snapshotter sees the cached file, not its original
  OCI layer media type. For example, an incomplete cache restore could leave
  the EROFS filesystem intact but `layer.erofs` missing its signed footer.
  Without `layer.erofs.signed`, the snapshotter can mistake that file for
  ordinary EROFS. With the marker still present, it rejects the layer instead.
  The empty marker records that the layer was unpacked as signed. It does not
  prove that the signature was verified. An intact signed layer can still be
  recognized without a marker by checking both the footer and the dm-verity
  superblock.
- **Reading signed layers:** Each signed layer mounts separately. The userspace
  EROFS fsview and merged fsmeta paths do not read signed layers as raw devices.
  Reading a layer directly would skip the signature check at mapper activation
  and the dm-verity block checks on read.

Signed-layer verification is not an image admission policy. Unsigned OCI
images remain supported, and ordinary EROFS and overlayfs paths are unchanged.

## Mapper lifetime and crash recovery

- Ordinary EROFS dm-verity mounts can share a mapper named by snapshot ID.
Each new signed-layer activation instead creates a private mapper so the
kernel checks the signature rather than reusing a mapper with the same root
hash. When a signature is required, containerd must not reuse a mapper
created without signature verification.
- If containerd crashes after creating a mapper but before mounting it, the
device can remain allocated with no mount for cleanup to find. Orphaned
mappers can accumulate, consuming kernel resources and potentially preventing
new mounts. To recover, containerd records the mapper UUID in
`.signed-verity-uuid` in the mount target directory before creating the mapper.
Cleanup can then remove the orphan without touching another mapper for the
same snapshot. Ordinary dm-verity keeps its existing name-based cleanup.
- The mount manager deletes the record with the activation directory after
successful teardown. If unmounting or mapper removal fails, it keeps the
record so garbage collection can retry.
