// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofssigned_test

import (
	"bytes"
	_ "crypto/sha512"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/containerd/containerd/v2/pkg/labels"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/plugins/content/local"
	erofsdiff "github.com/containerd/containerd/v2/plugins/diff/erofs"
	"github.com/containerd/errdefs"
	"github.com/klauspost/compress/zstd"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

// The public fixture uses an ephemeral test certificate and pinned producer
// tools. It has no private key; ingestion does not establish kernel trust.
func TestPrismNativeIngestion(t *testing.T) {
	fixture := os.Getenv("PRISM_NATIVE_EROFS_FIXTURE")
	if fixture == "" {
		fixture = "testdata/prism-native.erofs"
	}
	b, err := os.ReadFile(fixture)
	require.NoError(t, err)
	e, err := erofssigned.ReadLayout(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	for _, mode := range []string{"signed", "signed-sha512", "signed-with-legacy-formatting", "disabled", "plain", "zstd", "unknown", "unsigned", "unsigned-footer-magic"} {
		t.Run(mode, func(t *testing.T) {
			blob, mt := b, erofssigned.LayerMediaType
			algorithm := digest.Canonical
			plain := mode == "unsigned" || mode == "unsigned-footer-magic"
			switch mode {
			case "signed-sha512":
				algorithm = digest.SHA512
			case "plain":
				mt = images.MediaTypeErofsLayer
			case "zstd":
				w, err := zstd.NewWriter(nil)
				require.NoError(t, err)
				blob = w.EncodeAll(b, nil)
				w.Close()
				mt = "application/vnd.erofs.layer.v1+zstd"
			case "unknown":
				mt = erofssigned.LayerMediaType + "+zstd"
			case "unsigned":
				mt = images.MediaTypeErofsLayer
				blob = b[:e.HashOffset]
			case "unsigned-footer-magic":
				mt = images.MediaTypeErofsLayer
				// Add ordinary padding containing footer-looking bytes, but no
				// verity superblock, to the original standalone filesystem.
				blob = make([]byte, len(b))
				copy(blob, b[:e.HashOffset])
				copy(blob[len(blob)-erofssigned.FooterSize:], b[len(b)-erofssigned.FooterSize:])
			}
			store, err := local.NewStore(t.TempDir())
			require.NoError(t, err)
			ctx := t.Context()
			desc := ocispec.Descriptor{MediaType: mt, Digest: algorithm.FromBytes(blob), Size: int64(len(blob))}
			require.NoError(t, content.WriteBlob(ctx, store, desc.Digest.Encoded(), bytes.NewReader(blob), desc))
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".erofslayer"), nil, 0600))
			opts := []erofsdiff.DifferOpt{}
			if mode != "disabled" && mode != "unsigned-footer-magic" {
				opts = append(opts, erofsdiff.WithSignedDmverity())
			}
			if mode == "signed-with-legacy-formatting" {
				opts = append(opts, erofsdiff.WithDmverity())
			}
			result, err := erofsdiff.NewErofsDiffer(store, opts...).Apply(ctx, desc,
				[]mount.Mount{{Type: "bind", Source: filepath.Join(dir, "fs"), Options: []string{"rw", "rbind"}}})
			if mode != "signed" && mode != "signed-sha512" && mode != "signed-with-legacy-formatting" && !plain {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, desc, result)
			path := filepath.Join(dir, "layer.erofs")
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, blob, got, "native ingestion must preserve the complete producer blob")
			envelope, err := erofssigned.InspectLayout(path)
			require.NoError(t, err)
			if plain {
				require.Nil(t, envelope)
				require.NoFileExists(t, path+erofssigned.Marker)
			} else {
				require.Equal(t, e, envelope)
				require.FileExists(t, path+erofssigned.Marker)
			}
		})
	}
}

func TestNativeSignatureBytesOwnOrdinaryIdentity(t *testing.T) {
	b, err := os.ReadFile("testdata/prism-native.erofs")
	require.NoError(t, err)
	e, err := erofssigned.ReadLayout(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	changed := bytes.Clone(b)
	// This deliberately invalid signature tests identity, not authorization.
	changed[e.SignatureOffset+e.SignatureSize-1] ^= 1
	localStore, err := local.NewStore(t.TempDir())
	require.NoError(t, err)
	db, err := bolt.Open(filepath.Join(t.TempDir(), "metadata.db"), 0600, nil)
	require.NoError(t, err)
	mdb := metadata.NewDB(db, localStore, nil)
	t.Cleanup(func() { require.NoError(t, mdb.Close()) })
	ctx := namespaces.WithNamespace(t.Context(), "native-test")
	require.NoError(t, mdb.Init(ctx))
	store := mdb.ContentStore()
	var diffids []digest.Digest
	var layers []ocispec.Descriptor
	for _, blob := range [][]byte{b, changed} {
		desc := ocispec.Descriptor{MediaType: erofssigned.LayerMediaType, Digest: digest.FromBytes(blob), Size: int64(len(blob))}
		require.True(t, images.IsLayerType(desc.MediaType))
		require.NoError(t, content.WriteBlob(ctx, store, desc.Digest.Encoded(), bytes.NewReader(blob), desc))
		diffid, err := images.GetDiffID(ctx, store, desc)
		require.NoError(t, err)
		require.Equal(t, desc.Digest, diffid)
		info, err := store.Info(ctx, desc.Digest)
		require.NoError(t, err)
		require.Equal(t, diffid.String(), info.Labels[labels.LabelUncompressed])
		cached, err := images.GetDiffID(ctx, store, desc)
		require.NoError(t, err)
		require.Equal(t, diffid, cached)
		diffids = append(diffids, diffid)
		layers = append(layers, desc)
	}
	require.NotEqual(t, diffids[0], diffids[1])
	upper := digest.FromString("unchanged upper layer")
	require.NotEqual(t, identity.ChainID([]digest.Digest{diffids[0], upper}),
		identity.ChainID([]digest.Digest{diffids[1], upper}))
	require.NotEqual(t, identity.ChainID([]digest.Digest{digest.FromString("parent A"), diffids[0]}),
		identity.ChainID([]digest.Digest{digest.FromString("parent B"), diffids[0]}))

	writeBlob := func(mt string, blob []byte) ocispec.Descriptor {
		t.Helper()
		desc := ocispec.Descriptor{MediaType: mt, Digest: digest.FromBytes(blob), Size: int64(len(blob))}
		require.NoError(t, content.WriteBlob(ctx, store, desc.Digest.Encoded(), bytes.NewReader(blob), desc))
		return desc
	}
	shared := writeBlob("application/vnd.erofs.layer.v1", b[:e.HashOffset])
	imageStore := metadata.NewImageStore(mdb)
	for i, name := range []string{"old", "new"} {
		config, err := json.Marshal(ocispec.Image{
			RootFS: ocispec.RootFS{Type: "layers", DiffIDs: []digest.Digest{diffids[i], shared.Digest}},
		})
		require.NoError(t, err)
		configDesc := writeBlob(ocispec.MediaTypeImageConfig, config)
		manifest, err := json.Marshal(ocispec.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: ocispec.MediaTypeImageManifest,
			Config:    configDesc,
			Layers:    []ocispec.Descriptor{layers[i], shared},
		})
		require.NoError(t, err)
		target := writeBlob(ocispec.MediaTypeImageManifest, manifest)
		require.NoError(t, images.Dispatch(ctx, images.SetChildrenLabels(store, images.ChildrenHandler(store)), nil, target))
		img := images.Image{Name: name, Target: target}
		ids, err := img.RootFS(ctx, store, nil)
		require.NoError(t, err)
		require.Equal(t, []digest.Digest{diffids[i], shared.Digest}, ids)
		_, err = imageStore.Create(ctx, img)
		require.NoError(t, err)
	}
	_, err = mdb.GarbageCollect(ctx)
	require.NoError(t, err)
	for _, desc := range append(layers, shared) {
		_, err := store.Info(ctx, desc.Digest)
		require.NoError(t, err, "ordinary image ownership must retain both signature variants and shared layers")
	}
	require.NoError(t, imageStore.Delete(ctx, "old"))
	_, err = mdb.GarbageCollect(ctx)
	require.NoError(t, err)
	_, err = store.Info(ctx, layers[0].Digest)
	require.ErrorIs(t, err, errdefs.ErrNotFound)
	for _, desc := range []ocispec.Descriptor{layers[1], shared} {
		_, err := store.Info(ctx, desc.Digest)
		require.NoError(t, err)
	}
	require.NoError(t, imageStore.Delete(ctx, "new"))
	_, err = mdb.GarbageCollect(ctx)
	require.NoError(t, err)
	_, err = store.Info(ctx, shared.Digest)
	require.ErrorIs(t, err, errdefs.ErrNotFound)
}
