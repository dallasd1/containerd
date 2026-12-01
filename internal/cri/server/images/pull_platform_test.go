/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package images

import (
	"context"
	"testing"

	introspectionapi "github.com/containerd/containerd/api/services/introspection/v1"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/diff"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/images/imagetest"
	"github.com/containerd/containerd/v2/core/introspection"
	"github.com/containerd/containerd/v2/core/leases"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	crilabels "github.com/containerd/containerd/v2/internal/cri/labels"
	criopts "github.com/containerd/containerd/v2/internal/cri/opts"
	"github.com/containerd/containerd/v2/plugins/snapshots/native"
	"github.com/containerd/errdefs"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

func TestReopenImageWithPullPlatform(t *testing.T) {
	ctx := leases.WithLease(t.Context(), "test")
	cs := imagetest.NewContentStore(ctx, t)
	makeChild := func(platform ocispec.Platform, name string) (imagetest.Content, digest.Digest, digest.Digest) {
		t.Helper()
		layer := cs.Blob(ocispec.MediaTypeImageLayer, []byte(name)).Descriptor
		cfg := cs.JSONObject(ocispec.MediaTypeImageConfig, ocispec.Image{
			Platform: platform,
			RootFS:   ocispec.RootFS{Type: "layers", DiffIDs: []digest.Digest{layer.Digest}},
		}).Descriptor
		manifest := cs.JSONObject(ocispec.MediaTypeImageManifest, ocispec.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			Config:    cfg,
			Layers:    []ocispec.Descriptor{layer},
		})
		return imagetest.AddPlatform(manifest, platform), cfg.Digest, layer.Digest
	}
	standard := platforms.MustParse("linux/amd64")
	preferred := platforms.MustParse("linux(+example)/amd64")
	tar, tarCfg, tarLayer := makeChild(standard, "default")
	other, otherCfg, otherLayer := makeChild(preferred, "preferred")
	target := cs.JSONObject(ocispec.MediaTypeImageIndex, ocispec.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		Manifests: []ocispec.Descriptor{tar.Descriptor, other.Descriptor},
	}).Descriptor

	for _, tc := range []struct {
		name        string
		label       string
		wantConfig  digest.Digest
		wantDiffID  digest.Digest
		notSelected digest.Digest
	}{
		{"default", "", tarCfg, tarLayer, otherLayer},
		{"platform-from-pull", platforms.FormatAll(preferred), otherCfg, otherLayer, tarLayer},
		{name: "invalid-label", label: "linux(+)/amd64/not-a-platform"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh client and snapshotter see only the stored index, labels and
			// content. Creating the snapshot must unpack the same child as lookup.
			record := images.Image{Name: "example.com/pause:test", Target: target}
			if tc.label != "" {
				record.Labels = map[string]string{crilabels.ImagePlatformLabelKey: tc.label}
			}
			sn, err := native.NewSnapshotter(t.TempDir())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, sn.Close()) })
			cl, err := containerd.New("",
				containerd.WithDefaultPlatform(platforms.Only(standard)),
				containerd.WithServices(
					containerd.WithImageStore(&pullPlatformImageStore{record: record}),
					containerd.WithContentStore(cs.Store),
					containerd.WithSnapshotters(map[string]snapshots.Snapshotter{"native": sn}),
					containerd.WithDiffService(&pullPlatformDiffService{}),
					containerd.WithIntrospectionService(&pullPlatformIntrospection{}),
				),
			)
			require.NoError(t, err)

			image, err := GetImageWithPullPlatform(ctx, cl, record.Name)
			if tc.wantConfig == "" {
				require.ErrorContains(t, err, "get platform for image")
				return
			}
			require.NoError(t, err)
			cfg, err := image.Config(ctx)
			require.NoError(t, err)
			require.Equal(t, tc.wantConfig, cfg.Digest)

			c := &containers.Container{Snapshotter: "native"}
			require.NoError(t, criopts.WithNewSnapshot("sandbox", image, false)(ctx, cl, c))
			info, err := sn.Stat(ctx, c.SnapshotKey)
			require.NoError(t, err)
			require.Equal(t, tc.wantDiffID.String(), info.Parent)
			_, err = sn.Stat(ctx, tc.notSelected.String())
			require.ErrorIs(t, err, errdefs.ErrNotFound)
		})
	}
}

type pullPlatformImageStore struct {
	images.Store
	record images.Image
}

func (s *pullPlatformImageStore) Get(_ context.Context, ref string) (images.Image, error) {
	if ref != s.record.Name {
		return images.Image{}, errdefs.ErrNotFound
	}
	return s.record, nil
}

type pullPlatformDiffService struct {
	containerd.DiffService
}

func (*pullPlatformDiffService) Apply(_ context.Context, desc ocispec.Descriptor, _ []mount.Mount, _ ...diff.ApplyOpt) (ocispec.Descriptor, error) {
	return desc, nil
}

type pullPlatformIntrospection struct {
	introspection.Service
}

func (*pullPlatformIntrospection) Plugins(context.Context, ...string) (*introspectionapi.PluginsResponse, error) {
	return &introspectionapi.PluginsResponse{Plugins: []*introspectionapi.Plugin{{ID: "native"}}}, nil
}
