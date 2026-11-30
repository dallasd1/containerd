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

package usage

import (
	"context"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/images/imagetest"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/log/logtest"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestUsageCalculation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		target   imagetest.ContentCreator
		expected imagetest.ContentSizeCalculator
		opts     []Opt
	}{
		{
			name:     "simple",
			target:   imagetest.SimpleManifest(50),
			expected: imagetest.SizeOfManifest,
			opts:     []Opt{WithManifestUsage()},
		},
		{
			name:     "simpleIndex",
			target:   imagetest.SimpleIndex(5, 50),
			expected: imagetest.SizeOfContent,
		},
		{
			name:     "stripLayersManifestOnly",
			target:   imagetest.StripLayers(imagetest.SimpleIndex(3, 51)),
			expected: imagetest.SizeOfManifest,
			opts:     []Opt{WithManifestUsage()},
		},
		{
			name:     "stripLayers",
			target:   imagetest.StripLayers(imagetest.SimpleIndex(4, 60)),
			expected: imagetest.SizeOfContent,
		},
		{
			name: "manifestlimit",
			target: func(tc imagetest.ContentStore) imagetest.Content {
				return tc.Index(
					imagetest.AddPlatform(imagetest.SimpleManifest(5)(tc), ocispec.Platform{Architecture: "amd64", OS: "linux"}),
					imagetest.AddPlatform(imagetest.SimpleManifest(10)(tc), ocispec.Platform{Architecture: "arm64", OS: "linux"}),
				)
			},
			expected: func(t imagetest.Content) int64 { return imagetest.SizeOfManifest(imagetest.LimitChildren(t, 1)) },
			opts: []Opt{
				WithManifestLimit(platforms.Only(ocispec.Platform{Architecture: "amd64", OS: "linux"}), 1),
				WithManifestUsage(),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := logtest.WithT(context.Background(), t)

			cs := imagetest.NewContentStore(ctx, t)
			content := tc.target(cs)
			img := images.Image{
				Name:   tc.name,
				Target: content.Descriptor,
				Labels: content.Labels,
			}

			usage, err := CalculateImageUsage(ctx, img, cs, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}

			expected := tc.expected(content)

			if expected != usage {
				t.Fatalf("unexpected usage: %d, expected %d", usage, expected)
			}
		})
	}

}

type qualifiedReferenceSnapshotter struct {
	snapshots.Snapshotter
	key string
}

func (s *qualifiedReferenceSnapshotter) Usage(_ context.Context, key string) (snapshots.Usage, error) {
	s.key = key
	return snapshots.Usage{Size: 10}, nil
}

func TestUsageCalculationUsesSnapshotReference(t *testing.T) {
	for _, owner := range []string{"overlayfs", "config", "referrer"} {
		t.Run(owner, func(t *testing.T) {
			ctx := context.Background()
			cs := imagetest.NewContentStore(ctx, t)
			target := imagetest.SimpleManifest(50)(cs)

			ownerDigest := target.Children[0].Descriptor.Digest
			snapshotterName := "erofs"
			key := "dmverity-0123456789"
			refLabel := "containerd.io/gc.ref.snapshot.erofs/dmverity"
			switch owner {
			case "overlayfs":
				snapshotterName = "overlayfs"
				key = digest.FromString("plain snapshot").String()
				refLabel = "containerd.io/gc.ref.snapshot.overlayfs"
			case "referrer":
				referrer := cs.JSONObject(ocispec.MediaTypeImageManifest, ocispec.Manifest{
					MediaType: ocispec.MediaTypeImageManifest,
					Config:    ocispec.DescriptorEmptyJSON, Subject: &target.Descriptor,
				})
				ownerDigest = referrer.Descriptor.Digest
				refLabel += "-" + digest.FromString(key).Encoded()
				_, err := cs.Store.Update(ctx, content.Info{
					Digest: target.Descriptor.Digest,
					Labels: map[string]string{"containerd.io/gc.ref.content.dmverity": ownerDigest.String()},
				}, "labels.containerd.io/gc.ref.content.dmverity")
				if err != nil {
					t.Fatal(err)
				}
			}
			_, err := cs.Store.Update(ctx, content.Info{
				Digest: ownerDigest,
				Labels: map[string]string{refLabel: key},
			}, "labels."+refLabel)
			if err != nil {
				t.Fatal(err)
			}

			snapshotter := &qualifiedReferenceSnapshotter{}
			img := images.Image{Name: "snapshot-usage", Target: target.Descriptor}
			size, err := CalculateImageUsage(ctx, img, cs, WithSnapshotters(func(name string) snapshots.Snapshotter {
				if name != snapshotterName {
					t.Errorf("snapshotter lookup received %q, want %q", name, snapshotterName)
				}
				return snapshotter
			}))
			if err != nil {
				t.Fatal(err)
			}
			if snapshotter.key != key {
				t.Fatalf("snapshot usage used key %q, want %q", snapshotter.key, key)
			}
			if expected := imagetest.SizeOfContent(target) + 10; size != expected {
				t.Fatalf("unexpected usage: %d, expected %d", size, expected)
			}
		})
	}
}
