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

package erofs

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/mount"
	mountmanager "github.com/containerd/containerd/v2/core/mount/manager"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/containerd/containerd/v2/core/snapshots/testsuite"
	"github.com/containerd/containerd/v2/internal/dmverity"
	"github.com/containerd/containerd/v2/internal/erofsutils"
	"github.com/containerd/containerd/v2/internal/fsverity"
	"github.com/containerd/containerd/v2/pkg/archive/tartest"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/containerd/v2/plugins/content/local"
	erofsdiffer "github.com/containerd/containerd/v2/plugins/diff/erofs"
	erofsmount "github.com/containerd/containerd/v2/plugins/mount/erofs"
	"github.com/containerd/errdefs"
	"github.com/containerd/go-dmverity/pkg/verity"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	testFileContent       = "Hello, this is content for testing the EROFS Snapshotter!"
	testNestedFileContent = "Nested file content"
	testDmverityMetadata  = `{
  "roothash": "fedcba098765432109876543210987654321098765432109876543210987",
  "hashoffset": 4096
}`
)

func TestFailedSignedParentViewCanBeRetried(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "snapshots"), 0700))
	ms, err := storage.NewMetaStore(filepath.Join(root, "metadata.db"))
	require.NoError(t, err)
	s := &snapshotter{root: root, ms: ms, dmverityMode: "auto"}
	t.Cleanup(func() { require.NoError(t, s.Close()) })

	_, err = s.Prepare(ctx, "parent-active", "")
	require.NoError(t, err)
	var parentID string
	require.NoError(t, ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		var err error
		parentID, _, _, err = storage.GetInfo(ctx, "parent-active")
		return err
	}))
	rootHash := strings.Repeat("a", 64)
	signatureDigest := writeSignedArtifacts(t, s.layerBlobPath(parentID), rootHash)
	require.NoError(t, s.Commit(ctx, "parent", "parent-active", snapshots.WithLabels(map[string]string{
		"containerd.io/snapshot/erofs.dmverity.root-hash":        rootHash,
		"containerd.io/snapshot/erofs.dmverity.signature-digest": signatureDigest,
	})))

	_, err = s.View(ctx, "retry-view", "parent")
	require.ErrorContains(t, err, "requires signed dm-verity referrers")
	_, err = s.Stat(ctx, "retry-view")
	require.True(t, errdefs.IsNotFound(err), "failed view left a snapshot: %v", err)

	s.enableDmverityReferrers = true
	mounts, err := s.View(ctx, "retry-view", "parent")
	require.NoError(t, err)
	require.Len(t, mounts, 1)
	require.Contains(t, mounts[0].Options, "X-containerd.dmverity.root-hash="+rootHash)
}

// writeSignedArtifacts writes the files produced by the signed EROFS differ.
func writeSignedArtifacts(t *testing.T, layerBlob, rootHash string) string {
	t.Helper()
	signature := []byte("signature")
	require.NoError(t, os.WriteFile(layerBlob, []byte("layer"), 0600))
	require.NoError(t, os.WriteFile(dmverity.MetadataPath(layerBlob), []byte(fmt.Sprintf(`{"roothash":%q,"hashoffset":4096}`, rootHash)), 0600))
	require.NoError(t, os.WriteFile(dmverity.SignaturePath(layerBlob), signature, 0600))
	return digest.FromBytes(signature).String()
}

func TestCommitRequiresSignedArtifactsForSignedIdentity(t *testing.T) {
	rootHash := strings.Repeat("a", 64)
	signedLabels := func(signatureDigest string) map[string]string {
		return map[string]string{
			"containerd.io/snapshot/erofs.dmverity.root-hash":        rootHash,
			"containerd.io/snapshot/erofs.dmverity.signature-digest": signatureDigest,
		}
	}
	validDigest := digest.FromBytes([]byte("signature")).String()

	for _, tc := range []struct {
		name         string
		prepareLabel bool
		walking      bool
		commitLabels map[string]string
		write        func(t *testing.T, s *snapshotter, id string)
		wantErr      string
	}{
		{
			// Walking differ: upperdir only, no signed EROFS blob.
			name:         "walking upperdir with signed commit labels",
			walking:      true,
			commitLabels: signedLabels(validDigest),
			write: func(t *testing.T, s *snapshotter, id string) {
				require.NoError(t, os.WriteFile(filepath.Join(s.upperPath(id), "file"), []byte("data"), 0600))
			},
			wantErr: "was not applied by a signed EROFS differ",
		},
		{
			name:         "walking upperdir with signed prepare and commit labels",
			walking:      true,
			prepareLabel: true,
			commitLabels: signedLabels(validDigest),
			write: func(t *testing.T, s *snapshotter, id string) {
				require.NoError(t, os.WriteFile(filepath.Join(s.upperPath(id), "file"), []byte("data"), 0600))
			},
			wantErr: "was not applied by a signed EROFS differ",
		},
		{
			name:         "signed prepare committed without signed labels",
			walking:      true,
			prepareLabel: true,
			write: func(t *testing.T, s *snapshotter, id string) {
				require.NoError(t, os.WriteFile(filepath.Join(s.upperPath(id), "file"), []byte("data"), 0600))
			},
			wantErr: "commit identity differs",
		},
		{
			name:         "signed prepare committed with another signature",
			prepareLabel: true,
			commitLabels: signedLabels(digest.FromString("other").String()),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), rootHash)
			},
			wantErr: "commit identity differs",
		},
		{
			name:         "missing signature",
			commitLabels: signedLabels(validDigest),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), rootHash)
				require.NoError(t, os.Remove(dmverity.SignaturePath(s.layerBlobPath(id))))
			},
			wantErr: "open signature file",
		},
		{
			name:         "empty signature",
			commitLabels: signedLabels(digest.FromBytes(nil).String()),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), rootHash)
				require.NoError(t, os.WriteFile(dmverity.SignaturePath(s.layerBlobPath(id)), nil, 0600))
			},
			wantErr: "signature file cannot be empty",
		},
		{
			name:         "oversized signature",
			commitLabels: signedLabels(digest.FromBytes(make([]byte, verity.MaxSignatureSize+1)).String()),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), rootHash)
				require.NoError(t, os.WriteFile(dmverity.SignaturePath(s.layerBlobPath(id)), make([]byte, verity.MaxSignatureSize+1), 0600))
			},
			wantErr: "exceeds maximum size",
		},
		{
			// Ordinary EROFS differ: layer blob without signed payloads.
			name:         "ordinary erofs blob without signed artifacts",
			commitLabels: signedLabels(validDigest),
			write: func(t *testing.T, s *snapshotter, id string) {
				require.NoError(t, os.WriteFile(s.layerBlobPath(id), []byte("layer"), 0600))
			},
			wantErr: "invalid signed artifacts",
		},
		{
			name:         "mismatched root hash",
			commitLabels: signedLabels(validDigest),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), strings.Repeat("b", 64))
			},
			wantErr: "does not match signed identity",
		},
		{
			name:         "mismatched signature",
			commitLabels: signedLabels(digest.FromString("other").String()),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), rootHash)
			},
			wantErr: "does not match signed identity",
		},
		{
			name:         "valid signed artifacts",
			prepareLabel: true,
			commitLabels: signedLabels(validDigest),
			write: func(t *testing.T, s *snapshotter, id string) {
				writeSignedArtifacts(t, s.layerBlobPath(id), rootHash)
			},
		},
		{
			name: "unsigned erofs blob",
			write: func(t *testing.T, s *snapshotter, id string) {
				require.NoError(t, os.WriteFile(s.layerBlobPath(id), []byte("layer"), 0600))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(root, "snapshots"), 0700))
			ms, err := storage.NewMetaStore(filepath.Join(root, "metadata.db"))
			require.NoError(t, err)
			s := &snapshotter{root: root, ms: ms, dmverityMode: "auto", enableDmverityReferrers: true}
			t.Cleanup(func() { require.NoError(t, s.Close()) })

			var prepareOpts []snapshots.Opt
			if tc.prepareLabel {
				prepareOpts = append(prepareOpts, snapshots.WithLabels(signedLabels(validDigest)))
			}
			_, err = s.Prepare(ctx, "active", "", prepareOpts...)
			require.NoError(t, err)
			var id string
			require.NoError(t, ms.WithTransaction(ctx, false, func(ctx context.Context) error {
				id, _, _, err = storage.GetInfo(ctx, "active")
				return err
			}))
			tc.write(t, s, id)

			evaluations := 0
			commitOpts := []snapshots.Opt{func(*snapshots.Info) error {
				evaluations++
				return nil
			}}
			if tc.commitLabels != nil {
				commitOpts = append(commitOpts, snapshots.WithLabels(tc.commitLabels))
			}
			err = s.Commit(ctx, "committed", "active", commitOpts...)
			require.Equal(t, 1, evaluations, "commit opts must be evaluated once")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				_, err = s.Stat(ctx, "committed")
				require.True(t, errdefs.IsNotFound(err), "rejected commit created a snapshot: %v", err)
				if tc.walking {
					_, err = os.Stat(s.layerBlobPath(id))
					require.True(t, os.IsNotExist(err), "rejected walking commit converted the upperdir")
				}
				return
			}
			require.NoError(t, err)
			info, err := s.Stat(ctx, "committed")
			require.NoError(t, err)
			require.Equal(t, tc.commitLabels, nilIfEmpty(info.Labels))
		})
	}
}

func nilIfEmpty(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	return labels
}

func TestSignedReferrersRejectDmverityOff(t *testing.T) {
	_, err := NewSnapshotter(t.TempDir(), WithDmverityReferrers(), WithDmverityMode("off"))
	require.ErrorContains(t, err, "enable_dmverity_referrers requires dmverity_mode")
}

func newSnapshotter(t *testing.T, opts ...Opt) func(ctx context.Context, root string) (snapshots.Snapshotter, func() error, error) {
	_, err := exec.LookPath("mkfs.erofs")
	if err != nil {
		t.Skipf("could not find mkfs.erofs: %v", err)
	}

	if !FindErofs() {
		t.Skip("check for erofs kernel support failed, skipping test")
	}
	return func(ctx context.Context, root string) (snapshots.Snapshotter, func() error, error) {
		snapshotter, err := NewSnapshotter(root, opts...)
		if err != nil {
			return nil, nil, err
		}

		return snapshotter, func() error { return snapshotter.Close() }, nil
	}
}

func testMount(t *testing.T, scratchFile string) error {
	root := t.TempDir()
	m := []mount.Mount{
		{
			Type:    "ext4",
			Source:  scratchFile,
			Options: []string{"loop", "direct-io", "sync"},
		},
	}

	if err := mount.All(m, root); err != nil {
		return fmt.Errorf("failed to mount device %s: %w", scratchFile, err)
	}

	if err := os.Remove(filepath.Join(root, "lost+found")); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(root, "work"), 0755); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(root, "upper"), 0755); err != nil {
		return err
	}
	return mount.UnmountAll(root, 0)
}

func TestErofs(t *testing.T) {
	testutil.RequiresRoot(t)
	testsuite.SnapshotterSuite(t, "erofs", newSnapshotter(t))
}

func TestErofsWithQuota(t *testing.T) {
	testutil.RequiresRoot(t)
	testsuite.SnapshotterSuite(t, "erofs", newSnapshotter(t, WithDefaultSize(16*1024*1024)))
}

func TestGetCleanupDirectoriesSkipsSnapshotTempDirs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	snapshotDir := filepath.Join(root, "snapshots")
	require.NoError(t, os.Mkdir(snapshotDir, 0700))

	ms, err := storage.NewMetaStore(filepath.Join(root, "metadata.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ms.Close()) })
	s := &snapshotter{root: root, ms: ms}

	_, err = os.MkdirTemp(snapshotDir, snapshotTempDirPrefix)
	require.NoError(t, err)
	orphanDir := filepath.Join(snapshotDir, "orphan")
	require.NoError(t, os.Mkdir(orphanDir, 0700))
	require.NoError(t, ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, "existing", "")
		return err
	}))

	var cleanup []string
	require.NoError(t, ms.WithTransaction(ctx, true, func(ctx context.Context) error {
		cleanup, err = s.getCleanupDirectories(ctx)
		return err
	}))
	assert.Equal(t, []string{orphanDir}, cleanup)
}

// TestSyncDir checks that a snapshot directory holding files and
// subdirectories can be synced, and that a directory that cannot be read
// returns an error instead of being skipped.
func TestSyncDir(t *testing.T) {
	root := t.TempDir()
	snapshotDir := filepath.Join(root, "snapshots", "1")
	require.NoError(t, os.MkdirAll(filepath.Join(snapshotDir, "fs"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(snapshotDir, "layer.erofs"), []byte("erofs"), 0644))

	require.NoError(t, syncDir(snapshotDir))

	err := syncDir(filepath.Join(root, "snapshots", "missing"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestErofsFsverity(t *testing.T) {
	testutil.RequiresRoot(t)
	ctx := context.Background()

	root := t.TempDir()

	// Skip if fsverity is not supported
	supported, err := fsverity.IsSupported(root)
	if !supported || err != nil {
		t.Skip("fsverity not supported, skipping test")
	}

	// Create snapshotter with fsverity enabled
	s, err := NewSnapshotter(root, WithFsverity())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Create a test snapshot
	key := "test-snapshot"
	mounts, err := s.Prepare(ctx, key, "")
	if err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(root, key)
	if err := os.MkdirAll(target, 0755); err != nil {
		t.Fatal(err)
	}
	if err := mount.All(mounts, target); err != nil {
		t.Fatal(err)
	}
	defer testutil.Unmount(t, target)

	// Write test data
	if err := os.WriteFile(filepath.Join(target, "foo"), []byte("test data"), 0777); err != nil {
		t.Fatal(err)
	}

	// Commit the snapshot
	commitKey := "test-commit"
	if err := s.Commit(ctx, commitKey, key); err != nil {
		t.Fatal(err)
	}

	snap := s.(*snapshotter)

	// Get the internal ID from the snapshotter
	var id string
	if err := snap.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		id, _, _, err = storage.GetInfo(ctx, commitKey)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Verify fsverity is enabled on the EROFS layer

	layerPath := snap.layerBlobPath(id)

	enabled, err := fsverity.IsEnabled(layerPath)
	if err != nil {
		t.Fatalf("Failed to check fsverity status: %v", err)
	}
	if !enabled {
		t.Fatal("Expected fsverity to be enabled on committed layer")
	}

	// Try to modify the layer file directly (should fail)
	if err := os.WriteFile(layerPath, []byte("tampered data"), 0666); err == nil {
		t.Fatal("Expected direct write to fsverity-enabled layer to fail")
	}
}

func TestErofsDifferWithTarIndexMode(t *testing.T) {
	testutil.RequiresRoot(t)
	ctx := context.Background()

	if !FindErofs() {
		t.Skip("check for erofs kernel support failed, skipping test")
	}

	// Check if mkfs.erofs supports tar index mode
	supported, err := erofsutils.SupportGenerateFromTar()
	if err != nil || !supported {
		t.Skip("mkfs.erofs does not support tar mode, skipping tar index test")
	}

	tempDir := t.TempDir()

	// Create content store for the differ
	contentStore, err := local.NewStore(filepath.Join(tempDir, "content"))
	if err != nil {
		t.Fatal(err)
	}

	// Create EROFS differ with tar index mode enabled
	differ := erofsdiffer.NewErofsDiffer(contentStore, erofsdiffer.WithTarIndexMode())

	// Create EROFS snapshotter
	snapshotRoot := filepath.Join(tempDir, "snapshots")
	s, err := NewSnapshotter(snapshotRoot)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })

	// Create test tar content
	tarReader := createTestTarContent()
	defer tarReader.Close()

	// Read the tar content into a buffer for digest calculation and writing
	tarContent, err := io.ReadAll(tarReader)
	if err != nil {
		t.Fatal(err)
	}

	// Write tar content to content store
	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayerGzip,
		Digest:    digest.FromBytes(tarContent),
		Size:      int64(len(tarContent)),
	}

	writer, err := contentStore.Writer(ctx,
		content.WithRef("test-layer"),
		content.WithDescriptor(desc))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := writer.Write(tarContent); err != nil {
		writer.Close()
		t.Fatal(err)
	}

	if err := writer.Commit(ctx, desc.Size, desc.Digest); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	writer.Close()

	// Prepare a snapshot using the snapshotter
	snapshotKey := "test-snapshot"
	mounts, err := s.Prepare(ctx, snapshotKey, "")
	if err != nil {
		t.Fatal(err)
	}

	// Apply the tar content using the EROFS differ with tar index mode
	appliedDesc, err := differ.Apply(ctx, desc, mounts)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("Applied layer using EROFS differ with tar index mode:")
	t.Logf("  Original: %s (%d bytes)", desc.Digest, desc.Size)
	t.Logf("  Applied:  %s (%d bytes)", appliedDesc.Digest, appliedDesc.Size)
	t.Logf("  MediaType: %s", appliedDesc.MediaType)

	// Commit the snapshot to finalize the EROFS layer creation
	commitKey := "test-commit"
	if err := s.Commit(ctx, commitKey, snapshotKey); err != nil {
		t.Fatal(err)
	}

	// Get the internal snapshot ID to check the EROFS layer file
	snap := s.(*snapshotter)
	var id string
	if err := snap.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		id, _, _, err = storage.GetInfo(ctx, commitKey)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Verify the EROFS layer file was created
	layerPath := snap.layerBlobPath(id)
	if _, err := os.Stat(layerPath); err != nil {
		t.Fatalf("EROFS layer file should exist: %v", err)
	}

	// Verify the layer file is not empty
	stat, err := os.Stat(layerPath)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Size() == 0 {
		t.Fatal("EROFS layer file should not be empty")
	}

	t.Logf("EROFS layer file created with tar index mode: %s (%d bytes)", layerPath, stat.Size())

	// Create a view to verify the content
	viewKey := "test-view"
	viewMounts, err := s.View(ctx, viewKey, commitKey)
	if err != nil {
		t.Fatal(err)
	}

	viewTarget := filepath.Join(tempDir, viewKey)
	if err := os.MkdirAll(viewTarget, 0755); err != nil {
		t.Fatal(err)
	}
	if err := mount.All(viewMounts, viewTarget); err != nil {
		t.Fatal(err)
	}
	defer testutil.Unmount(t, viewTarget)

	// Verify we can read the original test data
	testData, err := os.ReadFile(filepath.Join(viewTarget, "test-file.txt"))
	if err != nil {
		t.Fatal(err)
	}
	expected := testFileContent
	if string(testData) != expected {
		t.Fatalf("Expected %q, got %q", expected, string(testData))
	}

	// Verify nested file
	nestedData, err := os.ReadFile(filepath.Join(viewTarget, "testdir", "nested.txt"))
	if err != nil {
		t.Fatal(err)
	}
	expectedNested := testNestedFileContent
	if string(nestedData) != expectedNested {
		t.Fatalf("Expected %q, got %q", expectedNested, string(nestedData))
	}

	t.Logf("Successfully verified EROFS Snapshotter using the differ with tar index mode")
}

// Helper function to create test tar content using tartest
func createTestTarContent() io.ReadCloser {
	// Create a tar context with current time for consistency
	tc := tartest.TarContext{}.WithModTime(time.Now())

	// Create the tar with our test files and directories
	tarWriter := tartest.TarAll(
		tc.File("test-file.txt", []byte(testFileContent), 0644),
		tc.Dir("testdir", 0755),
		tc.File("testdir/nested.txt", []byte(testNestedFileContent), 0644),
	)

	// Return the tar as a ReadCloser
	return tartest.TarFromWriterTo(tarWriter)
}

// Helper to create a dm-verity metadata file for testing
func createDmverityMetadata(t *testing.T, layerBlob string) {
	t.Helper()
	metadataPath := layerBlob + ".dmverity"
	err := os.WriteFile(metadataPath, []byte(testDmverityMetadata), 0644)
	require.NoError(t, err)
	t.Cleanup(func() { os.Remove(metadataPath) })
}

// Helper to create a test layer blob file
func createTestLayerBlob(t *testing.T, dir string) string {
	t.Helper()
	layerBlob := filepath.Join(dir, "layer.erofs")
	err := os.WriteFile(layerBlob, []byte{}, 0644)
	require.NoError(t, err)
	return layerBlob
}

// TestCreateErofsMount tests mount creation without dm-verity
func TestCreateErofsMount(t *testing.T) {
	tmpDir := t.TempDir()
	layerBlob := createTestLayerBlob(t, tmpDir)

	s := &snapshotter{
		root:         tmpDir,
		dmverityMode: "off",
	}

	t.Run("creates regular erofs mount", func(t *testing.T) {
		m, err := s.createErofsMount(layerBlob, nil)
		require.NoError(t, err)

		assert.Equal(t, "erofs", m.Type)
		assert.Equal(t, layerBlob, m.Source)
		// No X-containerd.dmverity option needed since no .dmverity metadata exists
		assert.Equal(t, []string{"ro", "loop"}, m.Options)
	})

	t.Run("always returns erofs mount type", func(t *testing.T) {
		s.dmverityMode = "on"
		createDmverityMetadata(t, layerBlob)

		m, err := s.createErofsMount(layerBlob, nil)
		require.NoError(t, err)
		// Mount type is always "erofs" - dm-verity detection happens in mount handler
		assert.Equal(t, "erofs", m.Type)
		assert.Equal(t, layerBlob, m.Source)
		assert.Contains(t, m.Options, "ro")
		assert.Contains(t, m.Options, "loop")
	})

	t.Run("mode off skips dm-verity even when metadata exists", func(t *testing.T) {
		metadataFile := layerBlob + ".dmverity"
		metadataContent := `{
  "roothash": "fedcba098765432109876543210987654321098765432109876543210987",
  "hashoffset": 4096
}`
		require.NoError(t, os.WriteFile(metadataFile, []byte(metadataContent), 0644))

		s.dmverityMode = "off"

		m, err := s.createErofsMount(layerBlob, nil)
		require.NoError(t, err)

		assert.Equal(t, "erofs", m.Type)
		assert.Equal(t, layerBlob, m.Source)
		// mode "off" skips dm-verity entirely - no dm-verity option in mount options
		for _, opt := range m.Options {
			assert.NotContains(t, opt, "X-containerd.dmverity=")
		}
	})
}

// TestDmverityEndToEnd tests the full workflow: differ creates dm-verity layer,
// snapshotter mounts it via mount manager, and cleanup on removal
func TestDmverityEndToEnd(t *testing.T) {
	testutil.RequiresRoot(t)

	supported, err := dmverity.IsSupported()
	if err != nil || !supported {
		t.Skip("dm-verity is not supported on this system")
	}

	t.Run("with regular mode", func(t *testing.T) {
		testDmverityEndToEndWithMode(t, false)
	})

	tarSupported, err := erofsutils.SupportGenerateFromTar()
	if err == nil && tarSupported {
		t.Run("with tar index mode", func(t *testing.T) {
			testDmverityEndToEndWithMode(t, true)
		})
	} else {
		t.Logf("Skipping tar index mode test: mkfs.erofs does not support tar mode")
	}
}

func testDmverityEndToEndWithMode(t *testing.T, useTarIndex bool) {
	ctx := context.Background()
	ctx = namespaces.WithNamespace(ctx, "test")
	tempDir := t.TempDir()

	metadb := filepath.Join(tempDir, "mounts.db")
	db, err := bolt.Open(metadb, 0600, nil)
	require.NoError(t, err)
	defer db.Close()

	mountTargetDir := filepath.Join(tempDir, "mount-manager")
	mgr, err := mountmanager.NewManager(db, mountTargetDir,
		mountmanager.WithMountHandler("erofs", erofsmount.NewErofsMountHandler()))
	require.NoError(t, err)

	contentStore, err := local.NewStore(filepath.Join(tempDir, "content"))
	require.NoError(t, err)

	var differOpts []erofsdiffer.DifferOpt
	differOpts = append(differOpts, erofsdiffer.WithDmverity())
	if useTarIndex {
		differOpts = append(differOpts, erofsdiffer.WithTarIndexMode())
	}
	differ := erofsdiffer.NewErofsDiffer(contentStore, differOpts...)

	snapshotRoot := filepath.Join(tempDir, "snapshots")
	sn, err := NewSnapshotter(snapshotRoot, WithDmverityMode("on"))
	require.NoError(t, err)
	defer sn.Close()

	s := sn.(*snapshotter)

	tarReader := createTestTarContent()
	defer tarReader.Close()

	tarContent, err := io.ReadAll(tarReader)
	require.NoError(t, err)

	desc := ocispec.Descriptor{
		MediaType: ocispec.MediaTypeImageLayerGzip,
		Digest:    digest.FromBytes(tarContent),
		Size:      int64(len(tarContent)),
	}

	writer, err := contentStore.Writer(ctx,
		content.WithRef("test-layer"),
		content.WithDescriptor(desc))
	require.NoError(t, err)

	_, err = writer.Write(tarContent)
	require.NoError(t, err)

	err = writer.Commit(ctx, desc.Size, desc.Digest)
	require.NoError(t, err)
	writer.Close()

	// Prepare snapshot
	snapshotKey := "test-snapshot"
	mounts, err := sn.Prepare(ctx, snapshotKey, "")
	require.NoError(t, err)

	_, err = differ.Apply(ctx, desc, mounts)
	require.NoError(t, err)

	commitKey := "test-commit"
	err = sn.Commit(ctx, commitKey, snapshotKey)
	require.NoError(t, err)

	var snapshotID string
	err = s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		var err error
		snapshotID, _, _, err = storage.GetInfo(ctx, commitKey)
		return err
	})
	require.NoError(t, err)

	// Differ should create .dmverity metadata alongside layer
	layerPath := s.layerBlobPath(snapshotID)
	metadataPath := layerPath + ".dmverity"

	metadataData, err := os.ReadFile(metadataPath)
	require.NoError(t, err, ".dmverity file should exist")
	require.NotEmpty(t, metadataData, "metadata should not be empty")

	viewKey := "test-view"
	viewMounts, err := sn.View(ctx, viewKey, commitKey)
	require.NoError(t, err)

	// Mount handler (not snapshotter) activates dm-verity
	require.Len(t, viewMounts, 1)
	assert.Equal(t, "erofs", viewMounts[0].Type)
	assert.Contains(t, viewMounts[0].Options, "ro")
	assert.Contains(t, viewMounts[0].Options, "loop")

	viewTarget := filepath.Join(tempDir, "view-mount")
	require.NoError(t, os.MkdirAll(viewTarget, 0755))

	mountID := "test-view-mount"
	activateInfo, err := mgr.Activate(ctx, mountID, viewMounts)
	require.NoError(t, err)

	// EROFS handler mounts directly, check Active mounts for the actual mount point
	require.Len(t, activateInfo.Active, 1, "should have one active mount from EROFS handler")
	actualMountPoint := activateInfo.Active[0].MountPoint
	require.NotEmpty(t, actualMountPoint, "mount point should be set by EROFS handler")

	testData, err := os.ReadFile(filepath.Join(actualMountPoint, "test-file.txt"))
	require.NoError(t, err, "should be able to read test file from dm-verity mount")
	assert.Equal(t, testFileContent, string(testData))

	nestedData, err := os.ReadFile(filepath.Join(actualMountPoint, "testdir", "nested.txt"))
	require.NoError(t, err, "should be able to read nested file from dm-verity mount")
	assert.Equal(t, testNestedFileContent, string(nestedData))

	err = mgr.Deactivate(ctx, mountID)
	require.NoError(t, err)

	err = sn.Remove(ctx, viewKey)
	require.NoError(t, err)

	err = sn.Remove(ctx, commitKey)
	require.NoError(t, err)

	err = s.ms.WithTransaction(ctx, false, func(ctx context.Context) error {
		_, err := storage.GetSnapshot(ctx, commitKey)
		return err
	})
	assert.Error(t, err, "snapshot should be removed from metadata")
}

// TestDmverityModeValidation tests dm-verity mode validation during snapshotter creation
func TestDmverityModeValidation(t *testing.T) {
	testutil.RequiresRoot(t)
	tmpDir := t.TempDir()

	t.Run("rejects invalid dmverity mode", func(t *testing.T) {
		_, err := NewSnapshotter(tmpDir, WithDmverityMode("invalid-mode"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid dmverity_mode")
		assert.Contains(t, err.Error(), `must be "auto", "on", or "off"`)
	})

	t.Run("accepts valid auto mode", func(t *testing.T) {
		root := filepath.Join(tmpDir, "auto")
		s, err := NewSnapshotter(root, WithDmverityMode("auto"))
		require.NoError(t, err)
		assert.NotNil(t, s)
		s.Close()
	})

	t.Run("accepts valid on mode when dm-verity is supported", func(t *testing.T) {
		supported, err := dmverity.IsSupported()
		if err != nil || !supported {
			t.Skip("dm-verity not supported, skipping")
		}

		root := filepath.Join(tmpDir, "on")
		s, err := NewSnapshotter(root, WithDmverityMode("on"))
		require.NoError(t, err)
		assert.NotNil(t, s)
		s.Close()
	})

	t.Run("accepts valid off mode", func(t *testing.T) {
		root := filepath.Join(tmpDir, "off")
		s, err := NewSnapshotter(root, WithDmverityMode("off"))
		require.NoError(t, err)
		assert.NotNil(t, s)
		s.Close()
	})

	t.Run("defaults to auto mode when not specified", func(t *testing.T) {
		root := filepath.Join(tmpDir, "default")
		s, err := NewSnapshotter(root)
		require.NoError(t, err)
		snap := s.(*snapshotter)
		assert.Equal(t, "auto", snap.dmverityMode)
		s.Close()
	})
}

// TestApplyDmverityPolicy tests the dm-verity policy application logic
func TestApplyDmverityPolicy(t *testing.T) {
	testutil.RequiresRoot(t)
	tmpDir := t.TempDir()
	layerBlob := createTestLayerBlob(t, tmpDir)

	t.Run("mode on requires metadata to exist", func(t *testing.T) {
		s := &snapshotter{
			dmverityMode: "on",
		}

		_, err := s.applyDmverityPolicy(layerBlob)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "dm-verity mode is 'on' but .dmverity metadata not found")
		assert.Contains(t, err.Error(), "layer was created before dm-verity was enabled")
	})

	t.Run("mode auto returns empty string when no metadata", func(t *testing.T) {
		s := &snapshotter{
			dmverityMode: "auto",
		}

		opt, err := s.applyDmverityPolicy(layerBlob)
		require.NoError(t, err)
		assert.Empty(t, opt)
	})

	t.Run("mode off returns empty string when metadata exists", func(t *testing.T) {
		createDmverityMetadata(t, layerBlob)

		s := &snapshotter{
			dmverityMode: "off",
		}

		opt, err := s.applyDmverityPolicy(layerBlob)
		require.NoError(t, err)
		assert.Empty(t, opt)
	})

	t.Run("mode on returns metadata path when metadata exists", func(t *testing.T) {
		createDmverityMetadata(t, layerBlob)

		s := &snapshotter{
			dmverityMode: "on",
		}

		opt, err := s.applyDmverityPolicy(layerBlob)
		require.NoError(t, err)
		expectedPath := layerBlob + ".dmverity"
		assert.Equal(t, "X-containerd.dmverity="+expectedPath, opt)
	})

	t.Run("mode auto returns metadata path when metadata exists", func(t *testing.T) {
		createDmverityMetadata(t, layerBlob)

		s := &snapshotter{
			dmverityMode: "auto",
		}

		opt, err := s.applyDmverityPolicy(layerBlob)
		require.NoError(t, err)
		expectedPath := layerBlob + ".dmverity"
		assert.Equal(t, "X-containerd.dmverity="+expectedPath, opt)
	})
}

func TestMountFsMeta(t *testing.T) {
	root := t.TempDir()
	s := &snapshotter{root: root}

	parents := []string{"p0", "p1", "p2"}
	for _, id := range parents {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "snapshots", id), 0755))
	}

	writeMeta := func(t *testing.T, id string, contents []byte) {
		t.Helper()
		require.NoError(t, os.WriteFile(s.fsMetaPath(id), contents, 0644))
	}
	removeMeta := func(t *testing.T, id string) {
		t.Helper()
		err := os.Remove(s.fsMetaPath(id))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}

	snap := storage.Snapshot{ParentIDs: parents}

	t.Run("missing fsmeta returns false", func(t *testing.T) {
		for _, id := range parents {
			removeMeta(t, id)
		}
		_, ok := s.mountFsMeta(snap, 0)
		assert.False(t, ok)
	})

	t.Run("empty fsmeta returns false", func(t *testing.T) {
		writeMeta(t, "p0", nil)
		t.Cleanup(func() { removeMeta(t, "p0") })

		_, ok := s.mountFsMeta(snap, 0)
		assert.False(t, ok)
	})

	t.Run("non-empty fsmeta on top parent returns mount with all device options", func(t *testing.T) {
		writeMeta(t, "p0", []byte("merged"))
		t.Cleanup(func() { removeMeta(t, "p0") })

		m, ok := s.mountFsMeta(snap, 0)
		require.True(t, ok)
		assert.Equal(t, "erofs", m.Type)
		assert.Equal(t, s.fsMetaPath("p0"), m.Source)
		// Devices appended in reverse parent order from len-1 down to id.
		assert.Equal(t, []string{
			"ro", "loop",
			"device=" + s.layerBlobPath("p2"),
			"device=" + s.layerBlobPath("p1"),
			"device=" + s.layerBlobPath("p0"),
		}, m.Options)
	})

	t.Run("non-empty fsmeta on intermediate parent only references parents at or below id", func(t *testing.T) {
		writeMeta(t, "p1", []byte("merged"))
		t.Cleanup(func() { removeMeta(t, "p1") })

		m, ok := s.mountFsMeta(snap, 1)
		require.True(t, ok)
		assert.Equal(t, s.fsMetaPath("p1"), m.Source)
		assert.Equal(t, []string{
			"ro", "loop",
			"device=" + s.layerBlobPath("p2"),
			"device=" + s.layerBlobPath("p1"),
		}, m.Options)
	})
}

// TestMountsWithMergedFsMeta covers s.mounts()'s assembly of the overlay
// lowerdir when a merged fsmeta is present on a parent below the top of the
// chain, i.e. one or more plain (non-merged) layers are stacked on top of a
// merged fsmeta lower.
func TestMountsWithMergedFsMeta(t *testing.T) {
	root := t.TempDir()
	s := &snapshotter{root: root}

	// Chain (top to bottom): p0, p1, p2, p3. A merged fsmeta is only
	// present for p2, flattening the sub-chain [p2, p3]. p0 and p1 are
	// plain layers stacked on top of that merged base.
	parents := []string{"p0", "p1", "p2", "p3"}
	for _, id := range parents {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "snapshots", id), 0755))
		require.NoError(t, os.WriteFile(s.layerBlobPath(id), []byte("layer"), 0644))
	}
	require.NoError(t, os.WriteFile(s.fsMetaPath("p2"), []byte("merged"), 0644))

	snap := storage.Snapshot{Kind: snapshots.KindView, ParentIDs: parents}
	info := snapshots.Info{}

	mounts, err := s.mounts(snap, info, make([]snapshots.Info, len(parents)))
	require.NoError(t, err)

	// Expect: [erofs(p0), erofs(p1), erofs(fsmeta p2, device=p3,p2), overlay]
	require.Len(t, mounts, 4)

	assert.Equal(t, "erofs", mounts[0].Type)
	assert.Equal(t, s.layerBlobPath("p0"), mounts[0].Source)

	assert.Equal(t, "erofs", mounts[1].Type)
	assert.Equal(t, s.layerBlobPath("p1"), mounts[1].Source)

	assert.Equal(t, "erofs", mounts[2].Type)
	assert.Equal(t, s.fsMetaPath("p2"), mounts[2].Source)
	assert.Equal(t, []string{
		"ro", "loop",
		"device=" + s.layerBlobPath("p3"),
		"device=" + s.layerBlobPath("p2"),
	}, mounts[2].Options)

	// The overlay must span all three lowers (indices 0-2): the two plain
	// top layers plus the merged fsmeta.
	overlay := mounts[3]
	assert.Equal(t, "format/mkdir/overlay", overlay.Type)
	assert.Contains(t, overlay.Options, "lowerdir={{ overlay 0 2 }}")
}

// TestMountsWithMergedFsMetaOnTopParent covers the case where the merged
// fsmeta is valid for the topmost parent, so it is the only lower. Since
// overlayfs rejects a lowerdir with no upperdir, this collapses to a plain
// bind mount instead.
func TestMountsWithMixedSignedParentsAndMergedFsMeta(t *testing.T) {
	for _, signedIndex := range []int{0, 1, 3} {
		t.Run(fmt.Sprintf("signed-parent-%d", signedIndex), func(t *testing.T) {
			root := t.TempDir()
			s := &snapshotter{root: root, enableDmverityReferrers: true, dmverityMode: "auto"}
			parents := []string{"p0", "p1", "p2", "p3"}
			parentInfo := make([]snapshots.Info, len(parents))
			for _, id := range parents {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "snapshots", id), 0755))
				require.NoError(t, os.WriteFile(s.layerBlobPath(id), []byte("layer"), 0644))
				// Every cutoff is available, including ones that would hide the signed parent.
				require.NoError(t, os.WriteFile(s.fsMetaPath(id), []byte("merged"), 0644))
			}
			rootHash := strings.Repeat("a", 64)
			signature := digest.FromString("signature").String()
			parentInfo[signedIndex].Labels = map[string]string{
				"containerd.io/snapshot/erofs.dmverity.root-hash":        rootHash,
				"containerd.io/snapshot/erofs.dmverity.signature-digest": signature,
			}
			mounts, err := s.mounts(storage.Snapshot{
				Kind: snapshots.KindView, ParentIDs: parents,
			}, snapshots.Info{}, parentInfo)
			require.NoError(t, err)

			lowers := signedIndex + 1
			if lowers < len(parents) {
				lowers++
			}
			require.Len(t, mounts, lowers+1)
			for i := 0; i <= signedIndex; i++ {
				require.Equal(t, "erofs", mounts[i].Type)
				require.Equal(t, s.layerBlobPath(parents[i]), mounts[i].Source)
			}
			require.Contains(t, mounts[signedIndex].Options, "X-containerd.dmverity.root-hash="+rootHash)
			require.Contains(t, mounts[signedIndex].Options, "X-containerd.dmverity.signature-digest="+signature)
			if signedIndex+1 < len(parents) {
				cutoff := signedIndex + 1
				require.Equal(t, s.fsMetaPath(parents[cutoff]), mounts[cutoff].Source)
				expected := []string{"ro", "loop"}
				for i := len(parents) - 1; i >= cutoff; i-- {
					expected = append(expected, "device="+s.layerBlobPath(parents[i]))
				}
				require.Equal(t, expected, mounts[cutoff].Options)
			}
			require.Equal(t, "format/mkdir/overlay", mounts[lowers].Type)
			require.Contains(t, mounts[lowers].Options, fmt.Sprintf("lowerdir={{ overlay 0 %d }}", lowers-1))
		})
	}
}

func TestMountsWithMergedFsMetaOnTopParent(t *testing.T) {
	root := t.TempDir()
	s := &snapshotter{root: root}

	parents := []string{"p0", "p1"}
	for _, id := range parents {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "snapshots", id), 0755))
		require.NoError(t, os.WriteFile(s.layerBlobPath(id), []byte("layer"), 0644))
	}
	require.NoError(t, os.WriteFile(s.fsMetaPath("p0"), []byte("merged"), 0644))

	snap := storage.Snapshot{Kind: snapshots.KindView, ParentIDs: parents}
	info := snapshots.Info{}

	mounts, err := s.mounts(snap, info, make([]snapshots.Info, len(parents)))
	require.NoError(t, err)

	require.Len(t, mounts, 2)
	assert.Equal(t, "erofs", mounts[0].Type)
	assert.Equal(t, s.fsMetaPath("p0"), mounts[0].Source)
	assert.Equal(t, []string{
		"ro", "loop",
		"device=" + s.layerBlobPath("p1"),
		"device=" + s.layerBlobPath("p0"),
	}, mounts[0].Options)

	assert.Equal(t, "format/bind", mounts[1].Type)
	assert.Equal(t, "{{ mount 0 }}", mounts[1].Source)
}
