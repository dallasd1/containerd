// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/dmverity"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSignedMount(t *testing.T) {
	const source = "../../../internal/erofssigned/testdata/prism-native.erofs"
	envelope, err := inspectSignedMount(mount.Mount{Type: "erofs", Source: source})
	require.NoError(t, err)
	require.NotNil(t, envelope)
	plain := filepath.Join(t.TempDir(), "plain")
	require.NoError(t, os.WriteFile(plain, []byte("plain"), 0600))
	for _, m := range []mount.Mount{
		{Source: plain, Options: []string{erofssigned.MountOption}},
		{Source: plain, Options: []string{"device=" + source}},
		{Source: source, Options: []string{"rw"}},
		{Source: source, Options: []string{"device=sidecar"}},
	} {
		_, err := inspectSignedMount(m)
		require.Error(t, err)
	}
	b, err := os.ReadFile(source)
	require.NoError(t, err)
	for _, stage := range []string{"activate", "open", "superblock", "mount", "success"} {
		t.Run(stage, func(t *testing.T) {
			var name string
			var closes, mounts int
			failure := errors.New("injected failure")
			opts := signedMountOps{
				activate: func(path, id string, e *erofssigned.Envelope) (uint64, error) {
					require.Equal(t, source, path)
					require.Equal(t, envelope, e)
					require.Contains(t, id, signedMapperPrefix)
					name = id
					if stage == "activate" {
						return 0, failure
					}
					return 42, nil
				},
				open: func(path string, dev uint64) (io.ReaderAt, io.Closer, error) {
					require.Equal(t, dmverity.DevicePath(name), path)
					require.Equal(t, uint64(42), dev)
					if stage == "open" {
						return nil, nil, failure
					}
					data := bytes.Clone(b)
					if stage == "superblock" {
						data[1024] ^= 1
					}
					r := bytes.NewReader(data)
					return r, io.NopCloser(r), nil
				},
				close: func(mapper string) error {
					require.Equal(t, name, mapper)
					closes++
					return nil
				},
				mount: func(m mount.Mount, _ string) error {
					require.Equal(t, mount.Mount{Source: dmverity.DevicePath(name), Options: []string{"ro"}, Type: "erofs"}, m)
					mounts++
					if stage == "mount" {
						return unix.ENOTBLK
					}
					return nil
				},
			}
			result, err := mountSigned(mount.Mount{Source: source}, "target", envelope, opts)
			if stage == "success" {
				require.NoError(t, err)
				require.Equal(t, dmverity.DevicePath(name), result.Source)
			} else {
				require.Error(t, err)
			}
			if stage == "mount" || stage == "success" {
				require.Equal(t, 1, mounts, "even ENOTBLK must not lead to retry with raw layer")
			} else {
				require.Zero(t, mounts)
			}
			if stage == "activate" || stage == "success" {
				require.Zero(t, closes)
			} else {
				require.Equal(t, 1, closes)
			}
		})
	}
}
