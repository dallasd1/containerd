// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestInspectSignedMount(t *testing.T) {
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
}

func TestReadSignedMapperUUID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, mapperRecord)
	id, err := readSignedMapperUUID(dir)
	require.NoError(t, err)
	require.Empty(t, id)

	first, err := recordMapperUUID(dir)
	require.NoError(t, err)
	second, err := recordMapperUUID(dir)
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	id, err = readSignedMapperUUID(dir)
	require.NoError(t, err)
	require.Equal(t, second, id)

	for _, invalid := range []string{
		"01C41015-C737-4161-B8D9-614EC347189B",
		"01c41015-c737-4161-08d9-614ec347189b",
		"01c41015-c737-5161-b8d9-614ec347189b",
		second + "\n",
		strings.Repeat("x", 37),
	} {
		require.NoError(t, os.WriteFile(path, []byte(invalid), 0600))
		_, err = readSignedMapperUUID(dir)
		require.Error(t, err)
	}
	require.NoError(t, os.Remove(path))
	require.NoError(t, unix.Mkfifo(path, 0600))
	_, err = readSignedMapperUUID(dir)
	require.Error(t, err)
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(filepath.Join(dir, "absent"), path))
	_, err = readSignedMapperUUID(dir)
	require.ErrorIs(t, err, unix.ELOOP)
}
