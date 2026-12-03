// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/stretchr/testify/require"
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
