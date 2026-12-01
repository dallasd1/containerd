// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/require"
)

func TestApplySignedFailureCleanup(t *testing.T) {
	b := []byte("not a signed native layer")
	desc := ocispec.Descriptor{MediaType: erofssigned.MediaType, Digest: digest.FromBytes(b), Size: int64(len(b))}
	for _, mode := range []string{"framing", "digest", "size", "reader"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "layer.erofs")
			d := desc
			switch mode {
			case "digest":
				d.Digest = digest.FromString("different")
			case "size":
				d.Size++
			}
			var err error
			if mode == "reader" {
				_, err = (erofsDiff{}).applySigned(d, failingReader{}, path)
			} else {
				_, err = (erofsDiff{}).applySigned(d, bytes.NewReader(b), path)
			}
			require.Error(t, err)
			_, err = os.Stat(path)
			require.ErrorIs(t, err, os.ErrNotExist)
			_, err = os.Stat(path + erofssigned.Marker)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
	t.Run("does not overwrite an existing layer", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "layer.erofs")
		require.NoError(t, os.WriteFile(path, b, 0600))
		_, err := (erofsDiff{}).applySigned(desc, bytes.NewReader(b), path)
		require.ErrorIs(t, err, os.ErrExist)
		retained, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, b, retained)
	})
}

func TestApplySignedPreservesMalformedSignatureWithoutCertifyingIt(t *testing.T) {
	b, err := os.ReadFile("../../../internal/erofssigned/testdata/prism-native.erofs")
	require.NoError(t, err)
	e, err := erofssigned.Read(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	clear(b[e.SignatureOffset : e.SignatureOffset+e.SignatureSize])
	desc := ocispec.Descriptor{MediaType: erofssigned.MediaType, Digest: digest.FromBytes(b), Size: int64(len(b))}
	path := filepath.Join(t.TempDir(), "layer.erofs")
	got, err := (erofsDiff{}).applySigned(desc, bytes.NewReader(b), path)
	require.NoError(t, err)
	require.Equal(t, desc, got)
	retained, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, b, retained)
	_, err = erofssigned.InspectLayout(path)
	require.NoError(t, err)
	_, err = erofssigned.Inspect(path)
	require.ErrorContains(t, err, "signature is not DER PKCS7 SignedData")
	require.Error(t, rejectSignedUnderPlain(path))
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("test reader failed")
}
