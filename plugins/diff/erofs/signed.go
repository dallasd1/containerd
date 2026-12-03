// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/containerd/containerd/v2/internal/erofssigned"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// rejectSignedEnvelopeOnPlainEROFSPath prevents mislabeled blobs from bypassing signed ingestion.
func rejectSignedEnvelopeOnPlainEROFSPath(path string) error {
	e, err := erofssigned.InspectLayout(path)
	if err != nil {
		return err
	}
	if e != nil {
		return fmt.Errorf("signed EROFS envelope requires media type %q", erofssigned.LayerMediaType)
	}
	return nil
}

// applySigned copies the signed blob into the snapshot and validates its size,
// digest, and envelope.
func (s erofsDiff) applySigned(desc ocispec.Descriptor, r io.Reader, path string) (_ ocispec.Descriptor, retErr error) {
	if err := desc.Digest.Validate(); err != nil {
		return emptyDesc, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return emptyDesc, err
	}
	createdSignedMarker := false
	defer func() {
		retErr = errors.Join(retErr, f.Close())
		if retErr != nil {
			retErr = errors.Join(retErr, os.Remove(path))
			if createdSignedMarker {
				retErr = errors.Join(retErr, os.Remove(path+erofssigned.Marker))
			}
		}
	}()
	d := desc.Digest.Algorithm().Digester()
	n, err := io.Copy(io.MultiWriter(f, d.Hash()), r)
	if err != nil {
		return emptyDesc, err
	}
	if n != desc.Size || d.Digest() != desc.Digest {
		return emptyDesc, errors.New("signed EROFS: layer digest or size mismatch")
	}
	if _, err := erofssigned.ReadLayout(f, n); err != nil {
		return emptyDesc, err
	}
	if err := f.Sync(); err != nil {
		return emptyDesc, err
	}
	// The empty .signed marker keeps a missing or damaged envelope from being
	// mistaken for an ordinary unsigned EROFS layer on reopen.
	signedMarkerFile, err := os.OpenFile(path+erofssigned.Marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return emptyDesc, err
	}
	createdSignedMarker = true
	if err := signedMarkerFile.Close(); err != nil {
		return emptyDesc, err
	}
	return desc, nil
}
