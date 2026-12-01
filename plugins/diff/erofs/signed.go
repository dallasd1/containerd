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

func rejectSignedUnderPlain(path string) error {
	e, err := erofssigned.Inspect(path)
	if err != nil {
		return err
	}
	if e != nil {
		return fmt.Errorf("signed EROFS envelope requires media type %q", erofssigned.MediaType)
	}
	return nil
}

func (s erofsDiff) applySigned(desc ocispec.Descriptor, r io.Reader, path string) (_ ocispec.Descriptor, retErr error) {
	if err := desc.Digest.Validate(); err != nil {
		return emptyDesc, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return emptyDesc, err
	}
	marked := false
	defer func() {
		retErr = errors.Join(retErr, f.Close())
		if retErr != nil {
			retErr = errors.Join(retErr, os.Remove(path))
			if marked {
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
	// Intake checks identity and layout. The snapshotter and mount handler
	// decide whether a malformed signature may be observed in IPE audit mode.
	if _, err := erofssigned.ReadLayout(f, n); err != nil {
		return emptyDesc, err
	}
	if err := f.Sync(); err != nil {
		return emptyDesc, err
	}
	marker, err := os.OpenFile(path+erofssigned.Marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return emptyDesc, err
	}
	marked = true
	if err := marker.Close(); err != nil {
		return emptyDesc, err
	}
	return desc, nil
}
