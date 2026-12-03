// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/dmverity"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

const signedMapperPrefix = "containerd-erofs-signed-"

// inspectSignedMount returns the parsed envelope for a signed source, or nil
// for an ordinary layer. It rejects missing required envelopes, conflicting
// options, and signed layers supplied as extra devices.
func inspectSignedMount(m mount.Mount) (*erofssigned.Envelope, error) {
	marked := slices.Contains(m.Options, erofssigned.MountOption)
	envelope, err := erofssigned.InspectLayout(m.Source)
	if err != nil {
		return nil, err
	}
	if marked && envelope == nil {
		return nil, errors.New("signed EROFS envelope is missing")
	}
	if envelope != nil {
		// Allow only options for a read-only, single-device signed mount.
		for _, opt := range m.Options {
			switch opt {
			case "ro", "loop", erofssigned.MountOption:
			default:
				return nil, fmt.Errorf("conflicting signed EROFS mount option %q", opt)
			}
		}
	}
	// Extra devices bypass signed activation, so reject signed layers there.
	for _, opt := range m.Options {
		if source, ok := strings.CutPrefix(opt, "device="); ok {
			extra, err := erofssigned.InspectLayout(source)
			if err != nil {
				return nil, err
			}
			if extra != nil {
				return nil, errors.New("signed EROFS cannot be mounted as an extra device")
			}
		}
	}
	return envelope, nil
}

// mountSigned activates a signature-verified dm-verity mapper, checks the
// EROFS superblock through it, and mounts the mapper read-only.
func mountSigned(m mount.Mount, mp string, e *erofssigned.Envelope) (_ mount.ActiveMount, retErr error) {
	// The containerd-erofs- prefix enables normal unmount cleanup. The UUID
	// keeps each signed activation on a fresh mapper.
	name := signedMapperPrefix + uuid.NewString()
	verityOpts := dmverity.DmverityOptions{
		NoSuperblock:  true,
		DataBlocks:    uint64(e.HashOffset) / uint64(e.DataBlockSize),
		HashOffset:    uint64(e.HashOffset) + uint64(e.HashBlockSize),
		DataBlockSize: e.DataBlockSize,
		HashBlockSize: e.HashBlockSize,
		Salt:          hex.EncodeToString(e.Salt),
	}
	dev, err := dmverity.OpenSigned(m.Source, name, e.RootHash, verityOpts, e.Signature)
	if err != nil {
		return mount.ActiveMount{}, err
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, dmverity.CloseSigned(name))
		}
	}()
	device := dmverity.DevicePath(name)
	verified, err := openMapperDevice(device, dev)
	if err != nil {
		return mount.ActiveMount{}, err
	}
	defer verified.Close()
	if err := e.VerifySuperblock(verified); err != nil {
		return mount.ActiveMount{}, err
	}
	verifiedMount := mount.Mount{Type: "erofs", Source: device, Options: []string{"ro"}}
	if err := doMount(verifiedMount, mp); err != nil {
		return mount.ActiveMount{}, err
	}
	t := time.Now()
	return mount.ActiveMount{Mount: verifiedMount, MountPoint: mp, MountedAt: &t}, nil
}

// openMapperDevice waits for the device node and checks that the opened file
// is a block device with the number returned by mapper activation.
func openMapperDevice(path string, dev uint64) (*os.File, error) {
	if err := waitForDevice(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK || uint64(st.Rdev) != dev { //nolint:unconvert // Rdev is uint32 on Linux MIPS.
		f.Close()
		return nil, fmt.Errorf("signed EROFS: %s is not the activated device", path)
	}
	return f, nil
}
