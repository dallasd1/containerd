// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/dmverity"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/containerd/continuity"
	"github.com/containerd/log"
	"github.com/google/uuid"
	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

const (
	signedMapperPrefix = "containerd-erofs-signed-"
	auditMapperPrefix  = signedMapperPrefix + "audit-"
	mapperRecord       = ".signed-verity-uuid"
)

func inspectSignedMount(m mount.Mount) (*erofssigned.Envelope, error) {
	marked := slices.Contains(m.Options, erofssigned.MountOption)
	audit := slices.Contains(m.Options, erofssigned.AuditFallbackOption)
	// This release's manager creates a distinct target for each activation;
	// it does not share backing mounts by mount spec.
	if audit && !marked {
		return nil, errors.New("signed EROFS IPE audit fallback requires a signed mount")
	}
	inspect := erofssigned.Inspect
	if audit {
		inspect = erofssigned.InspectLayout
	}
	e, err := inspect(m.Source)
	if err != nil {
		return nil, err
	}
	if marked && e == nil {
		return nil, errors.New("signed EROFS envelope is missing")
	}
	if e != nil {
		for _, opt := range m.Options {
			switch opt {
			case "ro", "loop", erofssigned.MountOption, erofssigned.AuditFallbackOption:
			default:
				return nil, fmt.Errorf("conflicting signed EROFS mount option %q", opt)
			}
		}
	}
	for _, opt := range m.Options {
		if source, ok := strings.CutPrefix(opt, "device="); ok {
			extra, err := erofssigned.Inspect(source)
			if err != nil {
				return nil, err
			}
			if extra != nil {
				return nil, errors.New("signed EROFS cannot be mounted as an extra device")
			}
		}
	}
	return e, nil
}

type signedMountOps struct {
	activate  func(source, name, id string, e *erofssigned.Envelope) (dev uint64, rejected bool, err error)
	integrity func(source, name, id string, e *erofssigned.Envelope) (uint64, error)
	audit     func() bool
	open      func(path string, dev uint64) (io.ReaderAt, io.Closer, error)
	close     func(id string) error
	mount     func(mount.Mount, string) error
}

func mountSigned(ctx context.Context, m mount.Mount, mp string, e *erofssigned.Envelope, ops signedMountOps) (_ mount.ActiveMount, retErr error) {
	var name, id string
	record := func(prefix string) error {
		name, id = prefix+uuid.NewString(), uuid.NewString()
		if err := continuity.AtomicWriteFile(filepath.Join(mp, mapperRecord), []byte(id), 0600); err != nil {
			return fmt.Errorf("record signed EROFS mapper UUID: %w", err)
		}
		return nil
	}

	var dev uint64
	rejected := true
	err := e.ValidateSignatureFraming()
	if err == nil {
		if err := record(signedMapperPrefix); err != nil {
			return mount.ActiveMount{}, err
		}
		dev, rejected, err = ops.activate(m.Source, name, id, e)
	}
	var rejection error
	if err != nil {
		if !slices.Contains(m.Options, erofssigned.AuditFallbackOption) || !rejected || !ops.audit() {
			return mount.ActiveMount{}, err
		}
		rejection = err
		// A kernel rejection is eligible only after the signed mapper was removed.
		if err := record(auditMapperPrefix); err != nil {
			return mount.ActiveMount{}, errors.Join(rejection, err)
		}
		dev, err = ops.integrity(m.Source, name, id, e)
		if err != nil {
			return mount.ActiveMount{}, errors.Join(rejection, fmt.Errorf("activate audit-only EROFS integrity mapper: %w", err))
		}
	}
	defer func() {
		if retErr != nil {
			retErr = errors.Join(retErr, rejection, ops.close(id))
		}
	}()
	device := dmverity.DevicePath(name)
	verified, closer, err := ops.open(device, dev)
	if err != nil {
		return mount.ActiveMount{}, err
	}
	defer closer.Close()
	if err := e.VerifySuperblock(verified); err != nil {
		return mount.ActiveMount{}, err
	}
	verifiedMount := mount.Mount{Type: "erofs", Source: device, Options: []string{"ro"}}
	if rejection != nil && !ops.audit() {
		return mount.ActiveMount{}, errors.New("IPE audit mode was lost before mounting the integrity-only EROFS layer")
	}
	if err := ops.mount(verifiedMount, mp); err != nil {
		return mount.ActiveMount{}, err
	}
	if rejection != nil {
		log.G(ctx).WithError(rejection).WithField("layer", m.Source).WithField("device", device).
			Warn("mounted signed EROFS layer without signer trust in IPE audit mode")
	}
	t := time.Now()
	return mount.ActiveMount{Mount: verifiedMount, MountPoint: mp, MountedAt: &t, NoReuse: true}, nil
}

// The record is below the mountpoint so the manager only sees its usual
// target and type marker. Never read a record from a mounted filesystem.
func cleanupSignedMapper(mp string, closeMapper func(string) error) (bool, error) {
	mounted, err := mountinfo.Mounted(mp)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if mounted {
		return false, fmt.Errorf("EROFS target %q is still mounted", mp)
	}
	path := filepath.Join(mp, mapperRecord)
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open signed EROFS mapper record: %w", err)
	}
	defer f.Close()
	const uuidLen = 36
	b, err := io.ReadAll(io.LimitReader(f, uuidLen+1))
	if err != nil {
		return false, fmt.Errorf("read signed EROFS mapper UUID: %w", err)
	}
	id, err := uuid.Parse(string(b))
	if err != nil || len(b) != uuidLen || id.Version() != 4 || id.String() != string(b) {
		return false, fmt.Errorf("invalid signed EROFS mapper UUID in %q", path)
	}
	// The mount manager removes this record with the activation directory only
	// after all targets are cleaned up. A failed removal leaves it for GC.
	return true, closeMapper(id.String())
}

func openSignedDevice(path string, dev uint64) (io.ReaderAt, io.Closer, error) {
	if err := waitForDevice(path); err != nil {
		return nil, nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK || uint64(st.Rdev) != dev { //nolint:unconvert // Rdev is uint32 on Linux MIPS.
		f.Close()
		return nil, nil, fmt.Errorf("signed EROFS: %s is not the activated device", path)
	}
	return f, f, nil
}
