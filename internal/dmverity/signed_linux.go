// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package dmverity

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/containerd/go-dmverity/pkg/dm"
	"github.com/containerd/go-dmverity/pkg/keyring"
	"github.com/containerd/go-dmverity/pkg/utils"
	"golang.org/x/sys/unix"
)

type signatureRejected struct{ error }

func (e signatureRejected) Unwrap() error { return e.error }

// A joined cleanup error disqualifies the rejection.
func isSignatureRejected(err error) bool {
	_, ok := err.(signatureRejected)
	return ok
}

// OpenSigned activates a read-only mapper with mandatory kernel signature
// verification. rejected is true only for a signed table-load signature
// error with successful rollback. The envelope and outer signature framing
// must have been validated by the caller.
func OpenSigned(source, name, uuid string, e *erofssigned.Envelope) (dev uint64, rejected bool, err error) {
	if len(e.Signature) == 0 {
		return 0, false, errors.New("signed EROFS requires a signature")
	}
	// A thread whose signature key could not be unlinked must not be reused.
	type result struct {
		dev uint64
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		id, err := keyring.AddKeyToThreadKeyring("user", name, e.Signature)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("load dm-verity signature: %w", err)}
			return
		}
		dev, err := openNativeMapper(source, name, uuid, name, e)
		if unlinkErr := keyring.UnlinkKeyFromThreadKeyring(id); unlinkErr != nil {
			if err == nil {
				err = CloseSigned(uuid)
			}
			ch <- result{err: errors.Join(err, fmt.Errorf("unlink dm-verity signature: %w", unlinkErr))}
			return
		}
		runtime.UnlockOSThread()
		ch <- result{dev: dev, err: err}
	}()
	r := <-ch
	return r.dev, isSignatureRejected(r.err), r.err
}

// OpenNativeIntegrity activates a read-only mapper for the same EROFS
// envelope without authenticating the root hash or installing a signature key.
func OpenNativeIntegrity(source, name, uuid string, e *erofssigned.Envelope) (uint64, error) {
	return openNativeMapper(source, name, uuid, "", e)
}

func openNativeMapper(source, name, uuid, signatureKey string, e *erofssigned.Envelope) (_ uint64, retErr error) {
	loop, err := mount.SetupLoop(source, mount.LoopParams{Readonly: true, Autoclear: true})
	if err != nil {
		return 0, fmt.Errorf("set up signed EROFS loop: %w", err)
	}
	defer func() {
		if err := loop.Close(); err != nil && retErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close native EROFS loop: %w", err))
		}
	}()

	target, err := signedTarget(loop.Name(), signatureKey, e)
	if err != nil {
		return 0, err
	}
	control, err := dm.Open()
	if err != nil {
		return 0, err
	}
	defer control.Close()
	return activateSignedMapper(control, name, uuid, target, signatureKey != "")
}

func signedTarget(loop, key string, e *erofssigned.Envelope) (dm.Target, error) {
	root, err := utils.ParseRootHash(e.RootHash)
	if err != nil {
		return dm.Target{}, err
	}
	params, err := dm.BuildTargetParams(dm.OpenArgs{
		Version:            1,
		DataDevice:         loop,
		HashDevice:         loop,
		DataBlockSize:      e.DataBlockSize,
		HashBlockSize:      e.HashBlockSize,
		DataBlocks:         uint64(e.HashOffset) / uint64(e.DataBlockSize),
		HashName:           "sha256",
		RootDigest:         root,
		Salt:               e.Salt,
		HashStartBytes:     uint64(e.HashOffset) + uint64(e.HashBlockSize),
		RootHashSigKeyDesc: key,
	})
	return dm.Target{Length: uint64(e.HashOffset) / 512, Type: "verity", Params: params}, err
}

type signedMapperControl interface {
	CreateDeviceWithUUID(name, uuid string) (uint64, error)
	LoadTable(name string, targets []dm.Target) error
	SuspendDevice(name string, suspend bool) error
	RemoveDeviceByUUID(uuid string) error
}

func activateSignedMapper(control signedMapperControl, name, uuid string, target dm.Target, requireSignature bool) (_ uint64, retErr error) {
	dev, err := control.CreateDeviceWithUUID(name, uuid)
	if err != nil {
		// In particular, do not remove or reuse someone else's device on EEXIST.
		return 0, err
	}
	defer func() {
		if retErr != nil {
			if err := removeSignedMapper(control, uuid); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("remove native verity mapper: %w", err))
			}
		}
	}()
	if err := control.LoadTable(name, []dm.Target{target}); err != nil {
		loadErr := fmt.Errorf("load native verity table: %w", err)
		if requireSignature && (errors.Is(err, unix.ENOKEY) || errors.Is(err, unix.EKEYREJECTED) || errors.Is(err, unix.EBADMSG)) {
			return 0, signatureRejected{loadErr}
		}
		return 0, loadErr
	}
	if err := control.SuspendDevice(name, false); err != nil {
		return 0, fmt.Errorf("resume native verity table: %w", err)
	}
	return dev, nil
}

// CloseSigned removes the mapper with the activation's UUID even if no device node appeared.
func CloseSigned(uuid string) error {
	control, err := dm.Open()
	if err != nil {
		return err
	}
	defer control.Close()
	return removeSignedMapper(control, uuid)
}

func removeSignedMapper(control signedMapperControl, uuid string) error {
	if err := control.RemoveDeviceByUUID(uuid); !errors.Is(err, unix.ENXIO) {
		return err
	}
	return nil
}
