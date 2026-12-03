// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package dmverity

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/go-dmverity/pkg/dm"
	"github.com/containerd/go-dmverity/pkg/keyring"
	"github.com/containerd/go-dmverity/pkg/utils"
	"golang.org/x/sys/unix"
)

// OpenSigned activates a read-only mapper with mandatory kernel verification
// of the detached signature.
func OpenSigned(source, name, id, rootHash string, opts DmverityOptions, signature []byte) (uint64, error) {
	if len(signature) == 0 {
		return 0, errors.New("signed dm-verity requires a signature")
	}
	if name == "" || strings.ContainsAny(name, " \t\r\n\v\f\x00") {
		return 0, errors.New("invalid signed dm-verity mapper name")
	}
	// A thread whose signature key could not be unlinked must not be reused.
	type result struct {
		dev uint64
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		keyID, err := keyring.AddKeyToThreadKeyring("user", name, signature)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("load dm-verity signature: %w", err)}
			return
		}
		// Avoid verity.Open: on failed creation it can remove a mapper it does not own.
		dev, err := openNativeMapper(source, name, id, name, rootHash, opts)
		if unlinkErr := keyring.UnlinkKeyFromThreadKeyring(keyID); unlinkErr != nil {
			if err == nil {
				err = CloseSignedMapper(id)
			}
			ch <- result{err: errors.Join(err, fmt.Errorf("unlink dm-verity signature: %w", unlinkErr))}
			return
		}
		runtime.UnlockOSThread()
		ch <- result{dev: dev, err: err}
	}()
	r := <-ch
	return r.dev, r.err
}

// OpenIntegrity activates the same read-only verity mapping without signer
// verification. This is only for the IPE audit fallback.
func OpenIntegrity(source, name, id, rootHash string, opts DmverityOptions) (uint64, error) {
	return openNativeMapper(source, name, id, "", rootHash, opts)
}

// signatureRejection preserves the kernel error; only an unjoined rejection permits an audit retry.
type signatureRejection struct{ error }

func (e signatureRejection) Unwrap() error { return e.error }

// IsSignatureRejection reports a signature rejection without a secondary error.
func IsSignatureRejection(err error) bool {
	_, ok := err.(signatureRejection)
	return ok
}

// openNativeMapper activates dm-verity over one read-only loop device shared
// by the filesystem data and hash tree.
func openNativeMapper(source, name, id, signatureKey, rootHash string, opts DmverityOptions) (_ uint64, retErr error) {
	if id == "" {
		return 0, errors.New("native dm-verity requires a mapper UUID")
	}
	loop, err := mount.SetupLoop(source, mount.LoopParams{Readonly: true, Autoclear: true})
	if err != nil {
		return 0, fmt.Errorf("set up signed dm-verity loop: %w", err)
	}
	defer func() {
		if err := loop.Close(); err != nil && retErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close signed dm-verity loop: %w", err))
		}
	}()

	target, err := signedTarget(loop.Name(), signatureKey, rootHash, opts)
	if err != nil {
		return 0, err
	}
	control, err := dm.Open()
	if err != nil {
		return 0, err
	}
	defer control.Close()
	return activateSignedMapper(control, name, id, target, signatureKey != "")
}

// signedTarget builds the verity table from explicit parameters and the key
// descriptor the kernel uses to find the signature.
func signedTarget(loop, key, rootHash string, opts DmverityOptions) (dm.Target, error) {
	if !opts.NoSuperblock || opts.UUID != "" {
		return dm.Target{}, errors.New("signed dm-verity requires explicit parameters without a superblock UUID")
	}
	if !utils.IsBlockSizeValid(opts.DataBlockSize) || !utils.IsBlockSizeValid(opts.HashBlockSize) ||
		opts.DataBlocks == 0 || opts.DataBlocks > opts.HashOffset/uint64(opts.DataBlockSize) {
		return dm.Target{}, errors.New("invalid signed dm-verity parameters")
	}
	p, err := convertToVerityParams(&opts)
	if err != nil {
		return dm.Target{}, err
	}
	if p.HashType != 1 || p.HashName != "sha256" {
		return dm.Target{}, errors.New("signed dm-verity requires version 1 and SHA-256")
	}
	root, err := utils.ParseRootHash(rootHash)
	if err != nil {
		return dm.Target{}, err
	}
	if err := utils.ValidateRootHashSize(root, p.HashName); err != nil {
		return dm.Target{}, err
	}
	params, err := dm.BuildTargetParams(dm.OpenArgs{
		Version:            p.HashType,
		DataDevice:         loop,
		HashDevice:         loop,
		DataBlockSize:      p.DataBlockSize,
		HashBlockSize:      p.HashBlockSize,
		DataBlocks:         p.DataBlocks,
		HashName:           p.HashName,
		RootDigest:         root,
		Salt:               p.Salt,
		HashStartBytes:     p.HashAreaOffset,
		RootHashSigKeyDesc: key,
	})
	return dm.Target{Length: p.DataBlocks * uint64(p.DataBlockSize) / 512, Type: "verity", Params: params}, err
}

// activateSignedMapper loads and resumes a fresh mapper, rolling back on
// failure only if this call created the mapper.
func activateSignedMapper(control *dm.Control, name, id string, target dm.Target, signed bool) (_ uint64, retErr error) {
	dev, err := control.CreateDeviceWithUUID(name, id)
	if err != nil {
		// A failed create does not give us ownership of an existing device.
		return 0, err
	}
	defer func() {
		if retErr != nil {
			if err := removeSignedMapper(control, id); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("remove native verity mapper: %w", err))
			}
		}
	}()
	if err := control.LoadTable(name, []dm.Target{target}); err != nil {
		return 0, tableLoadError(err, signed)
	}
	if err := control.SuspendDevice(name, false); err != nil {
		return 0, fmt.Errorf("resume native verity table: %w", err)
	}
	return dev, nil
}

func tableLoadError(err error, signed bool) error {
	wrapped := fmt.Errorf("load native verity table: %w", err)
	if signed && (errors.Is(err, unix.ENOKEY) || errors.Is(err, unix.EKEYREJECTED) || errors.Is(err, unix.EBADMSG)) {
		return signatureRejection{wrapped}
	}
	return wrapped
}

// CloseSignedMapper removes the mapper by UUID, even if no device node appeared.
func CloseSignedMapper(id string) error {
	control, err := dm.Open()
	if err != nil {
		return err
	}
	defer control.Close()
	return removeSignedMapper(control, id)
}

// removeSignedMapper treats an already-absent mapper as successfully removed.
func removeSignedMapper(control *dm.Control, id string) error {
	if err := control.RemoveDeviceByUUID(id); !errors.Is(err, unix.ENXIO) {
		return err
	}
	return nil
}
