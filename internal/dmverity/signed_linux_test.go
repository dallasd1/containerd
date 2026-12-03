// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package dmverity

import (
	"errors"
	"strings"
	"testing"

	"github.com/containerd/go-dmverity/pkg/dm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSignedTarget(t *testing.T) {
	opts := DmverityOptions{
		NoSuperblock:  true,
		DataBlocks:    1,
		HashOffset:    8192,
		DataBlockSize: 4096,
		HashBlockSize: 4096,
		Salt:          "1234",
	}
	rootHash := strings.Repeat("ab", 32)
	target, err := signedTarget("/dev/loop9", "test-sig", rootHash, opts)
	require.NoError(t, err)
	require.Equal(t, dm.Target{
		Length: 8,
		Type:   "verity",
		Params: "1 /dev/loop9 /dev/loop9 4096 4096 1 2 sha256 " + rootHash + " 1234 2 root_hash_sig_key_desc test-sig",
	}, target)
}

func TestSignedTargetExplicitOptions(t *testing.T) {
	opts := DmverityOptions{
		NoSuperblock:  true,
		DataBlocks:    16,
		HashOffset:    12288,
		DataBlockSize: 512,
		HashBlockSize: 4096,
	}
	rootHash := strings.Repeat("ab", 32)
	target, err := signedTarget("/dev/loop9", "test-sig", rootHash, opts)
	require.NoError(t, err)
	require.Equal(t, dm.Target{
		Length: 16,
		Type:   "verity",
		Params: "1 /dev/loop9 /dev/loop9 512 4096 16 3 sha256 " + rootHash + " - 2 root_hash_sig_key_desc test-sig",
	}, target)

	for name, mutate := range map[string]func(*DmverityOptions){
		"implicit parameters": func(o *DmverityOptions) { o.NoSuperblock = false },
		"missing blocks":      func(o *DmverityOptions) { o.DataBlocks = 0 },
		"overflowing size":    func(o *DmverityOptions) { o.DataBlocks = 1<<55 + 1 },
		"invalid salt":        func(o *DmverityOptions) { o.Salt = "not-hex" },
		"unsupported hash":    func(o *DmverityOptions) { o.HashAlgorithm = "sha512" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := opts
			mutate(&invalid)
			_, err := signedTarget("/dev/loop9", "test-sig", rootHash, invalid)
			require.Error(t, err)
		})
	}
}

func TestOpenSignedRequiresSignatureAndName(t *testing.T) {
	_, err := OpenSigned("", "test-sig", "", "", DmverityOptions{}, nil)
	require.ErrorContains(t, err, "requires a signature")
	_, err = OpenSigned("", "", "", "", DmverityOptions{}, []byte{1})
	require.ErrorContains(t, err, "invalid signed dm-verity mapper name")
	_, err = OpenIntegrity("", "test-sig", "", "", DmverityOptions{})
	require.ErrorContains(t, err, "requires a mapper UUID")
}

func TestSignedTableLoadRejection(t *testing.T) {
	for _, errno := range []error{unix.ENOKEY, unix.EKEYREJECTED, unix.EBADMSG} {
		err := tableLoadError(errno, true)
		require.True(t, IsSignatureRejection(err))
		require.ErrorIs(t, err, errno)
		require.False(t, IsSignatureRejection(tableLoadError(errno, false)))
		require.False(t, IsSignatureRejection(errors.Join(err, unix.EBUSY)))
		require.False(t, IsSignatureRejection(errors.Join(err, unix.EPERM)))
	}
	for _, errno := range []error{unix.EINVAL, unix.EIO, unix.ENOMEM} {
		require.False(t, IsSignatureRejection(tableLoadError(errno, true)))
	}
}
