// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package dmverity

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/containerd/go-dmverity/pkg/dm"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSignedMapperActivation(t *testing.T) {
	layer, err := erofssigned.Inspect("../erofssigned/testdata/prism-native.erofs")
	require.NoError(t, err)
	require.NotNil(t, layer)
	target, err := signedTarget("/dev/loop9", "test-sig", layer)
	require.NoError(t, err)
	require.Equal(t, "verity", target.Type)
	require.Equal(t, uint64(layer.HashOffset)/512, target.Length)
	fields := strings.Fields(target.Params)
	require.Equal(t, "2 root_hash_sig_key_desc test-sig", strings.Join(fields[10:], " "))
	require.Equal(t, layer.RootHash, fields[8])

	integrityTarget, err := signedTarget("/dev/loop9", "", layer)
	require.NoError(t, err)
	require.Equal(t, target.Length, integrityTarget.Length)
	require.Equal(t, target.Type, integrityTarget.Type)
	require.Equal(t, fields[:10], strings.Fields(integrityTarget.Params))

	for _, tc := range []struct {
		name      string
		stage     string
		wantCalls []string
	}{
		{"collision", "create", []string{"create"}},
		{"untrusted", "load", []string{"create", "load", "remove"}},
		{"resume failure", "resume", []string{"create", "load", "resume", "remove"}},
		{"ownership transfers", "", []string{"create", "load", "resume"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &fakeSignedMapper{fail: tc.stage, stageErr: unix.EKEYREJECTED, removeErr: os.ErrPermission}
			dev, err := activateSignedMapper(c, "test-sig", "owner-id", target, true)
			if tc.stage == "" {
				require.NoError(t, err)
				require.Equal(t, uint64(42), dev)
			} else {
				require.Error(t, err)
				require.Zero(t, dev)
				if tc.stage != "create" {
					require.ErrorIs(t, err, os.ErrPermission, "cleanup failures must not be hidden")
				}
			}
			require.False(t, isSignatureRejected(err))
			require.Equal(t, tc.wantCalls, c.calls)
			if len(tc.wantCalls) > 1 && tc.wantCalls[len(tc.wantCalls)-1] == "remove" {
				require.Equal(t, "owner-id", c.removed)
			}
		})
	}
}

func TestSignedMapperRejection(t *testing.T) {
	for _, tc := range []struct {
		name, stage string
		err         error
		signed      bool
		wantRetry   bool
	}{
		{"mismatch", "load", unix.EKEYREJECTED, true, true},
		{"unknown key", "load", unix.ENOKEY, true, true},
		{"malformed signature", "load", unix.EBADMSG, true, true},
		{"invalid table", "load", unix.EINVAL, true, false},
		{"unsupported", "load", unix.ENOPKG, true, false},
		{"I/O failure", "load", unix.EIO, true, false},
		{"wrong stage", "resume", unix.EKEYREJECTED, true, false},
		{"integrity-only load", "load", unix.EKEYREJECTED, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &fakeSignedMapper{fail: tc.stage, stageErr: tc.err}
			_, err := activateSignedMapper(c, "test-mapper", "owner-id", dm.Target{}, tc.signed)
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.wantRetry, isSignatureRejected(err))
			require.False(t, isSignatureRejected(errors.Join(err, os.ErrPermission)), "failed key unlink disqualifies retry")
			require.Equal(t, "remove", c.calls[len(c.calls)-1])
		})
	}
}

func TestRemoveMissingSignedMapper(t *testing.T) {
	c := &fakeSignedMapper{removeErr: unix.ENXIO}
	require.NoError(t, removeSignedMapper(c, "orphan-id"))
	require.Equal(t, "orphan-id", c.removed)
}

type fakeSignedMapper struct {
	calls     []string
	fail      string
	stageErr  error
	removeErr error
	removed   string
}

func (c *fakeSignedMapper) CreateDeviceWithUUID(string, string) (uint64, error) {
	c.calls = append(c.calls, "create")
	if c.fail == "create" {
		return 0, unix.EEXIST
	}
	return 42, nil
}

func (c *fakeSignedMapper) LoadTable(string, []dm.Target) error {
	c.calls = append(c.calls, "load")
	if c.fail == "load" {
		return c.stageErr
	}
	return nil
}

func (c *fakeSignedMapper) SuspendDevice(string, bool) error {
	c.calls = append(c.calls, "resume")
	if c.fail == "resume" {
		return c.stageErr
	}
	return nil
}

func (c *fakeSignedMapper) RemoveDeviceByUUID(id string) error {
	c.calls = append(c.calls, "remove")
	c.removed = id
	return c.removeErr
}
