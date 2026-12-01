// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/metadata"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/mount/manager"
	"github.com/containerd/containerd/v2/internal/dmverity"
	"github.com/containerd/containerd/v2/internal/erofssigned"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

func TestSignedMount(t *testing.T) {
	const source = "../../../internal/erofssigned/testdata/prism-native.erofs"
	envelope, err := inspectSignedMount(mount.Mount{Type: "erofs", Source: source})
	require.NoError(t, err)
	require.NotNil(t, envelope)
	plain := filepath.Join(t.TempDir(), "plain")
	require.NoError(t, os.WriteFile(plain, []byte("plain"), 0600))
	for _, m := range []mount.Mount{
		{Source: plain, Options: []string{erofssigned.MountOption}},
		{Source: plain, Options: []string{erofssigned.MountOption, erofssigned.AuditFallbackOption}},
		{Source: source, Options: []string{erofssigned.AuditFallbackOption}},
		{Source: plain, Options: []string{"device=" + source}},
		{Source: source, Options: []string{"rw"}},
		{Source: source, Options: []string{"device=sidecar"}},
	} {
		_, err := inspectSignedMount(m)
		require.Error(t, err)
	}
	b, err := os.ReadFile(source)
	require.NoError(t, err)
	for _, stage := range []string{"activate", "open", "superblock", "mount", "success"} {
		t.Run(stage, func(t *testing.T) {
			mp := t.TempDir()
			var name, owner string
			var closes, mounts int
			failure := errors.New("injected failure")
			opts := signedMountOps{
				activate: func(path, id, ownerID string, e *erofssigned.Envelope) (uint64, bool, error) {
					require.Equal(t, source, path)
					require.Equal(t, envelope, e)
					require.Contains(t, id, signedMapperPrefix)
					name = id
					owner = ownerID
					require.Equal(t, owner, readMapperRecord(t, mp))
					if stage == "activate" {
						return 0, false, failure
					}
					return 42, false, nil
				},
				open: func(path string, dev uint64) (io.ReaderAt, io.Closer, error) {
					require.Equal(t, dmverity.DevicePath(name), path)
					require.Equal(t, uint64(42), dev)
					if stage == "open" {
						return nil, nil, failure
					}
					data := bytes.Clone(b)
					if stage == "superblock" {
						data[1024] ^= 1
					}
					r := bytes.NewReader(data)
					return r, io.NopCloser(r), nil
				},
				close: func(mapper string) error {
					require.Equal(t, owner, mapper)
					closes++
					return nil
				},
				mount: func(m mount.Mount, _ string) error {
					require.Equal(t, mount.Mount{Source: dmverity.DevicePath(name), Options: []string{"ro"}, Type: "erofs"}, m)
					mounts++
					if stage == "mount" {
						return unix.ENOTBLK
					}
					return nil
				},
			}
			result, err := mountSigned(t.Context(), mount.Mount{Source: source}, mp, envelope, opts)
			if stage == "success" {
				require.NoError(t, err)
				require.Equal(t, dmverity.DevicePath(name), result.Source)
			} else {
				require.Error(t, err)
			}
			if stage == "mount" || stage == "success" {
				require.Equal(t, 1, mounts, "even ENOTBLK must not lead to retry with raw layer")
			} else {
				require.Zero(t, mounts)
			}
			if stage == "activate" || stage == "success" {
				require.Zero(t, closes)
			} else {
				require.Equal(t, 1, closes)
			}
		})
	}
}

func TestSignedMountAuditFallback(t *testing.T) {
	const source = "../../../internal/erofssigned/testdata/prism-native.erofs"
	envelope, err := erofssigned.Inspect(source)
	require.NoError(t, err)
	data, err := os.ReadFile(source)
	require.NoError(t, err)

	for _, tc := range []struct {
		name            string
		optIn, rejected bool
		signedErr       error
		audit           []bool
		retryErr        error
		corrupt         bool
		badSignature    bool
		calls           []string
		wantErr         error
	}{
		{name: "default strict", rejected: true, signedErr: unix.EKEYREJECTED, calls: []string{"signed"}, wantErr: unix.EKEYREJECTED},
		{name: "enforcing or no active policy", optIn: true, rejected: true, signedErr: unix.EKEYREJECTED, audit: []bool{false}, calls: []string{"signed", "audit"}, wantErr: unix.EKEYREJECTED},
		{name: "unrelated activation error", optIn: true, signedErr: unix.EIO, calls: []string{"signed"}, wantErr: unix.EIO},
		{name: "unparseable signature with fallback disabled", badSignature: true},
		{name: "unparseable signature with no audit mode", optIn: true, badSignature: true, audit: []bool{false}, calls: []string{"audit"}},
		{name: "unparseable signature audits without kernel signature load", optIn: true, badSignature: true, audit: []bool{true, true}, calls: []string{"audit", "integrity", "open", "audit", "mount"}},
		{name: "malformed CMS rejected by kernel audits", optIn: true, rejected: true, signedErr: unix.EBADMSG, audit: []bool{true, true}, calls: []string{"signed", "audit", "integrity", "open", "audit", "mount"}},
		{name: "valid signer stays signed", optIn: true, calls: []string{"signed", "open", "mount"}},
		{name: "rejected signer audits", optIn: true, rejected: true, signedErr: unix.EKEYREJECTED, audit: []bool{true, true}, calls: []string{"signed", "audit", "integrity", "open", "audit", "mount"}},
		{name: "unknown signer audits", optIn: true, rejected: true, signedErr: unix.ENOKEY, audit: []bool{true, true}, calls: []string{"signed", "audit", "integrity", "open", "audit", "mount"}},
		{name: "signed rollback failed", optIn: true, signedErr: errors.Join(unix.ENOKEY, unix.EBUSY), calls: []string{"signed"}, wantErr: unix.EBUSY},
		{name: "mode changed", optIn: true, rejected: true, signedErr: unix.ENOKEY, audit: []bool{true, false}, calls: []string{"signed", "audit", "integrity", "open", "audit", "close"}, wantErr: unix.ENOKEY},
		{name: "retry fails", optIn: true, rejected: true, signedErr: unix.ENOKEY, audit: []bool{true}, retryErr: unix.EBUSY, calls: []string{"signed", "audit", "integrity"}, wantErr: unix.EBUSY},
		{name: "verified read fails", optIn: true, rejected: true, signedErr: unix.ENOKEY, audit: []bool{true}, corrupt: true, calls: []string{"signed", "audit", "integrity", "open", "close"}, wantErr: unix.ENOKEY},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mount.Mount{Source: source, Type: "erofs", Options: []string{"ro", "loop", erofssigned.MountOption}}
			if tc.optIn {
				m.Options = append(m.Options, erofssigned.AuditFallbackOption)
			}
			e, err := inspectSignedMount(m)
			require.NoError(t, err)
			require.Equal(t, envelope, e)
			if tc.badSignature {
				e.Signature = e.Signature[:len(e.Signature)-1]
			}
			var calls []string
			mp := t.TempDir()
			var signed, signedID, active, activeID string
			var checks int
			ops := signedMountOps{
				activate: func(_, name, id string, _ *erofssigned.Envelope) (uint64, bool, error) {
					calls = append(calls, "signed")
					signed, active = name, name
					signedID, activeID = id, id
					require.Equal(t, id, readMapperRecord(t, mp))
					return 42, tc.rejected, tc.signedErr
				},
				integrity: func(path, name, id string, retry *erofssigned.Envelope) (uint64, error) {
					calls = append(calls, "integrity")
					require.Equal(t, source, path)
					require.Same(t, e, retry)
					require.NotEqual(t, signed, name)
					require.NotEqual(t, signedID, id)
					require.True(t, strings.HasPrefix(name, auditMapperPrefix))
					active = name
					activeID = id
					require.Equal(t, id, readMapperRecord(t, mp))
					return 42, tc.retryErr
				},
				audit: func() bool {
					calls = append(calls, "audit")
					require.Less(t, checks, len(tc.audit))
					checks++
					return tc.audit[checks-1]
				},
				open: func(path string, dev uint64) (io.ReaderAt, io.Closer, error) {
					calls = append(calls, "open")
					require.Equal(t, dmverity.DevicePath(active), path)
					require.Equal(t, uint64(42), dev)
					contents := bytes.Clone(data)
					if tc.corrupt {
						contents[1024] ^= 1
					}
					r := bytes.NewReader(contents)
					return r, io.NopCloser(r), nil
				},
				close: func(name string) error {
					calls = append(calls, "close")
					require.Equal(t, activeID, name)
					return nil
				},
				mount: func(m mount.Mount, _ string) error {
					calls = append(calls, "mount")
					require.Equal(t, mount.Mount{Type: "erofs", Source: dmverity.DevicePath(active), Options: []string{"ro"}}, m)
					return nil
				},
			}
			_, err = mountSigned(t.Context(), m, mp, e, ops)
			if tc.badSignature && len(tc.audit) < 2 {
				require.ErrorContains(t, err, "signature is not DER PKCS7 SignedData")
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			require.Equal(t, tc.calls, calls)
			if activeID != "" {
				require.Equal(t, activeID, readMapperRecord(t, mp))
			}
		})
	}
}

func readMapperRecord(t *testing.T, mp string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(mp, mapperRecord))
	require.NoError(t, err)
	return string(b)
}

func TestSignedMapperRecovery(t *testing.T) {
	const source = "../../../internal/erofssigned/testdata/prism-native.erofs"
	envelope, err := erofssigned.Inspect(source)
	require.NoError(t, err)
	data, err := os.ReadFile(source)
	require.NoError(t, err)
	dir := t.TempDir()
	targets := filepath.Join(dir, "mounts")
	ctx := namespaces.WithNamespace(t.Context(), "test")
	mappers := map[string]string{} // UUID to mapper name (our fake kernel state).
	var lastID string
	var interrupt bool
	var removeErr error
	ops := signedMountOps{
		activate: func(_, name, id string, _ *erofssigned.Envelope) (uint64, bool, error) {
			lastID = id
			mappers[id] = name
			if interrupt {
				panic("stopped after mapper creation")
			}
			return 42, false, nil
		},
		open: func(string, uint64) (io.ReaderAt, io.Closer, error) {
			r := bytes.NewReader(data)
			return r, io.NopCloser(r), nil
		},
		mount: func(mount.Mount, string) error { return nil },
		close: func(id string) error {
			if removeErr != nil {
				return removeErr
			}
			delete(mappers, id) // Repeated removal of an absent UUID succeeds.
			return nil
		},
	}
	reopen := func() mount.Manager {
		db, err := bolt.Open(filepath.Join(dir, "mounts.db"), 0600, nil)
		require.NoError(t, err)
		mm, err := manager.NewManager(db, targets, manager.WithMountHandler("erofs", signedTestHandler{envelope, ops}))
		require.NoError(t, err)
		return mm
	}
	spec := []mount.Mount{{Type: "erofs", Source: source, Options: []string{mount.NoReuseOption}}}
	mm := reopen()
	first, err := mm.Activate(ctx, "first", spec)
	require.NoError(t, err)
	mp := first.Active[0].MountPoint
	firstID := lastID
	second, err := mm.Activate(ctx, "second", spec)
	require.NoError(t, err)
	secondID := lastID
	require.NotEqual(t, firstID, secondID)
	require.NotEqual(t, first.Active[0].Source, second.Active[0].Source)

	removeErr = unix.EBUSY
	require.ErrorIs(t, mm.Deactivate(ctx, "first"), unix.EBUSY)
	require.Equal(t, firstID, readMapperRecord(t, mp))
	require.Contains(t, mappers, firstID)
	require.NoError(t, mm.(io.Closer).Close())

	removeErr = nil
	mm = reopen()
	cc, err := mm.(metadata.Collector).StartCollection(ctx)
	require.NoError(t, err)
	require.NoError(t, cc.Finish())
	require.NoDirExists(t, filepath.Dir(mp))
	require.NotContains(t, mappers, firstID)
	require.Contains(t, mappers, secondID, "cleaning one activation must not touch the other")

	interrupt = true
	require.PanicsWithValue(t, "stopped after mapper creation", func() {
		_, _ = mm.Activate(ctx, "interrupted", spec)
	})
	orphanID := lastID
	require.Contains(t, mappers, orphanID)
	require.NoError(t, mm.(io.Closer).Close())
	mm = reopen()
	defer func() { require.NoError(t, mm.(io.Closer).Close()) }()
	interrupt = false
	_, err = mm.Activate(ctx, "interrupted", spec)
	require.NoError(t, err)
	require.NotEqual(t, orphanID, lastID)
	require.NotContains(t, mappers, orphanID)
	require.Contains(t, mappers, lastID)
	require.Contains(t, mappers, secondID)
}

type signedTestHandler struct {
	envelope *erofssigned.Envelope
	ops      signedMountOps
}

func (h signedTestHandler) Mount(ctx context.Context, m mount.Mount, mp string, _ []mount.ActiveMount) (mount.ActiveMount, error) {
	if err := os.Mkdir(mp, 0700); err != nil {
		return mount.ActiveMount{}, err
	}
	return mountSigned(ctx, m, mp, h.envelope, h.ops)
}

func (h signedTestHandler) Unmount(ctx context.Context, mp string) error {
	return unmountErofs(ctx, mp, func(string, int) error { return nil }, h.ops.close)
}
