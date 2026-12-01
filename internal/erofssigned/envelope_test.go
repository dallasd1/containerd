// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofssigned

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func fixture(t testing.TB, block uint32, mutate func(*Metadata)) []byte {
	t.Helper()
	sig, err := asn1.Marshal(struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: []byte{0x30, 0}}})
	require.NoError(t, err)
	offset := int64(8192 + 2*block)
	b := make([]byte, offset)
	binary.LittleEndian.PutUint32(b[1024:], 0xe0f5e1e2)
	b[1036] = 12
	binary.LittleEndian.PutUint32(b[1060:], 2)
	copy(b[8192:], "verity\x00\x00")
	binary.LittleEndian.PutUint32(b[8200:], 1)
	binary.LittleEndian.PutUint32(b[8204:], 1)
	b[8208] = 1
	copy(b[8224:], "sha256")
	binary.LittleEndian.PutUint32(b[8256:], block)
	binary.LittleEndian.PutUint32(b[8260:], block)
	binary.LittleEndian.PutUint64(b[8264:], 8192/uint64(block))
	b = append(b, sig...)
	m := Metadata{3, strings.Repeat("ab", 32), 8192, offset, int64(len(sig))}
	if mutate != nil {
		mutate(&m)
	}
	return frame(t, b, m)
}

func frame(t testing.TB, b []byte, m Metadata) []byte {
	t.Helper()
	var trailer [TrailerSize]byte
	copy(trailer[:8], Magic)
	binary.LittleEndian.PutUint32(trailer[8:12], uint32(m.Version))
	binary.LittleEndian.PutUint64(trailer[16:24], uint64(m.HashOffset))
	binary.LittleEndian.PutUint64(trailer[24:32], uint64(m.SignatureOffset))
	binary.LittleEndian.PutUint64(trailer[32:40], uint64(m.SignatureSize))
	root, err := hex.DecodeString(m.RootHash)
	require.NoError(t, err)
	copy(trailer[40:72], root)
	return append(b, trailer[:]...)
}

func TestRead(t *testing.T) {
	for _, block := range []uint32{512, 4096} {
		data := fixture(t, block, nil)
		e, err := Read(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		require.Equal(t, int64(8192), e.HashOffset)
		require.NotEmpty(t, e.Signature)
	}
	for name, mutate := range map[string]func(*Metadata){
		"version":    func(m *Metadata) { m.Version = 1 },
		"negative":   func(m *Metadata) { m.HashOffset = -4096 },
		"alignment":  func(m *Metadata) { m.HashOffset++ },
		"empty tree": func(m *Metadata) { m.SignatureOffset = m.HashOffset },
		"overlap":    func(m *Metadata) { m.SignatureSize++ },
		"overflow":   func(m *Metadata) { m.SignatureOffset = math.MaxInt64 },
		"huge sig":   func(m *Metadata) { m.SignatureSize = 1048577 },
	} {
		t.Run(name, func(t *testing.T) {
			b := fixture(t, 4096, mutate)
			_, err := Read(bytes.NewReader(b), int64(len(b)))
			require.Error(t, err)
		})
	}
}

func TestReadRejectsMalformed(t *testing.T) {
	valid := fixture(t, 4096, nil)
	for name, data := range map[string][]byte{
		"truncated": valid[:len(valid)-1],
		"trailing":  append(bytes.Clone(valid), 0),
		"missing":   valid[:TrailerSize-1],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Read(bytes.NewReader(data), int64(len(data)))
			require.Error(t, err)
		})
	}
	for name, mutate := range map[string]func([]byte){
		"trailer magic":    func(b []byte) { b[len(b)-TrailerSize] = 0 },
		"flags":            func(b []byte) { b[len(b)-TrailerSize+12] = 1 },
		"trailer reserved": func(b []byte) { b[len(b)-1] = 1 },
		"verity version":   func(b []byte) { b[8200] = 2 },
		"zero UUID":        func(b []byte) { b[8208] = 0 },
		"data blocks":      func(b []byte) { binary.LittleEndian.PutUint64(b[8264:], math.MaxUint64) },
		"block size":       func(b []byte) { binary.LittleEndian.PutUint32(b[8256:], 8192) },
		"hash type":        func(b []byte) { b[8204] = 0 },
		"salt":             func(b []byte) { binary.LittleEndian.PutUint16(b[8272:], 257) },
		"extra device":     func(b []byte) { b[1110] = 1 },
		"coverage":         func(b []byte) { binary.LittleEndian.PutUint32(b[1060:], 3) },
		"short extent": func(b []byte) {
			b[1036] = 9
			binary.LittleEndian.PutUint32(b[1060:], 1)
		},
		"superblock": func(b []byte) { b[1024] = 0 },
		"signature":  func(b []byte) { b[16384] = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			b := bytes.Clone(valid)
			mutate(b)
			_, err := Read(bytes.NewReader(b), int64(len(b)))
			require.Error(t, err)
		})
	}
}

func TestVerifySuperblock(t *testing.T) {
	b := fixture(t, 4096, nil)
	e, err := Read(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	r := &countingReaderAt{ReaderAt: bytes.NewReader(b)}
	require.NoError(t, e.VerifySuperblock(r))
	require.Equal(t, 128, r.bytesRead)
	b[superOffset] ^= 1
	require.ErrorContains(t, e.VerifySuperblock(bytes.NewReader(b)), "differs")
	fault := errors.New("verity data verification failed")
	require.ErrorIs(t, e.VerifySuperblock(failingReaderAt{fault}), fault)
	require.Error(t, e.VerifySuperblock(bytes.NewReader(b[:superOffset+127])))
}

type failingReaderAt struct{ err error }

func (r failingReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, r.err
}

func TestInspect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "layer.erofs")
	require.NoError(t, os.WriteFile(path, fixture(t, 4096, nil), 0600))
	e, err := Inspect(path)
	require.NoError(t, err)
	require.NotNil(t, e, "cache paths must recognize signed layers without Apply markers")
	require.NoError(t, os.WriteFile(path+Marker, nil, 0600))
	require.NoError(t, os.Truncate(path, 8192))
	_, err = Inspect(path)
	require.Error(t, err, "cached signed intent must survive a stripped footer")
	require.NoError(t, os.Remove(path+Marker))
	e, err = Inspect(path)
	require.NoError(t, err)
	require.Nil(t, e)
	var legacy [16]byte
	copy(legacy[:8], legacyMagic)
	old := append(fixture(t, 4096, nil), legacy[:]...)
	require.NoError(t, os.WriteFile(path, old, 0600))
	_, err = Inspect(path)
	require.ErrorContains(t, err, "legacy", "old signed caches must never be treated as plain")
	v2 := fixture(t, 4096, nil)
	copy(v2[len(v2)-TrailerSize:], legacyV2)
	binary.LittleEndian.PutUint32(v2[len(v2)-TrailerSize+8:], 2)
	require.NoError(t, os.WriteFile(path, v2, 0600))
	_, err = Inspect(path)
	require.ErrorContains(t, err, "legacy", "binding-era signed caches must never be treated as plain")
}

func TestReadIsBounded(t *testing.T) {
	b := fixture(t, 4096, nil)
	r := &countingReaderAt{ReaderAt: bytes.NewReader(b)}
	_, err := Read(r, int64(len(b)))
	require.NoError(t, err)
	require.Less(t, r.bytesRead, 8192, "mount inspection must not hash the protected data region")
}

type countingReaderAt struct {
	io.ReaderAt
	bytesRead int
}

func (r *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	r.bytesRead += n
	return n, err
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(Magic))
	f.Add([]byte{})
	f.Add(fixture(f, 4096, nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = Read(bytes.NewReader(b), int64(len(b)))
	})
}
