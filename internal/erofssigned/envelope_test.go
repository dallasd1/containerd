// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

package erofssigned

import (
	"bytes"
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
	sig := []byte("opaque signature")
	offset := int64(8192 + 2*block)
	b := make([]byte, offset)
	binary.LittleEndian.PutUint32(b[1024:], 0xe0f5e1e2)
	b[1036] = 12
	binary.LittleEndian.PutUint32(b[1060:], 2)
	copy(b[8192:], "verity\x00\x00")
	binary.LittleEndian.PutUint32(b[8200:], 1)
	binary.LittleEndian.PutUint32(b[8204:], 1)
	copy(b[8224:], "sha256")
	binary.LittleEndian.PutUint32(b[8256:], block)
	binary.LittleEndian.PutUint32(b[8260:], block)
	binary.LittleEndian.PutUint64(b[8264:], 8192/uint64(block))
	b = append(b, sig...)
	m := Metadata{footerVersion, strings.Repeat("ab", 32), 8192, offset, int64(len(sig))}
	if mutate != nil {
		mutate(&m)
	}
	return frame(t, b, m)
}

func frame(t testing.TB, b []byte, m Metadata) []byte {
	t.Helper()
	var footer [FooterSize]byte
	copy(footer[:8], Magic)
	binary.LittleEndian.PutUint32(footer[8:12], uint32(m.Version))
	binary.LittleEndian.PutUint64(footer[12:20], uint64(m.HashOffset))
	binary.LittleEndian.PutUint64(footer[20:28], uint64(m.SignatureOffset))
	binary.LittleEndian.PutUint64(footer[28:36], uint64(m.SignatureSize))
	root, err := hex.DecodeString(m.RootHash)
	require.NoError(t, err)
	copy(footer[36:68], root)
	return append(b, footer[:]...)
}

func TestRead(t *testing.T) {
	for _, block := range []uint32{512, 4096} {
		data := fixture(t, block, nil)
		e, err := ReadLayout(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		require.Equal(t, int64(8192), e.HashOffset)
		require.Equal(t, []byte("opaque signature"), e.Signature)
	}
	for name, mutate := range map[string]func(*Metadata){
		"version":    func(m *Metadata) { m.Version++ },
		"negative":   func(m *Metadata) { m.HashOffset = -4096 },
		"alignment":  func(m *Metadata) { m.HashOffset++ },
		"empty tree": func(m *Metadata) { m.SignatureOffset = m.HashOffset },
		"overlap":    func(m *Metadata) { m.SignatureSize++ },
		"overflow":   func(m *Metadata) { m.SignatureOffset = math.MaxInt64 },
		"empty sig":  func(m *Metadata) { m.SignatureSize = 0 },
		"huge sig":   func(m *Metadata) { m.SignatureSize = maxSignatureSize + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			b := fixture(t, 4096, mutate)
			_, err := ReadLayout(bytes.NewReader(b), int64(len(b)))
			require.Error(t, err)
		})
	}
}

func TestReadRejectsMalformed(t *testing.T) {
	valid := fixture(t, 4096, nil)
	for name, data := range map[string][]byte{
		"truncated": valid[:len(valid)-1],
		"trailing":  append(bytes.Clone(valid), 0),
		"missing":   valid[:FooterSize-1],
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadLayout(bytes.NewReader(data), int64(len(data)))
			require.Error(t, err)
		})
	}
	for name, mutate := range map[string]func([]byte){
		"footer magic":   func(b []byte) { b[len(b)-FooterSize] = 0 },
		"verity version": func(b []byte) { b[8200] = 2 },
		"data blocks":    func(b []byte) { binary.LittleEndian.PutUint64(b[8264:], math.MaxUint64) },
		"block size":     func(b []byte) { binary.LittleEndian.PutUint32(b[8256:], 8192) },
		"hash type":      func(b []byte) { b[8204] = 0 },
		"salt":           func(b []byte) { binary.LittleEndian.PutUint16(b[8272:], 257) },
		"extra device":   func(b []byte) { b[1110] = 1 },
		"coverage":       func(b []byte) { binary.LittleEndian.PutUint32(b[1060:], 3) },
		"short extent": func(b []byte) {
			b[1036] = 9
			binary.LittleEndian.PutUint32(b[1060:], 1)
		},
		"superblock": func(b []byte) { b[1024] = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			b := bytes.Clone(valid)
			mutate(b)
			_, err := ReadLayout(bytes.NewReader(b), int64(len(b)))
			require.Error(t, err)
		})
	}
}

func TestVerifySuperblock(t *testing.T) {
	b := fixture(t, 4096, nil)
	e, err := ReadLayout(bytes.NewReader(b), int64(len(b)))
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
	e, err := InspectLayout(path)
	require.NoError(t, err)
	require.NotNil(t, e, "cache paths must recognize signed layers without Apply markers")
	require.NoError(t, os.WriteFile(path+Marker, nil, 0600))
	require.NoError(t, os.Truncate(path, 8192))
	_, err = InspectLayout(path)
	require.Error(t, err, "cached signed intent must survive a stripped footer")
	require.NoError(t, os.Remove(path+Marker))
	e, err = InspectLayout(path)
	require.NoError(t, err)
	require.Nil(t, e)
}

func TestInspectDistinguishesOrdinaryFooterBytes(t *testing.T) {
	b := fixture(t, 4096, nil)
	path := filepath.Join(t.TempDir(), "layer.erofs")
	plain := bytes.Clone(b)
	clear(plain[8192 : 8192+len(verityMagic)])
	require.NoError(t, os.WriteFile(path, plain, 0600))
	e, err := InspectLayout(path)
	require.NoError(t, err)
	require.Nil(t, e)
	_, err = ReadLayout(bytes.NewReader(plain), int64(len(plain)))
	require.ErrorContains(t, err, "unsupported dm-verity parameters")

	require.NoError(t, os.WriteFile(path+Marker, nil, 0600))
	_, err = InspectLayout(path)
	require.ErrorContains(t, err, "unsupported dm-verity parameters")
	require.NoError(t, os.Remove(path+Marker))

	// Once both format identifiers match, an invalid footer is an error even
	// without the ingestion marker.
	b[len(b)-FooterSize+8]++
	require.NoError(t, os.WriteFile(path, b, 0600))
	_, err = InspectLayout(path)
	require.ErrorContains(t, err, "invalid footer")
}

func TestReadIsBounded(t *testing.T) {
	b := fixture(t, 4096, nil)
	r := &countingReaderAt{ReaderAt: bytes.NewReader(b)}
	_, err := ReadLayout(r, int64(len(b)))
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
		_, _ = ReadLayout(bytes.NewReader(b), int64(len(b)))
	})
}
