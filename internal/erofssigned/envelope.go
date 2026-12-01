// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

// Package erofssigned parses signed native EROFS layers. Parsing is not
// authorization: the kernel must activate a signature-verified verity mapping.
package erofssigned

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	MediaType   = "application/vnd.erofs.layer.v1+dmverity"
	MountOption = "X-containerd.erofs.signed"
	Magic       = "EROFSVS3"
	Marker      = ".signed"
	TrailerSize = 96

	AuditFallbackOption = "X-containerd.erofs.signed-ipe-audit"

	dataAlignment = 4096
	superOffset   = 1024
	legacyV2      = "EROFSVS2"
	legacyMagic   = "EROFSSG1"
)

type Metadata struct {
	Version         int
	RootHash        string
	HashOffset      int64
	SignatureOffset int64
	SignatureSize   int64
}

type Envelope struct {
	Metadata
	Signature     []byte
	DataBlockSize uint32
	HashBlockSize uint32
	Salt          []byte
	superblock    [128]byte
}

func legacyTrailer(trailer *[TrailerSize]byte) bool {
	return string(trailer[:8]) == legacyV2 ||
		string(trailer[TrailerSize-16:TrailerSize-8]) == legacyMagic
}

// Read reads only bounded framing and superblocks, never the full layer.
func Read(r io.ReaderAt, size int64) (*Envelope, error) {
	e, err := ReadLayout(r, size)
	if err != nil {
		return nil, err
	}
	if err := e.ValidateSignatureFraming(); err != nil {
		return nil, err
	}
	return e, nil
}

// ReadLayout validates all layer framing and geometry, but reads the bounded
// signature region as opaque bytes. It makes no claim about the signature.
func ReadLayout(r io.ReaderAt, size int64) (*Envelope, error) {
	var trailer [TrailerSize]byte
	if size < TrailerSize {
		return nil, errors.New("signed EROFS: missing trailer")
	}
	start := size - TrailerSize
	if _, err := r.ReadAt(trailer[:], start); err != nil {
		return nil, err
	}
	if legacyTrailer(&trailer) {
		return nil, errors.New("signed EROFS: legacy envelope is unsupported")
	}
	u32 := binary.LittleEndian.Uint32
	u64 := binary.LittleEndian.Uint64
	if string(trailer[:8]) != Magic || u32(trailer[8:12]) != 3 ||
		u32(trailer[12:16]) != 0 || !allZero(trailer[72:]) {
		return nil, errors.New("signed EROFS: invalid trailer")
	}
	e := Envelope{Metadata: Metadata{
		Version:         3,
		RootHash:        hex.EncodeToString(trailer[40:72]),
		HashOffset:      int64(u64(trailer[16:24])),
		SignatureOffset: int64(u64(trailer[24:32])),
		SignatureSize:   int64(u64(trailer[32:40])),
	}}
	if e.HashOffset < dataAlignment || e.HashOffset%dataAlignment != 0 ||
		e.SignatureOffset <= e.HashOffset || e.SignatureOffset > start ||
		e.SignatureSize < 1 || e.SignatureSize > 1048576 ||
		e.SignatureSize != start-e.SignatureOffset {
		return nil, errors.New("signed EROFS: invalid envelope geometry")
	}
	if err := validateGeometry(r, &e); err != nil {
		return nil, err
	}
	e.Signature = make([]byte, int(e.SignatureSize))
	if _, err := r.ReadAt(e.Signature, e.SignatureOffset); err != nil {
		return nil, err
	}
	return &e, nil
}

// ValidateSignatureFraming checks the outer DER SignedData wrapper. The
// kernel parses and verifies the signature itself.
func (e *Envelope) ValidateSignatureFraming() error {
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	rest, err := asn1.Unmarshal(e.Signature, &ci)
	if err != nil || len(rest) != 0 || !ci.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) || len(ci.Content.Bytes) == 0 {
		return errors.New("signed EROFS: signature is not DER PKCS7 SignedData")
	}
	return nil
}

// VerifySuperblock confirms the parsed geometry through dm-verity before
// mounting. Only a signature-bearing mapper authenticates the root hash.
func (e *Envelope) VerifySuperblock(verified io.ReaderAt) error {
	var sb [128]byte
	if _, err := verified.ReadAt(sb[:], superOffset); err != nil {
		return fmt.Errorf("signed EROFS: read verified superblock: %w", err)
	}
	if sb != e.superblock {
		return errors.New("signed EROFS: verified superblock differs from parsed superblock")
	}
	return nil
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func validateGeometry(r io.ReaderAt, e *Envelope) error {
	var sb [512]byte
	if _, err := r.ReadAt(sb[:], e.HashOffset); err != nil {
		return err
	}
	u32 := binary.LittleEndian.Uint32
	u64 := binary.LittleEndian.Uint64
	dataBlock, hashBlock, blocks := uint64(u32(sb[64:68])), uint64(u32(sb[68:72])), u64(sb[72:80])
	saltSize := binary.LittleEndian.Uint16(sb[80:82])
	validBlock := func(n uint64) bool { return n == 512 || n == 4096 }
	if string(sb[:8]) != "verity\x00\x00" || u32(sb[8:12]) != 1 || u32(sb[12:16]) != 1 ||
		string(bytes.TrimRight(sb[32:64], "\x00")) != "sha256" ||
		!validBlock(dataBlock) || !validBlock(hashBlock) ||
		uint64(e.HashOffset)%dataBlock != 0 || uint64(e.HashOffset)%hashBlock != 0 ||
		blocks != uint64(e.HashOffset)/dataBlock ||
		saltSize > 256 || allZero(sb[16:32]) {
		return errors.New("signed EROFS: unsupported verity geometry")
	}
	// With the allowed block sizes and int64-bounded data region this sum
	// cannot overflow. The tree contains successive ceil(N / hashesPerBlock) levels.
	treeBlocks := uint64(0)
	for n := blocks; n > 1; {
		n = (n-1)/(hashBlock/32) + 1
		treeBlocks += n
	}
	if uint64(e.SignatureOffset-e.HashOffset) != (treeBlocks+1)*hashBlock {
		return errors.New("signed EROFS: incorrect verity tree extent")
	}
	fs := e.superblock[:]
	if _, err := r.ReadAt(fs, superOffset); err != nil {
		return err
	}
	blockBits := fs[12]
	fsSize := uint64(u32(fs[36:40])) << blockBits
	if blockBits < 9 || blockBits > 12 || u32(fs[:]) != 0xe0f5e1e2 ||
		fsSize < superOffset+uint64(len(fs)) ||
		(fsSize+dataAlignment-1)&^uint64(dataAlignment-1) != uint64(e.HashOffset) ||
		binary.LittleEndian.Uint16(fs[86:88]) != 0 {
		return errors.New("signed EROFS: invalid or multi-device EROFS geometry")
	}
	e.DataBlockSize = uint32(dataBlock)
	e.HashBlockSize = uint32(hashBlock)
	e.Salt = bytes.Clone(sb[88 : 88+int(saltSize)])
	return nil
}

// Inspect recognizes the on-disk envelope even on cache paths which skip Apply.
// Apply's local marker additionally detects a stripped or damaged cached footer;
// it carries no authorization, signature selection, or alternate snapshot identity.
func Inspect(path string) (*Envelope, error) {
	e, err := InspectLayout(path)
	if err != nil || e == nil {
		return e, err
	}
	if err := e.ValidateSignatureFraming(); err != nil {
		return nil, err
	}
	return e, nil
}

// InspectLayout recognizes an envelope without interpreting its signature.
func InspectLayout(path string) (*Envelope, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	_, markerErr := os.Stat(path + Marker)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return nil, markerErr
	}
	if !fi.Mode().IsRegular() {
		if markerErr == nil {
			return nil, errors.New("signed EROFS: expected a regular layer blob")
		}
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return nil, err
	}
	var trailer [TrailerSize]byte
	if fi.Size() >= TrailerSize {
		if _, err := f.ReadAt(trailer[:], fi.Size()-TrailerSize); err != nil {
			return nil, err
		}
	}
	if markerErr != nil && string(trailer[:8]) != Magic && !legacyTrailer(&trailer) {
		return nil, nil
	}
	return ReadLayout(f, fi.Size())
}
