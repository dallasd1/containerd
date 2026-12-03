// Copyright The containerd Authors.
// SPDX-License-Identifier: Apache-2.0

// Package erofssigned parses signed native EROFS layer layouts.
// The kernel parses and verifies the signature at mapper activation.
package erofssigned

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// LayerMediaType selects opt-in ingestion of signed EROFS blobs.
	LayerMediaType = "application/vnd.erofs.layer.v1+dmverity"

	MountOption = "X-containerd.erofs.signed"
	Magic       = "EROFSVS1"
	Marker      = ".signed"
	FooterSize  = 68

	footerVersion    = 1
	maxSignatureSize = 1 << 20
	dataAlignment    = 4096
	superOffset      = 1024
	verityMagic      = "verity\x00\x00"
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

// ReadLayout validates the layer framing and geometry without parsing the
// signature or reading the full layer.
//
// Layer layout:
//
//	| 0: padded EROFS | H: verity superblock + tree | S: PKCS#7 | F: footer | EOF
//
// H is HashOffset, S is SignatureOffset, and F is EOF - FooterSize.
func ReadLayout(r io.ReaderAt, size int64) (*Envelope, error) {
	return readLayout(r, size, true)
}

func readLayout(r io.ReaderAt, size int64, required bool) (*Envelope, error) {
	var footer [FooterSize]byte
	if size < FooterSize {
		if !required {
			return nil, nil
		}
		return nil, errors.New("signed EROFS: missing footer")
	}
	footerStart := size - FooterSize
	if _, err := r.ReadAt(footer[:], footerStart); err != nil {
		return nil, err
	}
	// Integer fields are little-endian; slice indices are relative to the footer.
	u32 := binary.LittleEndian.Uint32
	u64 := binary.LittleEndian.Uint64
	hashOffset := int64(u64(footer[12:20]))
	if !required {
		// An ordinary EROFS file can coincidentally contain the footer magic.
		// For unmarked blobs, also require a verity superblock at the named offset.
		if string(footer[:8]) != Magic || hashOffset < dataAlignment ||
			hashOffset%dataAlignment != 0 || hashOffset > footerStart-512 {
			return nil, nil
		}
		var magic [len(verityMagic)]byte
		if _, err := r.ReadAt(magic[:], hashOffset); err != nil {
			return nil, err
		}
		if string(magic[:]) != verityMagic {
			return nil, nil
		}
	}
	if string(footer[:8]) != Magic || u32(footer[8:12]) != footerVersion {
		return nil, errors.New("signed EROFS: invalid footer")
	}
	e := Envelope{Metadata: Metadata{
		Version:         footerVersion,
		RootHash:        hex.EncodeToString(footer[36:68]),
		HashOffset:      hashOffset,
		SignatureOffset: int64(u64(footer[20:28])),
		SignatureSize:   int64(u64(footer[28:36])),
	}}
	if e.HashOffset < dataAlignment || e.HashOffset%dataAlignment != 0 ||
		e.SignatureOffset <= e.HashOffset || e.SignatureOffset > footerStart ||
		e.SignatureSize < 1 || e.SignatureSize > maxSignatureSize ||
		e.SignatureSize != footerStart-e.SignatureOffset {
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

// validateGeometry checks that dm-verity covers the entire single-device EROFS
// image and that the hash region ends where the signature begins. The kernel
// verifies blocks using the dm-verity table, not the layer footer. The block
// sizes and salt read here are used to build that table.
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
	if string(sb[:8]) != verityMagic || u32(sb[8:12]) != 1 || u32(sb[12:16]) != 1 ||
		string(bytes.TrimRight(sb[32:64], "\x00")) != "sha256" ||
		!validBlock(dataBlock) || !validBlock(hashBlock) ||
		blocks != uint64(e.HashOffset)/dataBlock ||
		saltSize > 256 {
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

// InspectLayout identifies signed native EROFS when reopening a cached layer
// without its OCI media type. The footer and verity superblock identify the
// format. A .signed marker requires a valid envelope even if the magic is
// missing or damaged. The marker contains no mapping metadata: the root hash,
// offsets, and signature are in the layer blob itself.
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
	return readLayout(f, fi.Size(), markerErr == nil)
}
