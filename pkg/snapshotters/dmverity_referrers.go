/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package snapshotters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/core/remotes"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/internal/kmutex"
	"github.com/containerd/errdefs"
	"github.com/containerd/go-dmverity/pkg/verity"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	sourceLayerDigestAnnotation = erofsAnnotationPrefix + "dmverity.source-layer-digest"
	layerRootHashAnnotation     = erofsAnnotationPrefix + "dmverity.root-hash"

	signatureArtifactType          = "application/vnd.containerd.erofs.dmverity.v1"
	erofsMetadataArtifactMediaType = "application/vnd.containerd.erofs.metadata.v1"
	merkleTreeArtifactMediaType    = "application/vnd.containerd.erofs.dmverity.merkle-tree.v1"
	layerSignatureMediaType        = "application/vnd.containerd.erofs.dmverity.layer-signature.v1+pkcs7"
	dmverityBundleContentLabel     = "containerd.io/gc.ref.content.dmverity"
	dmverityNoReferrerLabel        = "containerd.io/snapshot/erofs.dmverity.no-referrer"
)

var dmverityObservationLocks = kmutex.New()

// PrepareDmverityLayer selects the snapshot key and identity policy for a layer.
func PrepareDmverityLayer(_ context.Context, desc ocispec.Descriptor, chainID, parent string) (snapshots.LayerPreparation, error) {
	labels, err := DmveritySnapshotLabels(desc)
	if err != nil {
		return snapshots.LayerPreparation{}, err
	}
	expectedRootHash := labels[dmverityReferrerRootHashLabel]
	expectedSignatureDigest := labels[dmverityReferrerSignatureDigestLabel]
	expectedSigned := len(labels) > 0
	preparation := snapshots.LayerPreparation{
		Key:    chainID,
		Labels: labels,
		ValidateExisting: func(info snapshots.Info) error {
			if expectedSigned && info.Parent != parent {
				return fmt.Errorf("existing signed snapshot has parent %q, expected %q", info.Parent, parent)
			}
			return validateDmveritySnapshot(info.Labels, expectedRootHash, expectedSignatureDigest, expectedSigned)
		},
	}
	if len(labels) > 0 {
		target, err := ParseDmverityTarget(desc.Annotations[TargetLayerDmverityLabel])
		if err != nil {
			return snapshots.LayerPreparation{}, err
		}
		if err := target.Referrer.Validate(); err != nil {
			return snapshots.LayerPreparation{}, fmt.Errorf("invalid dm-verity referrer digest: %w", err)
		}
		preparation.Key, err = DmveritySnapshotKey(chainID, parent, expectedRootHash, expectedSignatureDigest)
		if err != nil {
			return snapshots.LayerPreparation{}, err
		}
		// Retire the chain with its referrer, not the shared image config.
		preparation.GCContent = target.Referrer
		preparation.GCQualifier = "dmverity-" + digest.FromString(preparation.Key).Encoded()
	}
	return preparation, nil
}

// DmverityImageSnapshotKey resolves the selected signed chain from retained
// artifacts, using the same preparation policy as unpack. Legacy signed keys
// are not adopted or modified; the selected chain is materialized alongside them.
func DmverityImageSnapshotKey(ctx context.Context, store content.Store, target ocispec.Descriptor, platform platforms.MatchComparer) (string, error) {
	key, err := LookupDmverityImageSnapshotKey(ctx, store, target, platform)
	if err == nil && key == "" {
		return "", fmt.Errorf("image %s has no selected signed snapshot chain", target.Digest)
	}
	return key, err
}

// LookupDmverityImageSnapshotKey returns an empty key for an unsigned image.
// A retained signed observation requires a complete, valid signed chain.
func LookupDmverityImageSnapshotKey(ctx context.Context, store content.Store, target ocispec.Descriptor, platform platforms.MatchComparer) (string, error) {
	children := images.LimitManifests(images.FilterPlatforms(images.ChildrenHandler(store), platform), platform, 1)
	var key string
	handler := images.HandlerFunc(func(ctx context.Context, desc ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		selected, err := children(ctx, desc)
		if err != nil || !images.IsManifestType(desc.MediaType) {
			return selected, err
		}
		targets, _, err := loadRetainedDmverityBundle(ctx, store, desc, sanitizeDmverityImageLayers(selected))
		if err != nil || targets == nil {
			return nil, err
		}
		selected, err = annotateDmverityTargets(selected, targets)
		if err != nil {
			return nil, err
		}
		// ChildrenHandler returns the config followed by the ordered layers.
		if len(selected) == 0 {
			return nil, fmt.Errorf("manifest %s has no image config", desc.Digest)
		}
		var layers []ocispec.Descriptor
		for _, child := range selected[1:] {
			if images.IsLayerType(child.MediaType) {
				layers = append(layers, child)
			}
		}
		diffIDs, err := images.RootFS(ctx, store, selected[0])
		if err != nil {
			return nil, err
		}
		if len(diffIDs) != len(layers) {
			return nil, fmt.Errorf("manifest %s has %d layers but %d diffIDs", desc.Digest, len(layers), len(diffIDs))
		}
		for i, chainID := range identity.ChainIDs(diffIDs) {
			if _, signed := layers[i].Annotations[TargetLayerDmverityLabel]; !signed {
				return nil, fmt.Errorf("manifest %s has no retained signed dm-verity target for layer %s", desc.Digest, layers[i].Digest)
			}
			prepared, err := PrepareDmverityLayer(ctx, layers[i], chainID.String(), key)
			if err != nil {
				return nil, err
			}
			key = prepared.Key
		}
		if key == "" {
			return nil, fmt.Errorf("manifest %s has no selected signed snapshot chain", desc.Digest)
		}
		return nil, nil
	})
	if err := images.Walk(ctx, handler, target); err != nil {
		return "", err
	}
	return key, nil
}

type dmverityBundle struct {
	desc   ocispec.Descriptor
	layers map[string]*DmverityTarget
}

type malformedDmverityReferrerError struct{ error }

func (e malformedDmverityReferrerError) Unwrap() error { return e.error }

func fetchSignatures(
	ctx context.Context,
	fetcher remotes.Fetcher,
	store content.Store,
	subject ocispec.Descriptor,
	imageLayers map[string]struct{},
) (*dmverityBundle, bool, error) {
	refFetcher, ok := fetcher.(remotes.ReferrersFetcher)
	if !ok {
		log.G(ctx).Debug("Fetcher does not support referrers API, skipping signature fetch")
		return nil, false, nil
	}

	referrers, err := refFetcher.FetchReferrers(
		ctx,
		subject.Digest,
		remotes.WithReferrerArtifactTypes(signatureArtifactType),
	)
	if err != nil {
		return nil, false, fmt.Errorf("fetch dm-verity referrers for %s: %w", subject.Digest, err)
	}
	var selected ocispec.Descriptor
	var selectedCreatedTime time.Time
	found := false
	for _, referrer := range referrers {
		if referrer.ArtifactType != signatureArtifactType {
			continue
		}
		var createdTime time.Time
		if value := referrer.Annotations[ocispec.AnnotationCreated]; value != "" {
			parsed, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				log.G(ctx).WithField("bundle", referrer.Digest).WithError(err).
					Warn("Ignoring invalid dm-verity referrer creation time")
			} else {
				createdTime = parsed
			}
		}
		// Registry order is unspecified. Break equal or missing timestamp ties by digest.
		if found && (createdTime.Before(selectedCreatedTime) ||
			createdTime.Equal(selectedCreatedTime) && referrer.Digest >= selected.Digest) {
			continue
		}
		selected = referrer
		selectedCreatedTime = createdTime
		found = true
	}
	if !found {
		return nil, true, nil
	}
	for _, referrer := range referrers {
		if referrer.ArtifactType == signatureArtifactType && referrer.Digest == selected.Digest &&
			(referrer.MediaType != selected.MediaType || referrer.Size != selected.Size) {
			return nil, true, malformedDmverityReferrerError{
				fmt.Errorf("conflicting dm-verity referrer descriptors for %s", selected.Digest),
			}
		}
	}
	if err := selected.Digest.Validate(); err != nil {
		return nil, true, malformedDmverityReferrerError{
			fmt.Errorf("invalid dm-verity referrer digest %q: %w", selected.Digest, err),
		}
	}
	if selected.MediaType != ocispec.MediaTypeImageManifest {
		return nil, true, malformedDmverityReferrerError{
			fmt.Errorf("dm-verity referrer %s has unexpected media type %q", selected.Digest, selected.MediaType),
		}
	}
	if selected.Size <= 0 {
		return nil, true, malformedDmverityReferrerError{
			fmt.Errorf("invalid dm-verity referrer size %d for %s", selected.Size, selected.Digest),
		}
	}

	if err := remotes.Fetch(ctx, store, fetcher, selected); err != nil && !errdefs.IsAlreadyExists(err) {
		return nil, true, fmt.Errorf("fetch dm-verity referrer manifest %s: %w", selected.Digest, err)
	}
	info, err := readDmverityBundle(ctx, store, selected, subject, imageLayers)
	if err != nil {
		return nil, true, err
	}
	log.G(ctx).WithFields(log.Fields{
		"bundle":   selected.Digest,
		"manifest": subject.Digest,
		"layers":   len(info),
	}).Info("Validated signed EROFS dm-verity materialization bundle")
	return &dmverityBundle{
		desc:   selected,
		layers: info,
	}, true, nil
}

// readDmverityBundle validates a bundle and maps source layer digests to targets.
func readDmverityBundle(
	ctx context.Context,
	store content.Store,
	referrer, subject ocispec.Descriptor,
	imageLayers map[string]struct{},
) (map[string]*DmverityTarget, error) {
	data, err := content.ReadBlob(ctx, store, referrer)
	if err != nil {
		return nil, fmt.Errorf("read dm-verity referrer %s: %w", referrer.Digest, err)
	}
	var manifest ocispec.Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, malformedDmverityReferrerError{
			fmt.Errorf("parse dm-verity referrer %s: %w", referrer.Digest, err),
		}
	}
	targets, err := readDmverityBundleManifest(manifest, referrer, subject, imageLayers)
	if err != nil {
		return nil, malformedDmverityReferrerError{
			fmt.Errorf("invalid dm-verity referrer %s: %w", referrer.Digest, err),
		}
	}
	return targets, nil
}

func readDmverityBundleManifest(
	manifest ocispec.Manifest,
	referrer, subject ocispec.Descriptor,
	imageLayers map[string]struct{},
) (map[string]*DmverityTarget, error) {
	// Check the bundle's type and image binding before accepting its payload descriptors.
	if manifest.ArtifactType != signatureArtifactType {
		return nil, fmt.Errorf("dm-verity referrer %s has unexpected artifact type %q", referrer.Digest, manifest.ArtifactType)
	}
	if manifest.Subject == nil || manifest.Subject.Digest != subject.Digest {
		return nil, fmt.Errorf("dm-verity referrer %s subject does not match image manifest %s", referrer.Digest, subject.Digest)
	}

	// Group the bundle's payloads by the image layer they materialize.
	infoMap := make(map[string]*DmverityTarget)
	for _, layer := range manifest.Layers {
		switch layer.MediaType {
		case erofsMetadataArtifactMediaType, merkleTreeArtifactMediaType, layerSignatureMediaType:
		default:
			continue
		}

		sourceDigest := layer.Annotations[sourceLayerDigestAnnotation]
		if sourceDigest == "" {
			return nil, fmt.Errorf("bundle descriptor %s is missing its source layer digest", layer.Digest)
		}
		if _, ok := imageLayers[sourceDigest]; !ok {
			continue
		}
		if err := layer.Digest.Validate(); err != nil {
			return nil, fmt.Errorf("bundle descriptor for layer %s has invalid payload digest %q: %w", sourceDigest, layer.Digest, err)
		}
		if layer.Size <= 0 {
			return nil, fmt.Errorf("bundle descriptor %s has invalid payload size %d", layer.Digest, layer.Size)
		}

		info := infoMap[sourceDigest]
		if info == nil {
			info = &DmverityTarget{Referrer: referrer.Digest}
			infoMap[sourceDigest] = info
		}
		switch layer.MediaType {
		case erofsMetadataArtifactMediaType:
			if info.Metadata.Digest != "" {
				return nil, fmt.Errorf("duplicate EROFS metadata descriptor for layer %s", sourceDigest)
			}
			info.Metadata = layer
		case merkleTreeArtifactMediaType:
			if info.Tree.Digest != "" {
				return nil, fmt.Errorf("duplicate Merkle-tree descriptor for layer %s", sourceDigest)
			}
			info.Tree = layer
		case layerSignatureMediaType:
			if layer.Size > verity.MaxSignatureSize {
				return nil, fmt.Errorf(
					"signature descriptor for layer %s has size %d, maximum is %d bytes",
					sourceDigest,
					layer.Size,
					verity.MaxSignatureSize,
				)
			}
			rootHash := layer.Annotations[layerRootHashAnnotation]
			if err := validateRootHash(rootHash); err != nil {
				return nil, fmt.Errorf("signature descriptor for layer %s: %w", sourceDigest, err)
			}
			if info.Signature.Digest != "" {
				return nil, fmt.Errorf("duplicate signature descriptor for layer %s", sourceDigest)
			}
			info.RootHash = rootHash
			info.Signature = layer
		}
	}

	// Require all three payloads for every selected image layer before using the bundle.
	for sourceDigest := range imageLayers {
		info := infoMap[sourceDigest]
		if info == nil ||
			info.Metadata.Digest == "" ||
			info.Tree.Digest == "" ||
			info.Signature.Digest == "" {
			return nil, fmt.Errorf("incomplete dm-verity artifacts for layer %s", sourceDigest)
		}
	}
	return infoMap, nil
}

// AppendSignatureHandlerWrapper retains referrers for fetch-only pulls without rotating an existing selection.
func AppendSignatureHandlerWrapper(fetcher remotes.Fetcher, store content.Store) func(images.Handler) images.Handler {
	return func(handler images.Handler) images.Handler {
		return &dmverityHandler{handler: handler, fetcher: fetcher, store: store}
	}
}

// DmverityUnpackHandlers gives unpack the candidate and publishes replacements only after a successful pull.
func DmverityUnpackHandlers(fetcher remotes.Fetcher, store content.Store) (func(images.Handler) images.Handler, func(context.Context) error) {
	h := &dmverityHandler{fetcher: fetcher, store: store, stageRotations: true}
	return func(handler images.Handler) images.Handler {
		h.handler = handler
		return h
	}, h.publishRotations
}

type dmverityRotation struct {
	subject, previous, candidate digest.Digest
}

type dmverityHandler struct {
	handler images.Handler
	fetcher remotes.Fetcher
	store   content.Store

	stageRotations bool
	mu             sync.Mutex
	rotations      []dmverityRotation
}

// AppendCachedSignatureHandlerWrapper restores validated targets from retained referrers.
func AppendCachedSignatureHandlerWrapper(store content.Store) func(images.Handler) images.Handler {
	return func(handler images.Handler) images.Handler {
		return &dmverityHandler{handler: handler, store: store}
	}
}

// Handle processes an image manifest, fetching and validating dm-verity referrers as needed.
func (h *dmverityHandler) Handle(
	ctx context.Context,
	desc ocispec.Descriptor,
) ([]ocispec.Descriptor, error) {
	children, err := h.handler.Handle(ctx, desc)
	if err != nil {
		return nil, err
	}
	if !images.IsManifestType(desc.MediaType) {
		return children, nil
	}

	// Strip registry-supplied targets so only those validated here reach unpack.
	imageLayers := sanitizeDmverityImageLayers(children)
	if len(imageLayers) == 0 && len(children) > 0 {
		unfiltered, err := images.ChildrenHandler(h.store).Handle(ctx, desc)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s for dm-verity layer selection: %w", desc.Digest, err)
		}
		for _, child := range unfiltered {
			if images.IsLayerType(child.MediaType) {
				// Metadata-only traversal must not replace a retained signed selection.
				return children, nil
			}
		}
	}
	requireSigned := false
	if h.fetcher != nil {
		selected, discovered, err := fetchSignatures(ctx, h.fetcher, h.store, desc, imageLayers)
		if err == nil && selected != nil {
			// Retain the payloads before exposing their descriptors to unpack.
			err = persistSignatureReferrer(ctx, h.handler, h.store, selected)
		}
		if err != nil {
			var malformed malformedDmverityReferrerError
			if !errors.As(err, &malformed) {
				return nil, err
			}
			selected = nil
			log.G(ctx).WithField("manifest", desc.Digest).WithError(err).
				Warn("Ignoring malformed latest dm-verity referrer; checking retained selection")
		} else if discovered && selected == nil {
			current, err := recordDmverityObservation(ctx, h.store, desc.Digest, "", imageLayers)
			if err != nil {
				return nil, fmt.Errorf("record absence of dm-verity referrer for %s: %w", desc.Digest, err)
			}
			if current == "" {
				return children, nil
			}
			requireSigned = true
		}
		if selected != nil {
			current, err := recordDmverityObservation(ctx, h.store, desc.Digest, selected.desc.Digest, imageLayers)
			if err != nil {
				return nil, fmt.Errorf("record dm-verity referrer for %s: %w", desc.Digest, err)
			}
			if h.stageRotations && current != selected.desc.Digest {
				h.mu.Lock()
				h.rotations = append(h.rotations, dmverityRotation{desc.Digest, current, selected.desc.Digest})
				h.mu.Unlock()
				return annotateDmverityTargets(children, selected.layers)
			}
			requireSigned = true
		}
	}

	info, observed, err := loadRetainedDmverityBundle(ctx, h.store, desc, imageLayers)
	if err != nil {
		return nil, err
	}
	if !observed || info == nil {
		if requireSigned {
			return nil, fmt.Errorf("manifest %s retained a signed observation without a usable bundle", desc.Digest)
		}
		return children, nil
	}
	return annotateDmverityTargets(children, info)
}

// recordDmverityObservation records first observations and checks root continuity
// for replacements. It returns the referrer still selected for cached creates.
func recordDmverityObservation(
	ctx context.Context,
	store content.Store,
	subject, referrer digest.Digest,
	imageLayers map[string]struct{},
) (digest.Digest, error) {
	if err := dmverityObservationLocks.Lock(ctx, subject.String()); err != nil {
		return "", err
	}
	defer dmverityObservationLocks.Unlock(subject.String())

	info, err := store.Info(ctx, subject)
	if err != nil {
		return "", fmt.Errorf("read current dm-verity observation for manifest %s: %w", subject, err)
	}
	currentDigest, currentSigned, currentNoReferrer, err := parseDmverityObservation(info)
	if err != nil {
		return "", err
	}
	if referrer == "" {
		if currentSigned {
			return currentDigest, nil
		}
		if currentNoReferrer {
			return "", nil
		}
		err := updateDmverityObservation(ctx, store, subject, "", "true")
		return "", err
	}

	if currentSigned {
		if currentDigest == referrer {
			return currentDigest, nil
		}
		subjectDesc := ocispec.Descriptor{Digest: subject}
		retained, _, err := loadRetainedDmverityBundle(ctx, store, subjectDesc, imageLayers)
		if err != nil {
			return "", err
		}
		replacement, err := readDmverityBundle(ctx, store, ocispec.Descriptor{Digest: referrer}, subjectDesc, imageLayers)
		if err != nil {
			return "", err
		}
		for layerDigest, target := range retained {
			next := replacement[layerDigest]
			if next == nil || !strings.EqualFold(target.RootHash, next.RootHash) {
				return "", fmt.Errorf("dm-verity referrer replacement for manifest %s changes root hash for layer %s", subject, layerDigest)
			}
		}
		return currentDigest, nil
	}

	if err := updateDmverityObservation(ctx, store, subject, referrer.String(), ""); err != nil {
		return "", err
	}
	return referrer, nil
}

func (h *dmverityHandler) publishRotations(ctx context.Context) error {
	// Dispatch and unpack have joined their workers; the pull still holds its lease.
	for _, rotation := range h.rotations {
		if err := h.publishRotation(ctx, rotation); err != nil {
			return fmt.Errorf("publish dm-verity replacement for %s: %w", rotation.subject, err)
		}
	}
	return nil
}

func (h *dmverityHandler) publishRotation(ctx context.Context, rotation dmverityRotation) error {
	info, err := h.store.Info(ctx, rotation.candidate)
	if err != nil {
		return err
	}
	// Wait can also succeed for a manifest that was fetched but not unpacked.
	unpacked := false
	for label, key := range info.Labels {
		if key != "" && strings.HasPrefix(label, "containerd.io/gc.ref.snapshot.") &&
			strings.HasSuffix(label, "/dmverity-"+digest.FromString(key).Encoded()) {
			unpacked = true
			break
		}
	}
	if !unpacked {
		return nil
	}

	if err := dmverityObservationLocks.Lock(ctx, rotation.subject.String()); err != nil {
		return err
	}
	defer dmverityObservationLocks.Unlock(rotation.subject.String())
	info, err = h.store.Info(ctx, rotation.subject)
	if err != nil {
		return err
	}
	current, _, _, err := parseDmverityObservation(info)
	if err != nil {
		return err
	}
	if current == rotation.candidate {
		return nil
	}
	if current != rotation.previous {
		return fmt.Errorf("dm-verity selection changed from %s to %s before publishing %s: %w",
			rotation.previous, current, rotation.candidate, errdefs.ErrAborted)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return updateDmverityObservation(ctx, h.store, rotation.subject, rotation.candidate.String(), "")
}

func parseDmverityObservation(info content.Info) (digest.Digest, bool, bool, error) {
	referrerValue, hasReferrer := info.Labels[dmverityBundleContentLabel]
	noReferrerValue, hasNoReferrer := info.Labels[dmverityNoReferrerLabel]
	if hasReferrer && hasNoReferrer {
		return "", false, false, fmt.Errorf("manifest %s has conflicting dm-verity observations", info.Digest)
	}
	if hasNoReferrer {
		if noReferrerValue != "true" {
			return "", false, false, fmt.Errorf("manifest %s has an invalid no-referrer observation", info.Digest)
		}
		return "", false, true, nil
	}
	if !hasReferrer {
		return "", false, false, nil
	}
	referrer, err := digest.Parse(referrerValue)
	if err != nil {
		return "", false, false, fmt.Errorf("manifest %s has invalid retained dm-verity referrer %q: %w", info.Digest, referrerValue, err)
	}
	return referrer, true, false, nil
}

func updateDmverityObservation(
	ctx context.Context,
	store content.Store,
	subject digest.Digest,
	referrerValue, noReferrerValue string,
) error {
	_, err := store.Update(ctx, content.Info{
		Digest: subject,
		Labels: map[string]string{
			dmverityBundleContentLabel: referrerValue,
			dmverityNoReferrerLabel:    noReferrerValue,
		},
	}, "labels."+dmverityBundleContentLabel, "labels."+dmverityNoReferrerLabel)
	return err
}

func loadRetainedDmverityBundle(
	ctx context.Context,
	store content.Store,
	subject ocispec.Descriptor,
	imageLayers map[string]struct{},
) (map[string]*DmverityTarget, bool, error) {
	info, err := store.Info(ctx, subject.Digest)
	if err != nil {
		return nil, false, fmt.Errorf("read dm-verity observation for manifest %s: %w", subject.Digest, err)
	}
	referrerDigest, signed, noReferrer, err := parseDmverityObservation(info)
	if err != nil {
		return nil, false, err
	}
	if !signed && !noReferrer {
		return nil, false, nil
	}
	if noReferrer {
		return nil, true, nil
	}
	targets, err := readDmverityBundle(ctx, store, ocispec.Descriptor{Digest: referrerDigest}, subject, imageLayers)
	if err != nil {
		return nil, true, fmt.Errorf("read retained signed dm-verity bundle for manifest %s: %w", subject.Digest, err)
	}
	if err := validateDmverityPayloads(ctx, store, targets); err != nil {
		return nil, true, err
	}
	return targets, true, nil
}

func validateDmverityPayloads(ctx context.Context, store content.Store, targets map[string]*DmverityTarget) error {
	for layerDigest, target := range targets {
		for _, payload := range []ocispec.Descriptor{target.Metadata, target.Tree, target.Signature} {
			payloadInfo, err := store.Info(ctx, payload.Digest)
			if err != nil {
				return fmt.Errorf(
					"read retained dm-verity payload %s for layer %s: %w",
					payload.Digest,
					layerDigest,
					err,
				)
			}
			if payloadInfo.Size != payload.Size {
				return malformedDmverityReferrerError{fmt.Errorf(
					"retained dm-verity payload %s for layer %s has size %d, expected %d",
					payload.Digest,
					layerDigest,
					payloadInfo.Size,
					payload.Size,
				)}
			}
		}
	}
	return nil
}

// DmverityManifestHasSignedReferrer reports whether discovery retained a
// validated signed bundle for the image manifest.
func DmverityManifestHasSignedReferrer(ctx context.Context, store content.Store, subject digest.Digest) (bool, error) {
	info, err := store.Info(ctx, subject)
	if err != nil {
		return false, fmt.Errorf("read dm-verity observation for manifest %s: %w", subject, err)
	}
	_, signed, _, err := parseDmverityObservation(info)
	if err != nil {
		return false, err
	}
	return signed, nil
}

// ImageHasDmverityReferrer reports whether the manifest selected for a platform
// has a retained signed dm-verity referrer observation.
func ImageHasDmverityReferrer(
	ctx context.Context,
	store content.Store,
	target ocispec.Descriptor,
	platform platforms.MatchComparer,
) (bool, error) {
	children := images.ChildrenHandler(store)
	children = images.FilterPlatforms(children, platform)
	children = images.LimitManifests(children, platform, 1)
	signed := false
	handler := images.HandlerFunc(func(ctx context.Context, desc ocispec.Descriptor) ([]ocispec.Descriptor, error) {
		if images.IsManifestType(desc.MediaType) {
			knownSigned, err := DmverityManifestHasSignedReferrer(ctx, store, desc.Digest)
			if err != nil {
				return nil, err
			}
			signed = signed || knownSigned
		}
		return children.Handle(ctx, desc)
	})
	if err := images.Dispatch(ctx, handler, nil, target); err != nil {
		return false, err
	}
	return signed, nil
}

func sanitizeDmverityImageLayers(children []ocispec.Descriptor) map[string]struct{} {
	imageLayers := make(map[string]struct{})
	for i := range children {
		_, hasTarget := children[i].Annotations[TargetLayerDmverityLabel]
		_, hasRootHash := children[i].Annotations[dmverityReferrerRootHashLabel]
		_, hasSignatureDigest := children[i].Annotations[dmverityReferrerSignatureDigestLabel]
		if hasTarget || hasRootHash || hasSignatureDigest {
			children[i].Annotations = maps.Clone(children[i].Annotations)
			delete(children[i].Annotations, TargetLayerDmverityLabel)
			delete(children[i].Annotations, dmverityReferrerRootHashLabel)
			delete(children[i].Annotations, dmverityReferrerSignatureDigestLabel)
		}
		if images.IsLayerType(children[i].MediaType) {
			imageLayers[children[i].Digest.String()] = struct{}{}
		}
	}
	return imageLayers
}

func annotateDmverityTargets(
	children []ocispec.Descriptor,
	infoMap map[string]*DmverityTarget,
) ([]ocispec.Descriptor, error) {
	for i := range children {
		child := &children[i]
		if !images.IsLayerType(child.MediaType) {
			continue
		}
		info := infoMap[child.Digest.String()]
		target, err := targetAnnotation(info)
		if err != nil {
			return nil, err
		}
		if child.Annotations == nil {
			child.Annotations = make(map[string]string)
		}
		child.Annotations[TargetLayerDmverityLabel] = target
	}
	return children, nil
}

// persistSignatureReferrer fetches and retains the selected referrer's payloads.
func persistSignatureReferrer(
	ctx context.Context,
	handler images.Handler,
	store content.Store,
	referrer *dmverityBundle,
) error {
	// Fetch the selected layers' metadata, Merkle trees, and signatures through the existing handler.
	children := make([]ocispec.Descriptor, 0, len(referrer.layers)*3)
	for _, target := range referrer.layers {
		for _, child := range []ocispec.Descriptor{target.Metadata, target.Tree, target.Signature} {
			if _, err := handler.Handle(ctx, child); err != nil {
				return fmt.Errorf("fetch dm-verity referrer content %s: %w", child.Digest, err)
			}
			children = append(children, child)
		}
	}
	if err := validateDmverityPayloads(ctx, store, referrer.layers); err != nil {
		return err
	}

	// Keep the selected payloads reachable while the referrer is retained.
	labelChildren := images.SetChildrenLabels(store, images.HandlerFunc(
		func(context.Context, ocispec.Descriptor) ([]ocispec.Descriptor, error) {
			return children, nil
		},
	))
	if _, err := labelChildren.Handle(ctx, referrer.desc); err != nil {
		return fmt.Errorf("retain dm-verity referrer children for %s: %w", referrer.desc.Digest, err)
	}
	return nil
}
