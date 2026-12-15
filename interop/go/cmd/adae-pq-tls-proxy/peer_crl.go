package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

const (
	maxPeerCRLBundleBytes = 4 << 20
	maxPeerCRLCount       = 128
	peerCRLClockSkew      = 30 * time.Second
	peerCRLStateSchema    = "adae.go-peer-crl-state.v1"
)

var (
	oidCRLNumber                = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidAuthorityKeyIdentifier   = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCRLReason                = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate           = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidCertificateIssuer        = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidFreshestCRL              = asn1.ObjectIdentifier{2, 5, 29, 46}
)

type peerCRLHighWater struct {
	Number      string `json:"crl_number"`
	Fingerprint string `json:"crl_sha256"`
}

type peerCRLState struct {
	SchemaVersion string                      `json:"schema_version"`
	HighWater     map[string]peerCRLHighWater `json:"high_water_marks"`
}

type peerCRLUpdate struct {
	issuerKey   string
	number      *big.Int
	fingerprint string
}

// loadPeerCRLs reads a bounded PEM bundle without following a symlink. The
// bundle is reread on every new TLS handshake so an operator's atomic CRL
// replacement takes effect without restarting the listener.
func loadPeerCRLs(path string) ([]*x509.RevocationList, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("peer CRL bundle path must be absolute")
	}
	data, err := readSecureFile(path, maxPeerCRLBundleBytes, false)
	if err != nil {
		return nil, fmt.Errorf("read peer CRL bundle: %w", err)
	}
	var crls []*x509.RevocationList
	for len(bytes.TrimSpace(data)) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, errors.New("peer CRL bundle contains invalid or trailing non-PEM data")
		}
		if block.Type != "X509 CRL" || len(block.Headers) != 0 {
			return nil, errors.New("peer CRL bundle may contain only X509 CRL PEM blocks")
		}
		crl, parseErr := x509.ParseRevocationList(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse peer X.509 CRL: %w", parseErr)
		}
		crls = append(crls, crl)
		if len(crls) > maxPeerCRLCount {
			return nil, errors.New("peer CRL bundle exceeds the 128-CRL limit")
		}
		data = rest
	}
	if len(crls) == 0 {
		return nil, errors.New("peer CRL bundle is empty")
	}
	return crls, nil
}

func peerIssuerKey(issuer *x509.Certificate) (string, error) {
	if issuer == nil || len(issuer.SubjectKeyId) == 0 {
		return "", errors.New("peer CRL issuer must have a SubjectKeyIdentifier")
	}
	material := append([]byte("ADAE-GO-PEER-CRL-ISSUER-V1\x00"), issuer.RawSubject...)
	material = append(material, 0)
	material = append(material, issuer.SubjectKeyId...)
	material = append(material, 0)
	material = append(material, issuer.RawSubjectPublicKeyInfo...)
	digest := sha256.Sum256(material)
	return hex.EncodeToString(digest[:]), nil
}

func validatePeerCRL(crl *x509.RevocationList, issuer *x509.Certificate, now time.Time) (*big.Int, string, error) {
	if crl == nil || issuer == nil {
		return nil, "", errors.New("peer CRL and issuer certificate are required")
	}
	if !issuer.BasicConstraintsValid || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, "", errors.New("peer CRL signer is not a CA authorized for cRLSign")
	}
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return nil, "", errors.New("peer CRL issuer name does not match the verified chain issuer")
	}
	if len(crl.AuthorityKeyId) == 0 || len(issuer.SubjectKeyId) == 0 || !bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) {
		return nil, "", errors.New("peer CRL AuthorityKeyIdentifier does not match its issuer")
	}
	if crl.Number == nil || crl.Number.Sign() < 0 || crl.Number.BitLen() > 160 {
		return nil, "", errors.New("peer CRL must contain a supported 20-octet CRLNumber")
	}
	for _, extension := range crl.Extensions {
		switch {
		case extension.Id.Equal(oidDeltaCRLIndicator), extension.Id.Equal(oidIssuingDistributionPoint), extension.Id.Equal(oidFreshestCRL):
			return nil, "", errors.New("delta, indirect, scoped or partitioned peer CRLs are unsupported")
		case extension.Critical && !extension.Id.Equal(oidAuthorityKeyIdentifier) && !extension.Id.Equal(oidCRLNumber):
			return nil, "", fmt.Errorf("peer CRL contains an unsupported critical extension: %s", extension.Id.String())
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() < 0 || entry.SerialNumber.BitLen() > 160 {
			return nil, "", errors.New("peer CRL contains an invalid revoked-certificate serial")
		}
		for _, extension := range entry.Extensions {
			if extension.Id.Equal(oidCertificateIssuer) {
				return nil, "", errors.New("indirect peer CRL entries are unsupported")
			}
			if extension.Id.Equal(oidCRLReason) {
				var reason asn1.Enumerated
				if rest, err := asn1.Unmarshal(extension.Value, &reason); err != nil || len(rest) != 0 {
					return nil, "", errors.New("peer CRL contains a malformed reason-code extension")
				} else if reason == 8 {
					return nil, "", errors.New("removeFromCRL entries are unsupported")
				}
			}
			if extension.Critical && !extension.Id.Equal(oidCRLReason) && !extension.Id.Equal(oidInvalidityDate) {
				return nil, "", errors.New("peer CRL entry contains an unsupported critical extension")
			}
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if crl.NextUpdate.IsZero() || !crl.NextUpdate.After(crl.ThisUpdate) {
		return nil, "", errors.New("peer CRL must have a valid nextUpdate after thisUpdate")
	}
	if crl.ThisUpdate.After(now.Add(peerCRLClockSkew)) {
		return nil, "", errors.New("peer CRL thisUpdate is in the future")
	}
	if !now.Before(crl.NextUpdate) {
		return nil, "", errors.New("peer CRL has expired")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, "", fmt.Errorf("peer CRL signature verification failed: %w", err)
	}
	digest := sha256.Sum256(crl.Raw)
	return new(big.Int).Set(crl.Number), hex.EncodeToString(digest[:]), nil
}

func selectPeerCRL(issuer *x509.Certificate, crls []*x509.RevocationList, now time.Time) (*x509.RevocationList, *big.Int, string, error) {
	var named []*x509.RevocationList
	for _, crl := range crls {
		if bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
			named = append(named, crl)
		}
	}
	if len(named) == 0 {
		return nil, nil, "", errors.New("no current peer CRL is available for a verified certificate issuer")
	}
	var candidates []*x509.RevocationList
	for _, crl := range named {
		if len(crl.AuthorityKeyId) > 0 && bytes.Equal(crl.AuthorityKeyId, issuer.SubjectKeyId) {
			candidates = append(candidates, crl)
		}
	}
	if len(candidates) == 0 {
		return nil, nil, "", errors.New("no peer CRL AuthorityKeyIdentifier matches the verified issuer")
	}
	type validated struct {
		crl *x509.RevocationList
		n   *big.Int
		h   string
	}
	items := make([]validated, 0, len(candidates))
	byNumber := make(map[string]string)
	for _, crl := range candidates {
		number, fingerprint, err := validatePeerCRL(crl, issuer, now)
		if err != nil {
			return nil, nil, "", err
		}
		key := number.String()
		if previous, ok := byNumber[key]; ok && previous != fingerprint {
			return nil, nil, "", errors.New("peer CRL equivocation: different content uses the same CRLNumber")
		}
		byNumber[key] = fingerprint
		items = append(items, validated{crl: crl, n: number, h: fingerprint})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].n.Cmp(items[j].n) > 0 })
	return items[0].crl, items[0].n, items[0].h, nil
}

// newPeerCRLVerifyConnection creates the TLS handshake callback. It rereads
// the protected CRL bundle for every full handshake and atomically persists
// issuer high-water marks before accepting or denying the presented peer.
func newPeerCRLVerifyConnection(provider peerCRLSnapshotProvider, statePath string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		// VerifyConnection runs before crypto/tls marks HandshakeComplete, but
		// only after the standard X.509 verifier has populated VerifiedChains.
		if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) < 2 {
			return errors.New("peer CRL enforcement requires a verified leaf-to-issuer chain")
		}
		if provider == nil {
			return errors.New("peer CRL snapshot provider is not configured")
		}
		crls, err := provider()
		if err != nil {
			return fmt.Errorf("refresh required peer CRL snapshot during TLS handshake: %w", err)
		}
		if err := verifyPeerCertificateCRLs(state.VerifiedChains[0], crls, time.Now().UTC(), statePath); err != nil {
			return fmt.Errorf("peer certificate CRL verification failed: %w", err)
		}
		return nil
	}
}

func verifyPeerCertificateCRLs(chain []*x509.Certificate, crls []*x509.RevocationList, now time.Time, statePath string) error {
	if len(chain) < 2 {
		return errors.New("peer CRL verification requires a verified leaf-to-issuer chain")
	}
	if len(crls) == 0 {
		return errors.New("peer CRL verification requires a non-empty CRL snapshot")
	}
	if !filepath.IsAbs(statePath) {
		return errors.New("peer CRL high-water state path must be absolute")
	}
	updates := make([]peerCRLUpdate, 0, len(chain)-1)
	revoked := false
	for index := 0; index < len(chain)-1; index++ {
		certificate, issuer := chain[index], chain[index+1]
		if certificate == nil || issuer == nil || !bytes.Equal(certificate.RawIssuer, issuer.RawSubject) {
			return errors.New("peer verified chain does not have a direct certificate issuer relationship")
		}
		issuerKey, err := peerIssuerKey(issuer)
		if err != nil {
			return err
		}
		crl, number, fingerprint, err := selectPeerCRL(issuer, crls, now)
		if err != nil {
			return err
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(certificate.SerialNumber) == 0 {
				revoked = true
			}
		}
		updates = append(updates, peerCRLUpdate{issuerKey: issuerKey, number: number, fingerprint: fingerprint})
	}
	// Commit a valid, newer CRL even when it revokes the presented peer.
	// Otherwise an attacker could replay the previous clean CRL after a
	// denied handshake and roll the verifier back.
	if err := commitPeerCRLUpdates(statePath, updates); err != nil {
		return err
	}
	if revoked {
		return errors.New("peer certificate is revoked by the current issuer CRL")
	}
	return nil
}

func commitPeerCRLUpdates(path string, updates []peerCRLUpdate) error {
	if len(updates) == 0 {
		return errors.New("peer CRL verification produced no issuer high-water updates")
	}
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return errors.New("peer CRL high-water directory is unavailable or contains a symlink")
	}
	dirInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("inspect peer CRL high-water directory: %w", err)
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !dirInfo.IsDir() || !ok || dirInfo.Mode()&0o022 != 0 || dirInfo.Mode()&os.ModeSymlink != 0 || dirStat.Uid != uint32(os.Geteuid()) {
		return errors.New("peer CRL high-water directory must be a real, service-owned, non-group/world-writable directory")
	}
	lockPath := path + ".lock"
	lockFD, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("open peer CRL high-water lock: %w", err)
	}
	lock := os.NewFile(uintptr(lockFD), lockPath)
	defer lock.Close()
	lockInfo, err := lock.Stat()
	var lockStat *syscall.Stat_t
	if err == nil {
		lockStat, _ = lockInfo.Sys().(*syscall.Stat_t)
	}
	if err != nil || !lockInfo.Mode().IsRegular() || lockInfo.Mode().Perm() != 0o600 || lockStat == nil || lockStat.Uid != uint32(os.Geteuid()) {
		return errors.New("peer CRL high-water lock must be a service-owned mode-0600 regular file")
	}
	if err := syscall.Flock(lockFD, syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock peer CRL high-water state: %w", err)
	}
	defer syscall.Flock(lockFD, syscall.LOCK_UN)

	state := peerCRLState{SchemaVersion: peerCRLStateSchema, HighWater: make(map[string]peerCRLHighWater)}
	stateFD, openErr := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if openErr == nil {
		file := os.NewFile(uintptr(stateFD), path)
		info, statErr := file.Stat()
		var fileStat *syscall.Stat_t
		if statErr == nil && info != nil {
			fileStat, _ = info.Sys().(*syscall.Stat_t)
		}
		if statErr != nil || info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || fileStat == nil || fileStat.Uid != uint32(os.Geteuid()) || info.Size() < 1 || info.Size() > 256*1024 {
			_ = file.Close()
			return errors.New("peer CRL high-water state must be a service-owned mode-0600 regular file within 256 KiB")
		}
		decoder := json.NewDecoder(io.LimitReader(file, 256*1024+1))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&state); err != nil {
			_ = file.Close()
			return fmt.Errorf("decode peer CRL high-water state: %w", err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			_ = file.Close()
			return errors.New("peer CRL high-water state contains trailing JSON")
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close peer CRL high-water state: %w", err)
		}
		if state.SchemaVersion != peerCRLStateSchema || state.HighWater == nil {
			return errors.New("peer CRL high-water state has an unsupported schema")
		}
	} else if !errors.Is(openErr, syscall.ENOENT) {
		return fmt.Errorf("open peer CRL high-water state: %w", openErr)
	}

	for _, update := range updates {
		candidate := peerCRLHighWater{Number: update.number.String(), Fingerprint: update.fingerprint}
		if previous, ok := state.HighWater[update.issuerKey]; ok {
			previousNumber, ok := new(big.Int).SetString(previous.Number, 10)
			fingerprintBytes, fingerprintErr := hex.DecodeString(previous.Fingerprint)
			if !ok || previousNumber.Sign() < 0 || previous.Number != previousNumber.String() ||
				fingerprintErr != nil || len(fingerprintBytes) != sha256.Size || previous.Fingerprint != strings.ToLower(previous.Fingerprint) {
				return errors.New("peer CRL high-water state contains an invalid issuer mark")
			}
			switch update.number.Cmp(previousNumber) {
			case -1:
				return errors.New("peer CRL number rollback detected")
			case 0:
				if candidate.Fingerprint != previous.Fingerprint {
					return errors.New("peer CRL high-water equivocation detected")
				}
			}
		}
		state.HighWater[update.issuerKey] = candidate
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode peer CRL high-water state: %w", err)
	}
	if len(encoded) > 256*1024 {
		return errors.New("peer CRL high-water state exceeds 256 KiB")
	}
	temporary, err := os.CreateTemp(parent, ".peer-crl-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create peer CRL high-water temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(append(encoded, '\n')); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write peer CRL high-water state: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync peer CRL high-water state: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close peer CRL high-water temporary file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("atomically replace peer CRL high-water state: %w", err)
	}
	directory, err := os.Open(parent)
	if err != nil {
		return fmt.Errorf("open peer CRL high-water directory: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync peer CRL high-water directory: %w", err)
	}
	return nil
}

type peerCRLSnapshotProvider func() ([]*x509.RevocationList, error)

type peerCRLCache struct {
	mu      sync.RWMutex
	crls    []*x509.RevocationList
	lastErr error
}

func newPeerCRLCache() *peerCRLCache {
	return &peerCRLCache{}
}

func (cache *peerCRLCache) replaceDER(encodedCRLs [][]byte) error {
	if len(encodedCRLs) == 0 {
		err := errors.New("SPIFFE Workload API published an empty CRL set")
		cache.setUnavailable(err)
		return err
	}
	if len(encodedCRLs) > maxPeerCRLCount {
		err := errors.New("SPIFFE Workload API CRL set exceeds the 128-CRL limit")
		cache.setUnavailable(err)
		return err
	}
	parsed := make([]*x509.RevocationList, 0, len(encodedCRLs))
	totalBytes := 0
	for _, der := range encodedCRLs {
		if len(der) == 0 || len(der) > maxPeerCRLBundleBytes-totalBytes {
			err := errors.New("SPIFFE Workload API CRL set is empty or exceeds the 4 MiB aggregate limit")
			cache.setUnavailable(err)
			return err
		}
		totalBytes += len(der)
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			wrapped := fmt.Errorf("parse SPIFFE Workload API CRL: %w", err)
			cache.setUnavailable(wrapped)
			return wrapped
		}
		parsed = append(parsed, crl)
	}
	cache.mu.Lock()
	cache.crls = parsed
	cache.lastErr = nil
	cache.mu.Unlock()
	return nil
}

func (cache *peerCRLCache) setUnavailable(err error) {
	if err == nil {
		err = errors.New("SPIFFE Workload API CRL stream is unavailable")
	}
	cache.mu.Lock()
	cache.crls = nil
	cache.lastErr = err
	cache.mu.Unlock()
}

func (cache *peerCRLCache) snapshot() ([]*x509.RevocationList, error) {
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	if cache.lastErr != nil {
		return nil, cache.lastErr
	}
	if len(cache.crls) == 0 {
		return nil, errors.New("SPIFFE Workload API has not supplied a usable CRL set")
	}
	result := append([]*x509.RevocationList(nil), cache.crls...)
	return result, nil
}

func filePeerCRLSnapshot(path string) peerCRLSnapshotProvider {
	return func() ([]*x509.RevocationList, error) {
		return loadPeerCRLs(path)
	}
}

// startWorkloadAPICRLStream subscribes to the SPIFFE Workload API's X.509
// bundle stream. It fails startup unless the first response contains a
// non-empty parseable CRL set. Empty updates and stream failures clear the
// cache immediately so no stale CRL snapshot can authorize a new handshake.
func startWorkloadAPICRLStream(ctx context.Context, socketPath string, initialTimeout time.Duration) (*peerCRLCache, func(), error) {
	if !filepath.IsAbs(socketPath) {
		return nil, nil, errors.New("SPIFFE Workload API socket path for CRLs must be absolute")
	}
	if initialTimeout <= 0 || initialTimeout > 60*time.Second {
		initialTimeout = 10 * time.Second
	}
	streamCtx, cancel := context.WithCancel(ctx)
	conn, err := grpc.NewClient(
		"passthrough:///spire-workload-api-crls",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socketPath)
		}),
	)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("create SPIFFE Workload API CRL client: %w", err)
	}
	cache := newPeerCRLCache()
	workloadCtx := metadata.AppendToOutgoingContext(streamCtx, "workload.spiffe.io", "true")
	ready := make(chan error, 1)
	go func() {
		firstResponse := false
		backoff := 250 * time.Millisecond
		client := workload.NewSpiffeWorkloadAPIClient(conn)
		for streamCtx.Err() == nil {
			stream, streamErr := client.FetchX509Bundles(workloadCtx, &workload.X509BundlesRequest{})
			if streamErr != nil {
				cache.setUnavailable(fmt.Errorf("open SPIFFE Workload API CRL stream: %w", streamErr))
				if !firstResponse {
					ready <- cache.snapshotError()
					firstResponse = true
				}
			} else {
				backoff = 250 * time.Millisecond
				for {
					response, recvErr := stream.Recv()
					if recvErr != nil {
						cache.setUnavailable(fmt.Errorf("SPIFFE Workload API CRL stream ended: %w", recvErr))
						if !firstResponse {
							ready <- cache.snapshotError()
							firstResponse = true
						}
						break
					}
					updateErr := cache.replaceDER(response.GetCrl())
					if !firstResponse {
						ready <- updateErr
						firstResponse = true
					}
				}
			}
			timer := time.NewTimer(backoff)
			select {
			case <-streamCtx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			case <-timer.C:
			}
			if backoff < 10*time.Second {
				backoff *= 2
			}
		}
	}()
	timer := time.NewTimer(initialTimeout)
	defer timer.Stop()
	select {
	case initialErr := <-ready:
		if initialErr != nil {
			cancel()
			_ = conn.Close()
			return nil, nil, fmt.Errorf("SPIFFE Workload API did not provide required CRLs: %w", initialErr)
		}
	case <-timer.C:
		cancel()
		_ = conn.Close()
		return nil, nil, errors.New("timed out waiting for the first SPIFFE Workload API CRL response")
	case <-ctx.Done():
		cancel()
		_ = conn.Close()
		return nil, nil, ctx.Err()
	}
	stop := func() {
		cancel()
		_ = conn.Close()
	}
	return cache, stop, nil
}

func (cache *peerCRLCache) snapshotError() error {
	_, err := cache.snapshot()
	return err
}
