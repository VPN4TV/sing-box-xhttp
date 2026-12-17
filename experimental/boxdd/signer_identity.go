package main

import (
	"crypto/x509"
	"sort"
	"strings"
)

// VPN4TV: what the files of one publisher are recognised by.
//
// The daemon lets in only an application signed as it is, and installs only
// an update signed as it is; upstream compares the signing certificates
// themselves, byte for byte, which holds while every release is signed with
// one certificate. Azure Artifact Signing (the company's code signing since
// 2026-12) issues a new certificate every day, valid for 72 hours, so two
// releases never carry the same one, and two files of one build may not
// either. Microsoft's own answer is the certificate profile's extended key
// usage: every certificate of a profile carries the same OID under
// 1.3.6.1.4.1.311.97 for the lifetime of that profile, beside the marker
// 1.3.6.1.4.1.311.97.1.0 of a publicly trusted Artifact Signing certificate
// ("pinning trust to an individual certificate's public key or thumbprint
// isn't durable").
//
// So a certificate of such a profile is known by the profile, and any other
// certificate by itself, as before. The profile counts only under a chain
// Windows trusts: anyone can write those OIDs into a self-signed certificate,
// and such a certificate stays what it is, itself.
const (
	artifactSigningArc         = "1.3.6.1.4.1.311.97."
	artifactSigningPublicTrust = "1.3.6.1.4.1.311.97.1.0"
	// Under .97.1. live the marker and the private trust profiles
	// (.97.1.3.1., .97.1.4.1.); a public profile's OID is outside it.
	artifactSigningReserved = "1.3.6.1.4.1.311.97.1."
	artifactSigningIdentity = "artifact-signing:"
)

// signerIdentity is what authenticodeSigner hands out for a verified
// signature: equal for two files exactly when they count as signed by the
// same publisher.
func signerIdentity(certificate *x509.Certificate, chainTrusted bool) []byte {
	if chainTrusted {
		if profile := artifactSigningProfile(certificate); profile != "" {
			return []byte(artifactSigningIdentity + profile)
		}
	}
	return append([]byte(nil), certificate.Raw...)
}

// artifactSigningProfile returns the certificate profile's OIDs of a publicly
// trusted Artifact Signing certificate, or nothing for any other certificate.
func artifactSigningProfile(certificate *x509.Certificate) string {
	publicTrust := false
	var profiles []string
	for _, usage := range certificate.UnknownExtKeyUsage {
		identifier := usage.String()
		switch {
		case identifier == artifactSigningPublicTrust:
			publicTrust = true
		case strings.HasPrefix(identifier, artifactSigningReserved):
		case strings.HasPrefix(identifier, artifactSigningArc):
			profiles = append(profiles, identifier)
		}
	}
	if !publicTrust || len(profiles) == 0 {
		return ""
	}
	sort.Strings(profiles)
	return strings.Join(profiles, ",")
}
