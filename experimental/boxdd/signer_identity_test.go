package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func oid(t *testing.T, text string) asn1.ObjectIdentifier {
	t.Helper()
	var identifier asn1.ObjectIdentifier
	var part int
	started := false
	for _, character := range text + "." {
		if character == '.' {
			if !started {
				t.Fatalf("bad OID %q", text)
			}
			identifier = append(identifier, part)
			part, started = 0, false
			continue
		}
		part = part*10 + int(character-'0')
		started = true
	}
	return identifier
}

// testCertificate makes a certificate of its own key each time, as each day's
// certificate of a profile is.
func testCertificate(t *testing.T, serial int64, usages ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "VPN4TV LLC", Organization: []string{"VPN4TV LLC"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(72 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	for _, usage := range usages {
		template.UnknownExtKeyUsage = append(template.UnknownExtKeyUsage, oid(t, usage))
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestSignerIdentity(t *testing.T) {
	const (
		ours   = "1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583"
		theirs = "1.3.6.1.4.1.311.97.111111111.222222222.333333333.444444444"
	)
	monday := testCertificate(t, 1, artifactSigningPublicTrust, ours)
	tuesday := testCertificate(t, 2, ours, artifactSigningPublicTrust)
	if bytes.Equal(monday.Raw, tuesday.Raw) {
		t.Fatal("the two test certificates are one")
	}

	// Two days' certificates of one profile are one publisher.
	if !bytes.Equal(signerIdentity(monday, true), signerIdentity(tuesday, true)) {
		t.Error("two certificates of one profile are two publishers")
	}
	if string(signerIdentity(monday, true)) != artifactSigningIdentity+ours {
		t.Errorf("identity %q", signerIdentity(monday, true))
	}

	// Another profile is another publisher.
	stranger := testCertificate(t, 3, artifactSigningPublicTrust, theirs)
	if bytes.Equal(signerIdentity(monday, true), signerIdentity(stranger, true)) {
		t.Error("two profiles are one publisher")
	}

	// The same OIDs under a chain Windows does not trust (a self-signed
	// certificate anyone can make) are worth nothing: the certificate is
	// itself, and is not our publisher.
	forged := testCertificate(t, 4, artifactSigningPublicTrust, ours)
	if !bytes.Equal(signerIdentity(forged, false), forged.Raw) {
		t.Error("an untrusted certificate is known by something else than itself")
	}
	if bytes.Equal(signerIdentity(forged, false), signerIdentity(monday, true)) {
		t.Error("a self-signed certificate with our OIDs is our publisher")
	}

	// Without the marker, or with nothing but the marker, or with a private
	// trust profile, it is a certificate like any other: known by itself.
	for name, certificate := range map[string]*x509.Certificate{
		"no marker":     testCertificate(t, 5, ours),
		"marker only":   testCertificate(t, 6, artifactSigningPublicTrust),
		"private trust": testCertificate(t, 7, artifactSigningPublicTrust, "1.3.6.1.4.1.311.97.1.3.1.29433.35007.34545.16815.37291.11644.53265.56135"),
		"plain":         testCertificate(t, 8),
	} {
		if !bytes.Equal(signerIdentity(certificate, true), certificate.Raw) {
			t.Errorf("%s: known by %q", name, signerIdentity(certificate, true))
		}
	}

	// The self-signed certificate of the releases so far stays one publisher
	// with itself, and the identity is a copy, not the certificate's own bytes.
	selfSigned := testCertificate(t, 9)
	identity := signerIdentity(selfSigned, false)
	if !bytes.Equal(identity, selfSigned.Raw) {
		t.Error("a self-signed certificate is not known by itself")
	}
	identity[0] ^= 0xff
	if bytes.Equal(identity, selfSigned.Raw) {
		t.Error("the identity shares the certificate's bytes")
	}
}
