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

// testCertificate makes a certificate of its own key each time, as each day's
// certificate is.
func testCertificate(t *testing.T, serial int64, subject pkix.Name) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(72 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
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

func company() pkix.Name {
	return pkix.Name{
		Country:      []string{"US"},
		Province:     []string{"New Mexico"},
		Locality:     []string{"Albuquerque"},
		Organization: []string{"VPN4TV LLC"},
		CommonName:   "VPN4TV LLC",
	}
}

func TestSignerIdentity(t *testing.T) {
	monday := testCertificate(t, 1, company())
	tuesday := testCertificate(t, 2, company())
	if bytes.Equal(monday.Raw, tuesday.Raw) {
		t.Fatal("the two test certificates are one")
	}

	// Two days' certificates in one name are one publisher.
	if !bytes.Equal(signerIdentity(monday, true), signerIdentity(tuesday, true)) {
		t.Error("two certificates in one name are two publishers")
	}
	const want = publisherIdentity + "CN=VPN4TV LLC,O=VPN4TV LLC,L=Albuquerque,ST=New Mexico,C=US"
	if string(signerIdentity(monday, true)) != want {
		t.Errorf("identity %q, want %q", signerIdentity(monday, true), want)
	}

	// The same name written in another order and in other string types is
	// the same publisher.
	reordered := company()
	reordered.ExtraNames = []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "VPN4TV LLC"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("VPN4TV LLC")}},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "US"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 8}, Value: "New Mexico"},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 7}, Value: "Albuquerque"},
	}
	reordered.CommonName, reordered.Organization, reordered.Country, reordered.Province, reordered.Locality = "", nil, nil, nil, nil
	otherEncoding := testCertificate(t, 3, reordered)
	if bytes.Equal(otherEncoding.RawSubject, monday.RawSubject) {
		t.Fatal("the reordered subject is encoded as the first one")
	}
	if !bytes.Equal(signerIdentity(otherEncoding, true), signerIdentity(monday, true)) {
		t.Errorf("the same name in another order is %q", signerIdentity(otherEncoding, true))
	}

	// Another name is another publisher, down to one attribute.
	for name, change := range map[string]func(*pkix.Name){
		"organization": func(subject *pkix.Name) { subject.Organization = []string{"VPN4TV Inc"} },
		"common name":  func(subject *pkix.Name) { subject.CommonName = "VPN4TV" },
		"place":        func(subject *pkix.Name) { subject.Locality = []string{"Santa Fe"} },
		"country":      func(subject *pkix.Name) { subject.Country = []string{"AR"} },
	} {
		subject := company()
		change(&subject)
		stranger := testCertificate(t, 4, subject)
		if bytes.Equal(signerIdentity(monday, true), signerIdentity(stranger, true)) {
			t.Errorf("another %s is the same publisher", name)
		}
	}

	// The company's name under a chain Windows does not trust (a self-signed
	// certificate anyone can make) is worth nothing: the certificate is
	// itself, and is not our publisher.
	forged := testCertificate(t, 5, company())
	if !bytes.Equal(signerIdentity(forged, false), forged.Raw) {
		t.Error("an untrusted certificate is known by something else than itself")
	}
	if bytes.Equal(signerIdentity(forged, false), signerIdentity(monday, true)) {
		t.Error("a self-signed certificate in our name is our publisher")
	}

	// A trusted certificate without a name is known by itself too.
	nameless := testCertificate(t, 6, pkix.Name{})
	if !bytes.Equal(signerIdentity(nameless, true), nameless.Raw) {
		t.Errorf("a nameless certificate is known by %q", signerIdentity(nameless, true))
	}

	// The self-signed certificate of the releases so far stays one publisher
	// with itself, and the identity is a copy, not the certificate's own bytes.
	selfSigned := testCertificate(t, 7, pkix.Name{CommonName: "VPN4TV", Organization: []string{"VPN4TV"}})
	identity := signerIdentity(selfSigned, false)
	if !bytes.Equal(identity, selfSigned.Raw) {
		t.Error("a self-signed certificate is not known by itself")
	}
	identity[0] ^= 0xff
	if bytes.Equal(identity, selfSigned.Raw) {
		t.Error("the identity shares the certificate's bytes")
	}
}
