package main

import "crypto/x509"

// VPN4TV: what the files of one publisher are recognised by.
//
// The daemon lets in only an application signed as it is, and installs only
// an update signed as it is; upstream compares the signing certificates
// themselves, byte for byte, which holds while every release is signed with
// one certificate. Azure Artifact Signing (the company's code signing since
// 2026-12) issues a new certificate every day, valid for 72 hours, so two
// releases never carry the same one, and two files of one build may not
// either.
//
// What stays is who the certificate was issued to. Under a chain Windows
// trusts, a certification authority has checked that name, so the publisher
// is the certificate's subject: the same for every day's certificate, for a
// certificate profile made anew, and for a certificate bought elsewhere in
// the same name. It is also what Windows shows the user as the publisher.
//
// Under a chain Windows does not trust the subject is worth nothing (anyone
// can write any name into a self-signed certificate), and such a certificate
// stays what it was before: itself. That is the self-signed certificate of
// the releases up to 1.0.0-beta.27.
const publisherIdentity = "publisher:"

// signerIdentity is what authenticodeSigner hands out for a verified
// signature: equal for two files exactly when they count as signed by the
// same publisher. The two kinds cannot meet: an encoded certificate does not
// begin with the letters of publisherIdentity.
func signerIdentity(certificate *x509.Certificate, chainTrusted bool) []byte {
	if chainTrusted {
		// The parsed form, not the encoded one: the order of the attributes
		// and the string types they are written in do not make a publisher.
		if subject := certificate.Subject.String(); subject != "" {
			return []byte(publisherIdentity + subject)
		}
	}
	return append([]byte(nil), certificate.Raw...)
}
