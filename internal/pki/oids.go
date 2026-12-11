package pki

import (
	"cmp"
	"encoding/asn1"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// OIDInfo names an object identifier.
type OIDInfo struct {
	OID   string
	Short string
	Long  string
	Kind  string // attribute, extension, eku, signature, curve, policy, other
}

// The registry combines OpenSSL's names for what OpenKCA displays with XCA's
// own additions from misc/oids.txt, the algorithms OpenKCA reads or rejects,
// and the PKIX, CA/Browser Forum and ETSI OIDs certificates commonly carry.
var oidRegistry = func() []OIDInfo {
	var list []OIDInfo
	for oid, n := range attrNames {
		list = append(list, OIDInfo{oid, n[0], n[1], "attribute"})
	}
	extShort := map[string]string{
		"2.5.29.19": "basicConstraints", "2.5.29.15": "keyUsage", "2.5.29.37": "extendedKeyUsage",
		"2.5.29.17": "subjectAltName", "2.5.29.18": "issuerAltName", "2.5.29.14": "subjectKeyIdentifier",
		"2.5.29.35": "authorityKeyIdentifier", "2.5.29.31": "crlDistributionPoints", "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
		"2.5.29.32": "certificatePolicies", "2.5.29.30": "nameConstraints", "2.5.29.20": "crlNumber",
		"2.5.29.21": "CRLReason", "2.5.29.24": "invalidityDate", "2.5.29.28": "issuingDistributionPoint",
		"2.16.840.1.113730.1.1": "nsCertType", "2.16.840.1.113730.1.13": "nsComment",
		"1.3.6.1.4.1.11129.2.4.2": "ct_precert_scts", "1.3.6.1.5.5.7.48.1.5": "noCheck", "1.3.6.1.5.5.7.1.24": "tlsfeature",
	}
	for oid, long := range extNames {
		list = append(list, OIDInfo{oid, extShort[oid], long, "extension"})
	}
	for _, x := range []OIDInfo{
		{"2.5.29.36", "policyConstraints", "X509v3 Policy Constraints", "extension"},
		{"2.5.29.54", "inhibitAnyPolicy", "X509v3 Inhibit Any Policy", "extension"},
		{"2.5.29.33", "policyMappings", "X509v3 Policy Mappings", "extension"},
		{"2.16.840.1.113730.1.2", "nsBaseUrl", "Netscape Base Url", "extension"},
		{"2.16.840.1.113730.1.3", "nsRevocationUrl", "Netscape Revocation Url", "extension"},
		{"2.16.840.1.113730.1.4", "nsCaRevocationUrl", "Netscape CA Revocation Url", "extension"},
		{"2.16.840.1.113730.1.7", "nsRenewalUrl", "Netscape Renewal Url", "extension"},
		{"2.16.840.1.113730.1.8", "nsCaPolicyUrl", "Netscape CA Policy Url", "extension"},
		{"2.16.840.1.113730.1.12", "nsSslServerName", "Netscape SSL Server Name", "extension"},
		{"1.3.6.1.5.5.7.48.1", "OCSP", "OCSP", "other"},
		{"1.3.6.1.5.5.7.48.2", "caIssuers", "CA Issuers", "other"},
		{"1.3.6.1.5.5.7.2.1", "id-qt-cps", "Policy Qualifier CPS", "policy"},
		{"1.3.6.1.5.5.7.2.2", "id-qt-unotice", "Policy Qualifier User Notice", "policy"},
		{"2.5.29.32.0", "anyPolicy", "X509v3 Any Policy", "policy"},
		{"1.3.6.1.4.1.311.20.2.3", "msUPN", "Microsoft User Principal Name", "other"},
		{"1.2.840.113549.1.1.1", "rsaEncryption", "rsaEncryption", "other"},
		{"1.2.840.10045.2.1", "id-ecPublicKey", "id-ecPublicKey", "other"},
		{"1.2.840.10040.4.1", "DSA", "dsaEncryption", "other"},
		{"1.3.101.112", "ED25519", "ED25519", "signature"},
		{"1.3.101.113", "ED448", "ED448", "signature"},
		{"1.2.840.113549.1.1.11", "RSA-SHA256", "sha256WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.12", "RSA-SHA384", "sha384WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.13", "RSA-SHA512", "sha512WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.5", "RSA-SHA1", "sha1WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.10", "RSASSA-PSS", "rsassaPss", "signature"},
		{"1.2.840.10045.4.3.2", "ecdsa-with-SHA256", "ecdsa-with-SHA256", "signature"},
		{"1.2.840.10045.4.3.3", "ecdsa-with-SHA384", "ecdsa-with-SHA384", "signature"},
		{"1.2.840.10045.4.3.4", "ecdsa-with-SHA512", "ecdsa-with-SHA512", "signature"},
		// XCA misc/oids.txt
		{"1.3.6.1.4.1.311.20.2", "dom", "Microsoft Certificate Template Name", "extension"},
		{"1.3.6.1.4.1.311.21.1", "MsCaV", "Microsoft CA Version", "extension"},
		{"1.3.6.1.4.1.311.10.3.4.1", "msEFSFR", "Microsoft EFS File Recovery", "eku"},
		{"1.3.6.1.5.5.8.2.2", "iKEIntermediate", "IP security end entity", "eku"},
		{"0.2.262.1.10.7.20", "nameDistinguisher", "Name distinguisher", "attribute"},
		{"1.3.6.1.5.5.7.3.13", "id-kp-eapOverPPP", "EAP over PPP", "eku"},
		{"1.3.6.1.5.5.7.3.14", "id-kp-eapOverLAN", "EAP over Lan", "eku"},
		{"1.3.6.1.5.2.3.5", "pkInitKDC", "Signing KDC Response", "eku"},
		{"1.3.6.1.5.5.7.3.21", "secureShellClient", "SSH Client", "eku"},
		{"1.3.6.1.5.2.3.4", "pkInitClientAuth", "PKINIT Client Auth", "eku"},
		{"1.2.840.113583.1.1.5", "adobePDFSigning", "Adobe PDF Signing", "eku"},
		{"1.3.6.1.4.1.311.10.3.12", "msofficeSigning", "Microsoft Office Signing", "eku"},
		{"1.3.6.1.4.1.311.67.1.1", "driveEncryption", "Microsoft BitLocker Drive Encryption", "eku"},
		{"1.3.6.1.4.1.311.67.1.2", "dataRecoveryAgent", "Microsoft BitLocker Data Recovery Agent", "eku"},
		// further EKUs XCA lists (misc/eku.txt)
		{"1.3.6.1.4.1.311.2.1.21", "msCodeInd", "Microsoft Individual Code Signing", "eku"},
		{"1.3.6.1.4.1.311.2.1.22", "msCodeCom", "Microsoft Commercial Code Signing", "eku"},
		{"1.3.6.1.4.1.311.10.3.1", "msCTLSign", "Microsoft Trust List Signing", "eku"},
		{"1.3.6.1.4.1.311.10.3.3", "msSGC", "Microsoft Server Gated Crypto", "eku"},
		{"2.16.840.1.113730.4.1", "nsSGC", "Netscape Server Gated Crypto", "eku"},
		{"1.3.6.1.5.5.7.3.5", "ipsecEndSystem", "IPSec End System", "eku"},
		{"1.3.6.1.5.5.7.3.6", "ipsecTunnel", "IPSec Tunnel", "eku"},
		{"1.3.6.1.5.5.7.3.7", "ipsecUser", "IPSec User", "eku"},
	} {
		list = append(list, x)
	}
	// key and signature algorithms beyond OpenSSL 3.0's names (OpenSSL
	// 3.5 and the LAMPS drafts)
	list = append(list, OIDInfo{"1.3.101.110", "X25519", "X25519", "other"}, OIDInfo{"1.3.101.111", "X448", "X448", "other"},
		OIDInfo{"1.2.840.113549.1.1.8", "MGF1", "mgf1", "other"},
		OIDInfo{"2.16.840.1.101.3.4.2.1", "SHA256", "sha256", "other"},
		OIDInfo{"2.16.840.1.101.3.4.2.2", "SHA384", "sha384", "other"},
		OIDInfo{"2.16.840.1.101.3.4.2.3", "SHA512", "sha512", "other"})
	// containers, bags and password-based encryption, for the ASN.1 view
	for _, x := range [][3]string{
		{"1.3.14.3.2.26", "SHA1", "sha1"},
		{"2.16.840.1.101.3.4.2.4", "SHA224", "sha224"},
		{"1.2.840.113549.2.5", "MD5", "md5"},
		{"1.2.840.113549.1.1.7", "RSAES-OAEP", "rsaesOaep"},
		{"1.2.840.10046.2.1", "dhpublicnumber", "X9.42 DH"},
		{"1.2.840.113549.1.3.1", "dhKeyAgreement", "dhKeyAgreement"},
		{"1.2.840.113549.1.7.1", "pkcs7-data", "pkcs7-data"},
		{"1.2.840.113549.1.7.2", "pkcs7-signedData", "pkcs7-signedData"},
		{"1.2.840.113549.1.7.3", "pkcs7-envelopedData", "pkcs7-envelopedData"},
		{"1.2.840.113549.1.7.6", "pkcs7-encryptedData", "pkcs7-encryptedData"},
		{"1.2.840.113549.1.9.1", "emailAddress", "emailAddress"},
		{"1.2.840.113549.1.9.3", "contentType", "contentType"},
		{"1.2.840.113549.1.9.4", "messageDigest", "messageDigest"},
		{"1.2.840.113549.1.9.5", "signingTime", "signingTime"},
		{"1.2.840.113549.1.9.14", "extReq", "Extension Request"},
		{"1.2.840.113549.1.9.20", "friendlyName", "friendlyName"},
		{"1.2.840.113549.1.9.21", "localKeyID", "localKeyID"},
		{"1.2.840.113549.1.9.22.1", "x509Certificate", "x509Certificate"},
		{"1.2.840.113549.1.9.23.1", "x509Crl", "x509Crl"},
		{"1.2.840.113549.1.12.10.1.1", "keyBag", "keyBag"},
		{"1.2.840.113549.1.12.10.1.2", "pkcs8ShroudedKeyBag", "pkcs8ShroudedKeyBag"},
		{"1.2.840.113549.1.12.10.1.3", "certBag", "certBag"},
		{"1.2.840.113549.1.12.10.1.4", "crlBag", "crlBag"},
		{"1.2.840.113549.1.12.10.1.5", "secretBag", "secretBag"},
		{"1.2.840.113549.1.12.10.1.6", "safeContentsBag", "safeContentsBag"},
		{"1.2.840.113549.1.12.1.1", "PBE-SHA1-RC4-128", "pbeWithSHA1And128BitRC4"},
		{"1.2.840.113549.1.12.1.2", "PBE-SHA1-RC4-40", "pbeWithSHA1And40BitRC4"},
		{"1.2.840.113549.1.12.1.3", "PBE-SHA1-3DES", "pbeWithSHA1And3-KeyTripleDES-CBC"},
		{"1.2.840.113549.1.12.1.4", "PBE-SHA1-2DES", "pbeWithSHA1And2-KeyTripleDES-CBC"},
		{"1.2.840.113549.1.12.1.5", "PBE-SHA1-RC2-128", "pbeWithSHA1And128BitRC2-CBC"},
		{"1.2.840.113549.1.12.1.6", "PBE-SHA1-RC2-40", "pbeWithSHA1And40BitRC2-CBC"},
		{"1.2.840.113549.1.5.3", "PBE-MD5-DES", "pbeWithMD5AndDES-CBC"},
		{"1.2.840.113549.1.5.10", "PBE-SHA1-DES", "pbeWithSHA1AndDES-CBC"},
		{"1.2.840.113549.1.5.12", "PBKDF2", "PBKDF2"},
		{"1.2.840.113549.1.5.13", "PBES2", "PBES2"},
		{"1.2.840.113549.1.5.14", "PBMAC1", "PBMAC1"},
		{"1.3.6.1.4.1.11591.4.11", "id-scrypt", "scrypt"},
		{"1.2.840.113549.2.7", "hmacWithSHA1", "hmacWithSHA1"},
		{"1.2.840.113549.2.8", "hmacWithSHA224", "hmacWithSHA224"},
		{"1.2.840.113549.2.9", "hmacWithSHA256", "hmacWithSHA256"},
		{"1.2.840.113549.2.10", "hmacWithSHA384", "hmacWithSHA384"},
		{"1.2.840.113549.2.11", "hmacWithSHA512", "hmacWithSHA512"},
		{"1.2.840.113549.3.2", "RC2-CBC", "rc2-cbc"},
		{"1.2.840.113549.3.7", "DES-EDE3-CBC", "des-ede3-cbc"},
		{"1.3.14.3.2.7", "DES-CBC", "des-cbc"},
		{"2.16.840.1.101.3.4.1.2", "AES-128-CBC", "aes-128-cbc"},
		{"2.16.840.1.101.3.4.1.22", "AES-192-CBC", "aes-192-cbc"},
		{"2.16.840.1.101.3.4.1.42", "AES-256-CBC", "aes-256-cbc"},
		{"2.16.840.1.101.3.4.1.6", "id-aes128-GCM", "aes-128-gcm"},
		{"2.16.840.1.101.3.4.1.46", "id-aes256-GCM", "aes-256-gcm"},
		{"2.16.840.1.101.3.4.1.26", "id-aes192-GCM", "aes-192-gcm"},
		{"2.16.840.1.101.3.4.1.5", "id-aes128-wrap", "aes128-wrap"},
		{"2.16.840.1.101.3.4.1.25", "id-aes192-wrap", "aes192-wrap"},
		{"2.16.840.1.101.3.4.1.45", "id-aes256-wrap", "aes256-wrap"},
		{"2.16.840.1.101.3.4.2.5", "SHA512-224", "sha512-224"},
		{"2.16.840.1.101.3.4.2.6", "SHA512-256", "sha512-256"},
		{"2.16.840.1.101.3.4.2.7", "SHA3-224", "sha3-224"},
		{"2.16.840.1.101.3.4.2.8", "SHA3-256", "sha3-256"},
		{"2.16.840.1.101.3.4.2.9", "SHA3-384", "sha3-384"},
		{"2.16.840.1.101.3.4.2.10", "SHA3-512", "sha3-512"},
		{"2.16.840.1.101.3.4.2.11", "SHAKE128", "shake128"},
		{"2.16.840.1.101.3.4.2.12", "SHAKE256", "shake256"},
		// legacy password-based encryption pkcs12/pbe.go recognises
		{"1.2.840.113549.1.5.1", "PBE-MD2-DES", "pbeWithMD2AndDES-CBC"},
		{"1.2.840.113549.1.5.4", "PBE-MD2-RC2-64", "pbeWithMD2AndRC2-CBC"},
		{"1.2.840.113549.1.5.6", "PBE-MD5-RC2-64", "pbeWithMD5AndRC2-CBC"},
		{"1.2.840.113549.1.5.11", "PBE-SHA1-RC2-64", "pbeWithSHA1AndRC2-CBC"},
		// requests and CMS
		{"1.2.840.113549.1.9.6", "countersignature", "countersignature"},
		{"1.2.840.113549.1.9.7", "challengePassword", "challengePassword"},
		{"1.2.840.113549.1.9.15", "SMIME-CAPS", "S/MIME Capabilities"},
		{"1.2.840.113549.1.9.16.1.4", "id-smime-ct-TSTInfo", "Time Stamp Token Info"},
		{"1.2.840.113549.1.9.16.2.12", "id-smime-aa-signingCertificate", "Signing Certificate"},
		{"1.2.840.113549.1.9.16.2.14", "id-smime-aa-timeStampToken", "Time Stamp Token"},
		{"1.2.840.113549.1.9.16.2.47", "id-smime-aa-signingCertificateV2", "Signing Certificate V2"},
		// access methods (AIA, SIA)
		{"1.3.6.1.5.5.7.48.3", "ad_timestamping", "AD Time Stamping"},
		{"1.3.6.1.5.5.7.48.5", "caRepository", "CA Repository"},
		// otherName types in subject alternative names
		{"1.3.6.1.5.2.2", "KRB5PrincipalName", "PKINIT Principal Name"},
		{"1.3.6.1.5.5.7.8.3", "permanentIdentifier", "Permanent Identifier"},
		{"1.3.6.1.5.5.7.8.4", "hardwareModuleName", "Hardware Module Name"},
		{"1.3.6.1.5.5.7.8.5", "id-on-xmppAddr", "XmppAddr"},
		{"1.3.6.1.5.5.7.8.7", "id-on-dnsSRV", "SRVName"},
		{"1.3.6.1.5.5.7.8.9", "id-on-SmtpUTF8Mailbox", "Smtp UTF8 Mailbox"},
		{"1.3.6.1.4.1.311.25.1", "msDCGuid", "Microsoft Domain Controller GUID"},
		// qualified certificate statements (RFC 3739, ETSI EN 319 412-5)
		{"1.3.6.1.5.5.7.11.2", "id-qcs-pkixQCSyntax-v2", "PKIX QC Syntax v2"},
		{"0.4.0.1862.1.1", "QcCompliance", "ETSI QC Compliance"},
		{"0.4.0.1862.1.2", "QcLimitValue", "ETSI QC Limit Value"},
		{"0.4.0.1862.1.3", "QcRetentionPeriod", "ETSI QC Retention Period"},
		{"0.4.0.1862.1.4", "QcSSCD", "ETSI QC Secure Signature Creation Device"},
		{"0.4.0.1862.1.5", "QcPDS", "ETSI QC PKI Disclosure Statements"},
		{"0.4.0.1862.1.6", "QcType", "ETSI QC Type"},
		{"0.4.0.1862.1.6.1", "id-etsi-qct-esign", "ETSI QC Type electronic signature"},
		{"0.4.0.1862.1.6.2", "id-etsi-qct-eseal", "ETSI QC Type electronic seal"},
		{"0.4.0.1862.1.6.3", "id-etsi-qct-web", "ETSI QC Type website authentication"},
		{"0.4.0.19495.2", "id-etsi-psd2-qcStatement", "ETSI PSD2 QC Statement"},
	} {
		list = append(list, OIDInfo{x[0], x[1], x[2], "other"})
	}
	for oid, name := range cipherNames {
		list = append(list, OIDInfo{oid, name, strings.ToLower(name), "other"})
	}
	for _, x := range []OIDInfo{
		// extensions OpenKCA shows by name though it does not write them
		{"2.5.29.9", "subjectDirectoryAttributes", "X509v3 Subject Directory Attributes", "extension"},
		{"2.5.29.16", "privateKeyUsagePeriod", "X509v3 Private Key Usage Period", "extension"},
		{"2.5.29.23", "holdInstructionCode", "Hold Instruction Code", "extension"},
		{"2.5.29.27", "deltaCRL", "X509v3 Delta CRL Indicator", "extension"},
		{"2.5.29.29", "certificateIssuer", "X509v3 Certificate Issuer", "extension"},
		{"2.5.29.46", "freshestCRL", "X509v3 Freshest CRL", "extension"},
		{"2.5.29.55", "targetInformation", "X509v3 AC Targeting", "extension"},
		{"2.5.29.56", "noRevAvail", "X509v3 No Revocation Available", "extension"},
		{"1.3.6.1.5.5.7.1.3", "qcStatements", "QC Statements", "extension"},
		{"1.3.6.1.5.5.7.1.7", "sbgp-ipAddrBlock", "IP Address Delegation", "extension"},
		{"1.3.6.1.5.5.7.1.8", "sbgp-autonomousSysNum", "AS Number Delegation", "extension"},
		{"1.3.6.1.5.5.7.1.11", "subjectInfoAccess", "Subject Information Access", "extension"},
		{"1.3.6.1.5.5.7.48.1.2", "Nonce", "OCSP Nonce", "extension"},
		{"1.3.6.1.4.1.11129.2.4.3", "ct_precert_poison", "CT Precertificate Poison", "extension"},
		{"1.3.6.1.4.1.11129.2.4.5", "ct_cert_scts", "CT Certificate SCTs", "extension"},
		{"1.3.6.1.4.1.311.21.2", "msCAPrevHash", "Microsoft CA Previous Certificate Hash", "extension"},
		{"1.3.6.1.4.1.311.21.7", "ms-cert-templ", "Microsoft Certificate Template", "extension"},
		{"1.3.6.1.4.1.311.21.10", "ms-app-policies", "Microsoft Application Policies", "extension"},
		{"1.3.6.1.4.1.311.25.2", "ms-ntds-sec-ext", "Microsoft NTDS CA Security (SID)", "extension"},
		// subject directory attributes (RFC 3739), not DN strings
		{"1.3.6.1.5.5.7.9.1", "dateOfBirth", "dateOfBirth", "attribute"},
		{"1.3.6.1.5.5.7.9.2", "placeOfBirth", "placeOfBirth", "attribute"},
		{"1.3.6.1.5.5.7.9.3", "gender", "gender", "attribute"},
		{"1.3.6.1.5.5.7.9.4", "countryOfCitizenship", "countryOfCitizenship", "attribute"},
		{"1.3.6.1.5.5.7.9.5", "countryOfResidence", "countryOfResidence", "attribute"},
		// extended key usages
		{"1.3.6.1.5.5.7.3.10", "dvcs", "dvcs", "eku"},
		{"1.3.6.1.5.5.7.3.22", "secureShellServer", "SSH Server", "eku"},
		{"1.3.6.1.5.5.7.3.27", "cmcCA", "CMC Certificate Authority", "eku"},
		{"1.3.6.1.5.5.7.3.28", "cmcRA", "CMC Registration Authority", "eku"},
		{"1.3.6.1.5.5.7.3.29", "cmcArchive", "CMC Archive Server", "eku"},
		{"1.3.6.1.5.5.7.3.30", "id-kp-bgpsec-router", "BGPsec Router", "eku"},
		{"1.3.6.1.5.5.7.3.31", "id-kp-BrandIndicatorforMessageIdentification", "Brand Indicator for Message Identification", "eku"},
		{"1.3.6.1.5.5.7.3.32", "cmKGA", "Certificate Management Key Generation Authority", "eku"},
		{"1.3.6.1.5.5.7.3.33", "id-kp-rpcTLSClient", "RPC over TLS Client", "eku"},
		{"1.3.6.1.5.5.7.3.34", "id-kp-rpcTLSServer", "RPC over TLS Server", "eku"},
		{"1.3.6.1.5.5.7.3.35", "id-kp-bundleSecurity", "Bundle Security", "eku"},
		{"1.3.6.1.5.5.7.3.36", "id-kp-documentSigning", "Document Signing", "eku"},
		{"1.3.6.1.4.1.11129.2.4.4", "ct_precert_signer", "CT Precertificate Signer", "eku"},
		{"1.3.6.1.4.1.311.10.3.5", "msWHQL", "Windows Hardware Driver Verification", "eku"},
		{"1.3.6.1.4.1.311.10.3.13", "msLifetimeSigning", "Microsoft Lifetime Signing", "eku"},
		{"1.3.6.1.4.1.311.20.2.1", "msEnrollmentAgent", "Microsoft Certificate Request Agent", "eku"},
		{"1.3.6.1.4.1.311.21.5", "msCAExchange", "Microsoft CA Exchange", "eku"},
		{"1.3.6.1.4.1.311.21.6", "msKeyRecoveryAgent", "Microsoft Key Recovery Agent", "eku"},
		{"1.3.6.1.4.1.311.54.1.2", "msRDPAuth", "Remote Desktop Authentication", "eku"},
		{"1.3.6.1.4.1.311.61.1.1", "msKernelModeCodeSigning", "Microsoft Kernel Mode Code Signing", "eku"},
		{"2.23.133.8.1", "tcg-kp-EKCertificate", "TCG Endorsement Key Certificate", "eku"},
		{"2.23.133.8.2", "tcg-kp-PlatformAttributeCertificate", "TCG Platform Attribute Certificate", "eku"},
		{"2.23.133.8.3", "tcg-kp-AIKCertificate", "TCG Attestation Identity Key Certificate", "eku"},
		// CA/Browser Forum policies
		{"2.23.140.1.1", "ev-guidelines", "CA/B Forum Extended Validation", "policy"},
		{"2.23.140.1.2.1", "domain-validated", "CA/B Forum Domain Validated", "policy"},
		{"2.23.140.1.2.2", "organization-validated", "CA/B Forum Organization Validated", "policy"},
		{"2.23.140.1.2.3", "individual-validated", "CA/B Forum Individual Validated", "policy"},
		{"2.23.140.1.3", "ev-code-signing", "CA/B Forum EV Code Signing", "policy"},
		{"2.23.140.1.4.1", "code-signing-requirements", "CA/B Forum Code Signing", "policy"},
		{"2.23.140.1.4.2", "cs-timestamping", "CA/B Forum Code Signing Time Stamping", "policy"},
		// ETSI EN 319 411-1 and 319 411-2
		{"0.4.0.2042.1.1", "ncp", "ETSI Normalized Certificate Policy", "policy"},
		{"0.4.0.2042.1.2", "ncp-plus", "ETSI NCP+ (secure device)", "policy"},
		{"0.4.0.2042.1.3", "lcp", "ETSI Lightweight Certificate Policy", "policy"},
		{"0.4.0.2042.1.4", "evcp", "ETSI EV Certificate Policy", "policy"},
		{"0.4.0.2042.1.6", "dvcp", "ETSI DV Certificate Policy", "policy"},
		{"0.4.0.2042.1.7", "ovcp", "ETSI OV Certificate Policy", "policy"},
		{"0.4.0.194112.1.0", "qcp-natural", "ETSI QCP natural person", "policy"},
		{"0.4.0.194112.1.1", "qcp-legal", "ETSI QCP legal person", "policy"},
		{"0.4.0.194112.1.2", "qcp-natural-qscd", "ETSI QCP natural person, QSCD", "policy"},
		{"0.4.0.194112.1.3", "qcp-legal-qscd", "ETSI QCP legal person, QSCD", "policy"},
		{"0.4.0.194112.1.4", "qcp-web", "ETSI QCP website authentication", "policy"},
		// signature algorithms OpenKCA reads or rejects (est/policy.go)
		{"1.2.840.113549.1.1.2", "RSA-MD2", "md2WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.3", "RSA-MD4", "md4WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.4", "RSA-MD5", "md5WithRSAEncryption", "signature"},
		{"1.2.840.113549.1.1.14", "RSA-SHA224", "sha224WithRSAEncryption", "signature"},
		{"1.3.14.3.2.29", "RSA-SHA1-2", "sha1WithRSA", "signature"},
		{"1.2.840.10045.4.1", "ecdsa-with-SHA1", "ecdsa-with-SHA1", "signature"},
		{"1.2.840.10045.4.3.1", "ecdsa-with-SHA224", "ecdsa-with-SHA224", "signature"},
		{"1.2.840.10040.4.3", "DSA-SHA1", "dsaWithSHA1", "signature"},
		{"2.16.840.1.101.3.4.3.1", "dsa_with_SHA224", "dsa_with_SHA224", "signature"},
		{"2.16.840.1.101.3.4.3.2", "dsa_with_SHA256", "dsa_with_SHA256", "signature"},
		{"2.16.840.1.101.3.4.3.9", "id-ecdsa-with-sha3-224", "ecdsa_with_SHA3-224", "signature"},
		{"2.16.840.1.101.3.4.3.10", "id-ecdsa-with-sha3-256", "ecdsa_with_SHA3-256", "signature"},
		{"2.16.840.1.101.3.4.3.11", "id-ecdsa-with-sha3-384", "ecdsa_with_SHA3-384", "signature"},
		{"2.16.840.1.101.3.4.3.12", "id-ecdsa-with-sha3-512", "ecdsa_with_SHA3-512", "signature"},
		{"2.16.840.1.101.3.4.3.13", "id-rsassa-pkcs1-v1_5-with-sha3-224", "RSA-SHA3-224", "signature"},
		{"2.16.840.1.101.3.4.3.14", "id-rsassa-pkcs1-v1_5-with-sha3-256", "RSA-SHA3-256", "signature"},
		{"2.16.840.1.101.3.4.3.15", "id-rsassa-pkcs1-v1_5-with-sha3-384", "RSA-SHA3-384", "signature"},
		{"2.16.840.1.101.3.4.3.16", "id-rsassa-pkcs1-v1_5-with-sha3-512", "RSA-SHA3-512", "signature"},
		{"2.16.840.1.101.3.4.3.32", "id-hash-ml-dsa-44-with-sha512", "HashML-DSA-44-with-SHA512", "signature"},
		{"2.16.840.1.101.3.4.3.33", "id-hash-ml-dsa-65-with-sha512", "HashML-DSA-65-with-SHA512", "signature"},
		{"2.16.840.1.101.3.4.3.34", "id-hash-ml-dsa-87-with-sha512", "HashML-DSA-87-with-SHA512", "signature"},
	} {
		list = append(list, x)
	}
	// S/MIME Baseline Requirements: mailbox, organization, sponsor and
	// individual validation, each legacy, multipurpose or strict
	for i, v := range []string{"mailbox", "organization", "sponsor", "individual"} {
		for j, g := range []string{"legacy", "multipurpose", "strict"} {
			list = append(list, OIDInfo{fmt.Sprintf("2.23.140.1.5.%d.%d", i+1, j+1), "smime-" + v + "-" + g,
				"CA/B Forum S/MIME " + v + "-validated " + g, "policy"})
		}
	}
	// HashSLH-DSA follows the pure SLH-DSA arcs 15 further on (FIPS 205)
	for _, p := range SLHDSAParamSets {
		arc := p.OID[len(p.OID)-1] + 15
		set := strings.TrimPrefix(p.Name, "SLH-DSA-")
		hash := "SHA512"
		switch {
		case strings.HasPrefix(set, "SHA2-128"):
			hash = "SHA256"
		case strings.HasPrefix(set, "SHAKE-128"):
			hash = "SHAKE128"
		case strings.HasPrefix(set, "SHAKE"):
			hash = "SHAKE256"
		}
		list = append(list, OIDInfo{fmt.Sprintf("2.16.840.1.101.3.4.3.%d", arc),
			"id-hash-slh-dsa-" + strings.ToLower(set) + "-with-" + strings.ToLower(hash),
			"HashSLH-DSA-" + set + "-with-" + hash, "signature"})
	}
	for _, p := range MLDSAParamSets {
		list = append(list, OIDInfo{p.OID.String(), "id-ml-dsa-" + strings.TrimPrefix(p.Name, "ML-DSA-"), p.Name, "signature"})
	}
	for _, p := range SLHDSAParamSets {
		list = append(list, OIDInfo{p.OID.String(), "id-slh-dsa-" + strings.ToLower(strings.TrimPrefix(p.Name, "SLH-DSA-")), p.Name, "signature"})
	}
	for _, p := range MLKEMParamSets {
		list = append(list, OIDInfo{p.OID.String(), "id-alg-ml-kem-" + strings.TrimPrefix(p.Name, "ML-KEM-"), p.Name, "other"})
	}
	for _, a := range CompositeAlgs {
		list = append(list, OIDInfo{a.OID.String(), "id-" + a.Name, a.Name, "signature"})
	}
	for _, a := range CompositeKEMAlgs {
		list = append(list, OIDInfo{a.OID.String(), "id-" + a.Name, a.Name, "other"})
	}
	for name, oid := range ekuOIDs {
		list = append(list, OIDInfo{oid.String(), name, ekuNames[oid.String()], "eku"})
	}
	for oid, name := range curveOIDs {
		short, _, _ := strings.Cut(name, " ")
		list = append(list, OIDInfo{oid, short, name, "curve"})
	}
	// de-duplicate by OID, keeping the first long name that is set
	seen := map[string]int{}
	var out []OIDInfo
	for _, x := range list {
		if i, ok := seen[x.OID]; ok {
			if out[i].Long == "" {
				out[i].Long = x.Long
			}
			if out[i].Short == "" {
				out[i].Short = x.Short
			}
			continue
		}
		seen[x.OID] = len(out)
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OID < out[j].OID })
	return out
}()

// OIDs returns the registry.
func OIDs() []OIDInfo { return oidRegistry }

// OIDByName resolves a short or long name.
func OIDByName(name string) (asn1.ObjectIdentifier, bool) {
	for _, x := range oidRegistry {
		if strings.EqualFold(x.Short, name) || strings.EqualFold(x.Long, name) {
			o, err := parseOID(x.OID)
			return o, err == nil
		}
	}
	return nil, false
}

// ResolveOID finds entries by OID, short or long name as MatchOID does.
func ResolveOID(q string) []OIDInfo {
	if strings.TrimSpace(q) == "" {
		return nil
	}
	var out []OIDInfo
	for _, x := range oidRegistry {
		if MatchOID(q, x) {
			out = append(out, x)
		}
	}
	return out
}

// MatchOID reports whether every word of q matches the OID, the short or
// long name of x, or one of extra (such as the translated kind), ignoring
// case. A word matches any part of a field; a word with * or ? is a
// wildcard pattern for the whole field. An empty q matches everything.
func MatchOID(q string, x OIDInfo, extra ...string) bool {
	fields := append([]string{x.OID, x.Short, x.Long}, extra...)
	for _, term := range strings.Fields(strings.ToLower(q)) {
		match := func(f string) bool { return strings.Contains(f, term) }
		if strings.ContainsAny(term, "*?") {
			pat := regexp.QuoteMeta(term)
			pat = strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(pat)
			re := regexp.MustCompile("^" + pat + "$")
			match = re.MatchString
		}
		if !slices.ContainsFunc(fields, func(f string) bool { return match(strings.ToLower(f)) }) {
			return false
		}
	}
	return true
}

// CompareOID orders dotted OIDs arc by arc as numbers, so 2.5.29.2 comes
// before 2.5.29.17. Arcs that are not numbers compare as text.
func CompareOID(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, errx := strconv.ParseUint(as[i], 10, 64)
		y, erry := strconv.ParseUint(bs[i], 10, 64)
		if c := cmp.Compare(x, y); errx == nil && erry == nil && c != 0 {
			return c
		}
		if errx != nil || erry != nil {
			if c := strings.Compare(as[i], bs[i]); c != 0 {
				return c
			}
		}
	}
	return cmp.Compare(len(as), len(bs))
}

var oidIndex = sync.OnceValue(func() map[string]OIDInfo {
	m := make(map[string]OIDInfo, len(oidRegistry))
	for _, x := range oidRegistry {
		m[x.OID] = x
	}
	return m
})

// LookupOID finds a dotted OID in the registry.
func LookupOID(oid string) (OIDInfo, bool) {
	x, ok := oidIndex()[oid]
	return x, ok
}

// OIDDisplayName is the long name of a dotted OID, else its short name,
// else the OID itself.
func OIDDisplayName(oid string) string {
	if x, ok := LookupOID(oid); ok {
		if x.Long != "" {
			return x.Long
		}
		if x.Short != "" {
			return x.Short
		}
	}
	return oid
}
