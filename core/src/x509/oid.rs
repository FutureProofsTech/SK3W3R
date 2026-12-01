//! X.509 OID constants and human-readable lookup.

/// `rsaEncryption` (`1.2.840.113549.1.1.1`).
pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// `RSASSA-PSS` (`1.2.840.113549.1.1.10`).
pub const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

/// `id-ecPublicKey` (`1.2.840.10045.2.1`).
pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// `id-Ed25519` (`1.3.101.112`).
pub const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// `id-Ed448` (`1.3.101.113`).
pub const ED448: &[u8] = &[0x2b, 0x65, 0x71];

/// `id-ml-dsa-44` (`2.16.840.1.101.3.4.3.17`).
pub const ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];

/// `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`).
pub const ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

/// `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`).
pub const ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// `id-hash-ml-dsa-44-with-sha512` (`2.16.840.1.101.3.4.3.32`).
pub const HASH_ML_DSA_44_WITH_SHA512: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x20];

/// `id-hash-ml-dsa-65-with-sha512` (`2.16.840.1.101.3.4.3.33`).
pub const HASH_ML_DSA_65_WITH_SHA512: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x21];

/// `id-hash-ml-dsa-87-with-sha512` (`2.16.840.1.101.3.4.3.34`).
pub const HASH_ML_DSA_87_WITH_SHA512: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x22];

/// `id-slh-dsa-sha2-128s` (`2.16.840.1.101.3.4.3.20`).
pub const SLH_DSA_SHA2_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];

/// `id-slh-dsa-sha2-128f` (`2.16.840.1.101.3.4.3.21`).
pub const SLH_DSA_SHA2_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15];

/// `id-slh-dsa-sha2-192s` (`2.16.840.1.101.3.4.3.22`).
pub const SLH_DSA_SHA2_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x16];

/// `id-slh-dsa-sha2-192f` (`2.16.840.1.101.3.4.3.23`).
pub const SLH_DSA_SHA2_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x17];

/// `id-slh-dsa-sha2-256s` (`2.16.840.1.101.3.4.3.24`).
pub const SLH_DSA_SHA2_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18];

/// `id-slh-dsa-sha2-256f` (`2.16.840.1.101.3.4.3.25`).
pub const SLH_DSA_SHA2_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19];

/// `id-slh-dsa-shake-128s` (`2.16.840.1.101.3.4.3.26`).
pub const SLH_DSA_SHAKE_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1a];

/// `id-slh-dsa-shake-128f` (`2.16.840.1.101.3.4.3.27`).
pub const SLH_DSA_SHAKE_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1b];

/// `id-slh-dsa-shake-192s` (`2.16.840.1.101.3.4.3.28`).
pub const SLH_DSA_SHAKE_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1c];

/// `id-slh-dsa-shake-192f` (`2.16.840.1.101.3.4.3.29`).
pub const SLH_DSA_SHAKE_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1d];

/// `id-slh-dsa-shake-256s` (`2.16.840.1.101.3.4.3.30`).
pub const SLH_DSA_SHAKE_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1e];

/// `id-slh-dsa-shake-256f` (`2.16.840.1.101.3.4.3.31`).
pub const SLH_DSA_SHAKE_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f];

/// `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`).
pub const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// `id-kp-clientAuth`.
pub const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// `id-kp-OCSPSigning` (`1.3.6.1.5.5.7.3.9`).
pub const OCSP_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09];

/// `anyExtendedKeyUsage` (`2.5.29.37.0`).
pub const ANY_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

/// `secp256r1` / P-256 (`1.2.840.10045.3.1.7`).
pub const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// `secp384r1` / P-384 (`1.3.132.0.34`).
pub const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// `secp521r1` / P-521 (`1.3.132.0.35`).
pub const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

/// `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`).
pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

/// `md5WithRSAEncryption` (`1.2.840.113549.1.1.4`).
pub const MD5_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];

/// `sha1WithRSAEncryption` (`1.2.840.113549.1.1.5`).
pub const SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];

/// `ecdsa-with-SHA1` (`1.2.840.10045.4.1`).
pub const ECDSA_WITH_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];

/// `sha384WithRSAEncryption` (`1.2.840.113549.1.1.12`).
pub const SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];

/// `sha512WithRSAEncryption` (`1.2.840.113549.1.1.13`).
pub const SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];

/// `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`).
pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`).
pub const ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// `ecdsa-with-SHA512` (`1.2.840.10045.4.3.4`).
pub const ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];

/// `id-sha256` (`2.16.840.1.101.3.4.2.1`).
pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/// `id-sha384` (`2.16.840.1.101.3.4.2.2`).
pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];

/// `id-sha512` (`2.16.840.1.101.3.4.2.3`).
pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// `id-sha1` (`1.3.14.3.2.26`).
pub const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];

/// `id-mgf1` (`1.2.840.113549.1.1.8`).
pub const MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];

/// `commonName` (`2.5.4.3`).
pub const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// `organizationName` (`2.5.4.10`).
pub const ORGANIZATION_NAME: &[u8] = &[0x55, 0x04, 0x0a];

/// `organizationalUnitName` (`2.5.4.11`).
pub const ORGANIZATIONAL_UNIT_NAME: &[u8] = &[0x55, 0x04, 0x0b];

/// `countryName` (`2.5.4.6`).
pub const COUNTRY_NAME: &[u8] = &[0x55, 0x04, 0x06];

/// `subjectAltName` (`2.5.29.17`).
pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// `basicConstraints` (`2.5.29.19`).
pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// `nameConstraints` (`2.5.29.30`).
pub const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];

/// `certificatePolicies` (`2.5.29.32`).
pub const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];

/// `anyPolicy` (`2.5.29.32.0`).
pub const ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x20, 0x00];

/// `policyMappings` (`2.5.29.33`).
pub const POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 0x21];

/// `policyConstraints` (`2.5.29.36`).
pub const POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x24];

/// `inhibitAnyPolicy` (`2.5.29.54`).
pub const INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x36];

/// `signedCertificateTimestampList` (`1.3.6.1.4.1.11129.2.4.2`).
pub const SIGNED_CERTIFICATE_TIMESTAMP_LIST: &[u8] =
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

/// `authorityInfoAccess` (`1.3.6.1.5.5.7.1.1`).
pub const AUTHORITY_INFO_ACCESS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

/// `id-ad-ocsp` (`1.3.6.1.5.5.7.48.1`).
pub const ID_AD_OCSP: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

/// `id-ad-caIssuers` (`1.3.6.1.5.5.7.48.2`).
pub const ID_AD_CA_ISSUERS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];

/// `id-pkix-ocsp-basic` (`1.3.6.1.5.5.7.48.1.1`).
pub const OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// `id-pkix-ocsp-nonce` (`1.3.6.1.5.5.7.48.1.2`).
pub const OCSP_NONCE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];

/// `id-signedData` (`1.2.840.113549.1.7.2`).
pub const PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

/// `cRLDistributionPoints` (`2.5.29.31`).
pub const CRL_DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1d, 0x1f];

/// `cRLNumber` (`2.5.29.20`).
pub const CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];

/// `crlReason` (`2.5.29.21`).
pub const CRL_REASON: &[u8] = &[0x55, 0x1d, 0x15];

/// `deltaCRLIndicator` (`2.5.29.27`).
pub const DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1d, 0x1b];

/// `issuingDistributionPoint` (`2.5.29.28`).
pub const ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1d, 0x1c];

/// `certificateIssuer` (`2.5.29.29`).
pub const CERTIFICATE_ISSUER: &[u8] = &[0x55, 0x1d, 0x1d];

/// `freshestCRL` (`2.5.29.46`).
pub const FRESHEST_CRL: &[u8] = &[0x55, 0x1d, 0x2e];

/// `keyUsage` (`2.5.29.15`).
pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

/// `extKeyUsage` (`2.5.29.37`).
pub const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];

/// `subjectKeyIdentifier` (`2.5.29.14`).
pub const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];

/// `id-hash-slh-dsa-sha2-128s-with-sha256` (`2.16.840.1.101.3.4.3.35`).
pub const HASH_SLH_DSA_SHA2_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x23];
/// `id-hash-slh-dsa-sha2-128f-with-sha256` (`2.16.840.1.101.3.4.3.36`).
pub const HASH_SLH_DSA_SHA2_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x24];
/// `id-hash-slh-dsa-sha2-192s-with-sha512` (`2.16.840.1.101.3.4.3.37`).
pub const HASH_SLH_DSA_SHA2_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x25];
/// `id-hash-slh-dsa-sha2-192f-with-sha512` (`2.16.840.1.101.3.4.3.38`).
pub const HASH_SLH_DSA_SHA2_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x26];
/// `id-hash-slh-dsa-sha2-256s-with-sha512` (`2.16.840.1.101.3.4.3.39`).
pub const HASH_SLH_DSA_SHA2_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x27];
/// `id-hash-slh-dsa-sha2-256f-with-sha512` (`2.16.840.1.101.3.4.3.40`).
pub const HASH_SLH_DSA_SHA2_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x28];
/// `id-hash-slh-dsa-shake-128s-with-shake128` (`2.16.840.1.101.3.4.3.41`).
pub const HASH_SLH_DSA_SHAKE_128S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x29];
/// `id-hash-slh-dsa-shake-128f-with-shake128` (`2.16.840.1.101.3.4.3.42`).
pub const HASH_SLH_DSA_SHAKE_128F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2a];
/// `id-hash-slh-dsa-shake-192s-with-shake256` (`2.16.840.1.101.3.4.3.43`).
pub const HASH_SLH_DSA_SHAKE_192S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2b];
/// `id-hash-slh-dsa-shake-192f-with-shake256` (`2.16.840.1.101.3.4.3.44`).
pub const HASH_SLH_DSA_SHAKE_192F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2c];
/// `id-hash-slh-dsa-shake-256s-with-shake256` (`2.16.840.1.101.3.4.3.45`).
pub const HASH_SLH_DSA_SHAKE_256S: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2d];
/// `id-hash-slh-dsa-shake-256f-with-shake256` (`2.16.840.1.101.3.4.3.46`).
pub const HASH_SLH_DSA_SHAKE_256F: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x2e];

/// `authorityKeyIdentifier` (`2.5.29.35`).
pub const AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x23];

const KNOWN: &[(&[u8], &str)] = &[
    (RSA_ENCRYPTION, "rsaEncryption"),
    (RSASSA_PSS, "RSASSA-PSS"),
    (EC_PUBLIC_KEY, "id-ecPublicKey"),
    (ED25519, "Ed25519"),
    (ED448, "Ed448"),
    (ML_DSA_44, "ML-DSA-44"),
    (ML_DSA_65, "ML-DSA-65"),
    (ML_DSA_87, "ML-DSA-87"),
    (HASH_ML_DSA_44_WITH_SHA512, "HASH-ML-DSA-44-WITH-SHA512"),
    (HASH_ML_DSA_65_WITH_SHA512, "HASH-ML-DSA-65-WITH-SHA512"),
    (HASH_ML_DSA_87_WITH_SHA512, "HASH-ML-DSA-87-WITH-SHA512"),
    (SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s"),
    (SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128f"),
    (SLH_DSA_SHA2_192S, "SLH-DSA-SHA2-192s"),
    (SLH_DSA_SHA2_192F, "SLH-DSA-SHA2-192f"),
    (SLH_DSA_SHA2_256S, "SLH-DSA-SHA2-256s"),
    (SLH_DSA_SHA2_256F, "SLH-DSA-SHA2-256f"),
    (SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s"),
    (SLH_DSA_SHAKE_128F, "SLH-DSA-SHAKE-128f"),
    (SLH_DSA_SHAKE_192S, "SLH-DSA-SHAKE-192s"),
    (SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192f"),
    (SLH_DSA_SHAKE_256S, "SLH-DSA-SHAKE-256s"),
    (SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256f"),
    (HASH_SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s-WITH-SHA256"),
    (HASH_SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128f-WITH-SHA256"),
    (HASH_SLH_DSA_SHA2_192S, "SLH-DSA-SHA2-192s-WITH-SHA512"),
    (HASH_SLH_DSA_SHA2_192F, "SLH-DSA-SHA2-192f-WITH-SHA512"),
    (HASH_SLH_DSA_SHA2_256S, "SLH-DSA-SHA2-256s-WITH-SHA512"),
    (HASH_SLH_DSA_SHA2_256F, "SLH-DSA-SHA2-256f-WITH-SHA512"),
    (HASH_SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s-WITH-SHAKE128"),
    (HASH_SLH_DSA_SHAKE_128F, "SLH-DSA-SHAKE-128f-WITH-SHAKE128"),
    (HASH_SLH_DSA_SHAKE_192S, "SLH-DSA-SHAKE-192s-WITH-SHAKE256"),
    (HASH_SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192f-WITH-SHAKE256"),
    (HASH_SLH_DSA_SHAKE_256S, "SLH-DSA-SHAKE-256s-WITH-SHAKE256"),
    (HASH_SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256f-WITH-SHAKE256"),
    (P256, "secp256r1"),
    (P384, "secp384r1"),
    (P521, "secp521r1"),
    (SHA256_WITH_RSA, "sha256WithRSAEncryption"),
    (SHA384_WITH_RSA, "sha384WithRSAEncryption"),
    (SHA512_WITH_RSA, "sha512WithRSAEncryption"),
    (MD5_WITH_RSA, "md5WithRSAEncryption"),
    (SHA1_WITH_RSA, "sha1WithRSAEncryption"),
    (ECDSA_WITH_SHA1, "ecdsa-with-SHA1"),
    (ECDSA_WITH_SHA256, "ecdsa-with-SHA256"),
    (ECDSA_WITH_SHA384, "ecdsa-with-SHA384"),
    (ECDSA_WITH_SHA512, "ecdsa-with-SHA512"),
    (SHA256, "sha256"),
    (SHA384, "sha384"),
    (SHA512, "sha512"),
    (SHA1, "sha1"),
    (MGF1, "MGF1"),
    (COMMON_NAME, "commonName"),
    (ORGANIZATION_NAME, "organizationName"),
    (ORGANIZATIONAL_UNIT_NAME, "organizationalUnitName"),
    (COUNTRY_NAME, "countryName"),
    (SUBJECT_ALT_NAME, "subjectAltName"),
    (BASIC_CONSTRAINTS, "basicConstraints"),
    (NAME_CONSTRAINTS, "nameConstraints"),
    (CERTIFICATE_POLICIES, "certificatePolicies"),
    (ANY_POLICY, "anyPolicy"),
    (POLICY_MAPPINGS, "policyMappings"),
    (POLICY_CONSTRAINTS, "policyConstraints"),
    (INHIBIT_ANY_POLICY, "inhibitAnyPolicy"),
    (
        SIGNED_CERTIFICATE_TIMESTAMP_LIST,
        "signedCertificateTimestampList",
    ),
    (AUTHORITY_INFO_ACCESS, "authorityInfoAccess"),
    (ID_AD_OCSP, "id-ad-ocsp"),
    (ID_AD_CA_ISSUERS, "id-ad-caIssuers"),
    (OCSP_BASIC, "id-pkix-ocsp-basic"),
    (OCSP_NONCE, "id-pkix-ocsp-nonce"),
    (CRL_DISTRIBUTION_POINTS, "cRLDistributionPoints"),
    (CRL_NUMBER, "cRLNumber"),
    (CRL_REASON, "crlReason"),
    (DELTA_CRL_INDICATOR, "deltaCRLIndicator"),
    (ISSUING_DISTRIBUTION_POINT, "issuingDistributionPoint"),
    (CERTIFICATE_ISSUER, "certificateIssuer"),
    (FRESHEST_CRL, "freshestCRL"),
    (KEY_USAGE, "keyUsage"),
    (EXTENDED_KEY_USAGE, "extKeyUsage"),
    (SUBJECT_KEY_IDENTIFIER, "subjectKeyIdentifier"),
    (AUTHORITY_KEY_IDENTIFIER, "authorityKeyIdentifier"),
    (ML_DSA_44_LEGACY, "dilithium2-legacy"),
    (ML_DSA_65_LEGACY, "dilithium3-legacy"),
    (ML_DSA_87_LEGACY, "dilithium5-legacy"),
];

/// Legacy Dilithium2 OID (`1.3.6.1.4.1.2.267.7.4.4`).
pub const ML_DSA_44_LEGACY: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b, 0x07, 0x04, 0x04,
];

/// Legacy Dilithium3 OID (`1.3.6.1.4.1.2.267.7.6.5`).
pub const ML_DSA_65_LEGACY: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b, 0x07, 0x06, 0x05,
];

/// Legacy Dilithium5 OID (`1.3.6.1.4.1.2.267.7.8.7`).
pub const ML_DSA_87_LEGACY: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x02, 0x82, 0x0b, 0x07, 0x08, 0x07,
];

/// Returns a human-readable name for a known OID.
#[inline]
#[must_use]
pub fn known_name(oid: &[u8]) -> Option<&'static str> {
    KNOWN
        .iter()
        .find_map(|(value, name)| (oid == *value).then_some(*name))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::float_arithmetic,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]

    use super::{
        COMMON_NAME, EC_PUBLIC_KEY, ECDSA_WITH_SHA1, ECDSA_WITH_SHA512, ED25519,
        HASH_ML_DSA_44_WITH_SHA512, HASH_ML_DSA_65_WITH_SHA512, HASH_ML_DSA_87_WITH_SHA512,
        HASH_SLH_DSA_SHA2_128S, HASH_SLH_DSA_SHAKE_256F, MD5_WITH_RSA, ML_DSA_44, ML_DSA_44_LEGACY,
        P256, RSA_ENCRYPTION, SHA1_WITH_RSA, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_256F,
        SUBJECT_ALT_NAME, known_name,
    };

    #[test]
    fn recognizes_known_oids() {
        assert_eq!(known_name(RSA_ENCRYPTION), Some("rsaEncryption"));
        assert_eq!(known_name(EC_PUBLIC_KEY), Some("id-ecPublicKey"));
        assert_eq!(known_name(ED25519), Some("Ed25519"));
        assert_eq!(known_name(ML_DSA_44), Some("ML-DSA-44"));
        assert_eq!(
            known_name(HASH_ML_DSA_44_WITH_SHA512),
            Some("HASH-ML-DSA-44-WITH-SHA512")
        );
        assert_eq!(
            known_name(HASH_ML_DSA_65_WITH_SHA512),
            Some("HASH-ML-DSA-65-WITH-SHA512")
        );
        assert_eq!(
            known_name(HASH_ML_DSA_87_WITH_SHA512),
            Some("HASH-ML-DSA-87-WITH-SHA512")
        );
        assert_eq!(
            known_name(HASH_SLH_DSA_SHA2_128S),
            Some("SLH-DSA-SHA2-128s-WITH-SHA256")
        );
        assert_eq!(
            known_name(HASH_SLH_DSA_SHAKE_256F),
            Some("SLH-DSA-SHAKE-256f-WITH-SHAKE256")
        );
        assert_eq!(known_name(SLH_DSA_SHA2_128S), Some("SLH-DSA-SHA2-128s"));
        assert_eq!(known_name(SLH_DSA_SHA2_256F), Some("SLH-DSA-SHA2-256f"));
        assert_eq!(known_name(P256), Some("secp256r1"));
        assert_eq!(known_name(COMMON_NAME), Some("commonName"));
        assert_eq!(known_name(SUBJECT_ALT_NAME), Some("subjectAltName"));
        assert_eq!(known_name(ML_DSA_44_LEGACY), Some("dilithium2-legacy"));
        assert_eq!(known_name(MD5_WITH_RSA), Some("md5WithRSAEncryption"));
        assert_eq!(known_name(SHA1_WITH_RSA), Some("sha1WithRSAEncryption"));
        assert_eq!(known_name(ECDSA_WITH_SHA1), Some("ecdsa-with-SHA1"));
        assert_eq!(known_name(ECDSA_WITH_SHA512), Some("ecdsa-with-SHA512"));
    }

    #[test]
    fn rejects_unknown_oids() {
        assert_eq!(known_name(&[]), None);
        assert_eq!(known_name(&[0x2a, 0x03]), None);
    }

    #[test]
    fn oid_encodings_are_distinct() {
        assert_ne!(ML_DSA_44, ML_DSA_44_LEGACY);
        assert_ne!(RSA_ENCRYPTION, EC_PUBLIC_KEY);
    }
}
