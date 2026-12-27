# Cryptography and TLS

Cryptography bugs are usually not broken mathematics. They are configuration and usage mistakes: certificate checks switched off to make a test pass, a fixed initialization vector, a fast hash used for passwords, or a predictable random generator used for a reset token. The code works, so nobody notices, and the weakness only shows when someone attacks it. This document covers transport security (TLS), algorithm choices, initialization vectors and nonces, password hashing, and randomness.

## What it is

- Disabled certificate or host name verification: the connection is encrypted, but the client accepts any peer, so an attacker on the network path can read and change the traffic.
- Broken or weak algorithms and modes: DES, 3DES, RC2, RC4, ECB mode, MD5 and SHA-1 where collisions or speed matter.
- Reused or fixed initialization vectors and nonces: constant values in CBC, CTR, CFB, OFB, or AES-GCM destroy confidentiality and, for some modes, integrity.
- Unsuitable password storage: fast, unsalted hashes that can be tested billions of times per second.
- Predictable randomness: general-purpose random number generators used for tokens, reset codes, session identifiers, and keys.
- Missing encryption at rest: storage that is explicitly configured without encryption.

## Root causes

- Turning verification off to get past a self-signed or internal certificate and never turning it back on.
- Copying examples that use the shortest API (`Cipher.getInstance("AES")` defaults to ECB, `md5($password)`) without reading what it does.
- Confusing encoding, hashing, and encryption: base64 is not encryption, and a fast hash is not a password hash.
- Treating the initialization vector as a secret key or as a constant, instead of a unique per-message value.
- Deriving keys, IVs, or tokens from low-entropy or predictable inputs, such as a timestamp, the key itself, or a user-chosen value.
- Using the language's convenient random function (`random`, `Math.random`, `rand`, `uniqid`, `System.Random`) for security values.
- Rolling custom schemes: home-made encryption, signatures, and token formats.
- Legacy compatibility: old ciphers and protocol versions kept enabled for clients that no longer exist.
- Key management failures: keys stored with the data they protect, committed to source control, or shared across environments.

## How to find it by reading code

### Language-agnostic approach

1. Search for TLS configuration in every client and server: verification flags, trust managers, host name verifiers, minimum protocol versions, and certificate callbacks. A verification setting that is false or a callback that always returns true is a finding.
2. Search for cipher and hash selection: algorithm names in strings, constants, and factory calls. Mark DES, 3DES, RC2, RC4, ECB, MD5, and SHA-1, then ask what the value protects. A file checksum is not a security use; a password, token, or signature is.
3. For symmetric encryption, find where the IV or nonce comes from. It must be generated freshly for every message from a secure random source and stored with the ciphertext. Constants, key prefixes, counters that restart, and values reused across messages are findings.
4. For passwords, find the hashing function. It should be a purpose-built slow function with a per-password salt (Argon2id, bcrypt, scrypt, or PBKDF2 with a high work factor), applied through the platform's password API where one exists.
5. For tokens, codes, and identifiers that must not be guessed, find the generator. It must be a cryptographically secure source.
6. Check key handling: where keys come from, how long they live, who can read them, and whether the same key is used for encryption and signing or across environments.
7. Check encryption at rest settings in infrastructure code for resources that hold user data.
8. Look for homemade cryptography and read it with extra suspicion.

### Per-language pointers

- Go: `tls.Config` with `InsecureSkipVerify`, `cipher.NewCBCEncrypter`, `NewCTR`, and AEAD `Seal` with constant IVs or nonces, `math/rand` for tokens (no rule in this repository), `crypto/md5` and `crypto/sha1` on credentials.
- Python: `verify=False`, `ssl._create_unverified_context`, `check_hostname = False`, `CERT_NONE`, and `random` for tokens.
- JavaScript and TypeScript: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED`, and `Math.random` for tokens; check `crypto.createCipher` (deprecated) and ECB usage by hand.
- Java and Kotlin: trust-all `X509TrustManager`, `HostnameVerifier` returning true, `Cipher.getInstance("AES")`, DES, RC4, ECB, `MessageDigest` with MD5 or SHA-1 in password or token code. Kotlin rules are experimental.
- PHP: `CURLOPT_SSL_VERIFYPEER` and `VERIFYHOST` off, Guzzle `'verify' => false`, `md5` and `sha1` on passwords, and `rand`, `mt_rand`, `uniqid` for tokens.
- C#: `ServerCertificateCustomValidationCallback`, `ServicePointManager` callbacks, `MD5.Create`, `DES.Create`, `CipherMode.ECB`, and `new Random()` for tokens.
- Terraform: `encrypted = false`, `storage_encrypted = false`, and disabled in-transit or at-rest encryption flags.

## Common false positives

- MD5 or SHA-1 used for checksums, cache keys, ETags, and deduplication where no attacker benefits from a collision. Confirm that nothing relies on the value for authentication or integrity.
- `Math.random`, `random`, or `rand` used for jitter, shuffling for display, test data, and animation.
- A random generator that is actually secure under a different name (`random.SystemRandom`, `RandomNumberGenerator`, `crypto.randomBytes`).
- Verification disabled only in test code, local development scripts, or a clearly isolated tool that never talks to production.
- An "ECB" label in a name that does not mean block-cipher ECB (RSA transformation strings such as `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`).
- A callback that looks permissive but checks the certificate hash or chain against a pinned value.
- An IV read from the front of the ciphertext in the decryption path (that is the correct layout, not a fixed IV).

## Remediation patterns

- Keep verification on. To trust a private certificate authority, add that authority to the trust store used by the client, set the expected server name, and never replace the check with "accept all".
- Set a modern minimum protocol version and let the platform choose cipher suites.
- Use authenticated encryption (AES-GCM or ChaCha20-Poly1305) from a well-reviewed library, generate a fresh random nonce for every message, store it with the ciphertext, and never reuse a nonce with the same key.

```go
// vulnerable
iv := []byte("0123456789abcdef")
// fixed
iv := make([]byte, aes.BlockSize)
if _, err := io.ReadFull(rand.Reader, iv); err != nil {
	return err
}
```

- Store passwords with the platform's password hashing API (Argon2id, bcrypt, scrypt, or PBKDF2) using the work factor recommended by the current OWASP Password Storage Cheat Sheet, with a unique salt per password and a way to upgrade parameters later.
- Generate tokens, reset codes, session identifiers, and keys with the operating system's secure random source through the language's secrets or crypto API, with enough length that guessing is infeasible, and make them single-use and expiring.
- Use a standard keyed construction (HMAC with SHA-256 or stronger) for message authentication, and compare values in constant time.
- Keep keys out of source control, separate from the data they protect, scoped per environment, and rotated. Prefer a key management service.
- Turn on encryption at rest in infrastructure code for every storage service that holds user data, and encrypt in transit between services.
- Do not invent cryptographic schemes; use the highest-level API that does the job.

## Related rules

| Rule | Language | What it finds |
|---|---|---|
| [go-tls-verification-disabled](../../rules/go/go-tls-verification-disabled.yaml) | Go | `InsecureSkipVerify` set to true |
| [python-tls-verification-disabled](../../rules/python/python-tls-verification-disabled.yaml) | Python | `verify=False` and unverified contexts |
| [js-tls-verification-disabled](../../rules/javascript/js-tls-verification-disabled.yaml) | JavaScript and TypeScript | `rejectUnauthorized: false` and similar overrides |
| [java-tls-verification-disabled](../../rules/java/java-tls-verification-disabled.yaml) | Java | Trust-all managers and verifiers |
| [kotlin-tls-verification-disabled](../../rules/kotlin/kotlin-tls-verification-disabled.yaml) | Kotlin (experimental) | Trust-all managers and verifiers |
| [php-tls-verification-disabled](../../rules/php/php-tls-verification-disabled.yaml) | PHP | TLS verification switched off |
| [csharp-tls-verification-disabled](../../rules/csharp/csharp-tls-verification-disabled.yaml) | C# | Validation callbacks that accept everything |
| [go-crypto-static-iv-nonce](../../rules/go/go-crypto-static-iv-nonce.yaml) | Go | Constant IVs and nonces |
| [java-crypto-weak-cipher-or-hash](../../rules/java/java-crypto-weak-cipher-or-hash.yaml) | Java | Weak ciphers, ECB, and fast hashes |
| [kotlin-crypto-weak-cipher-or-hash](../../rules/kotlin/kotlin-crypto-weak-cipher-or-hash.yaml) | Kotlin (experimental) | Weak ciphers, ECB, and fast hashes |
| [csharp-crypto-weak-algorithm-md5-sha1-des](../../rules/csharp/csharp-crypto-weak-algorithm-md5-sha1-des.yaml) | C# | Weak ciphers, ECB, and fast hashes |
| [php-crypto-weak-hash-password-md5-sha1](../../rules/php/php-crypto-weak-hash-password-md5-sha1.yaml) | PHP | MD5 and SHA-1 on credentials |
| [python-crypto-insecure-random-token](../../rules/python/python-crypto-insecure-random-token.yaml) | Python | `random` used for tokens and codes |
| [js-crypto-math-random-token](../../rules/javascript/js-crypto-math-random-token.yaml) | JavaScript and TypeScript | `Math.random` used for tokens and codes |
| [php-crypto-insecure-random-token](../../rules/php/php-crypto-insecure-random-token.yaml) | PHP | Predictable generators for tokens |
| [csharp-crypto-insecure-random-token](../../rules/csharp/csharp-crypto-insecure-random-token.yaml) | C# | `System.Random` used for tokens |
| [terraform-aws-storage-encryption-disabled](../../rules/terraform/terraform-aws-storage-encryption-disabled.yaml) | Terraform | Encryption explicitly switched off |

The Kotlin rules are experimental: Semgrep's Kotlin support is limited, so they match code text, and a missing finding says little.

## See also

- Checklists: [Go](../../checklists/go.md), [Python](../../checklists/python.md), [JavaScript and TypeScript](../../checklists/javascript.md), [Java and Kotlin](../../checklists/java.md), [PHP](../../checklists/php.md), [C#](../../checklists/csharp.md), [Terraform](../../checklists/terraform.md)
- [Secrets and logging](secrets-and-logging.md) for how keys and tokens are stored and exposed
- [Authentication and authorization](authn-authz.md) for token validation
- [Triaging scanner output](../triage-false-positives.md)
- [Review methodology](../methodology.md)
