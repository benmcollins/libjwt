/* Copyright (C) 2015-2026 maClara, LLC <info@maclara-llc.com>
   This file is part of the JWT C Library

   SPDX-License-Identifier:  MPL-2.0
   This Source Code Form is subject to the terms of the Mozilla Public
   License, v. 2.0. If a copy of the MPL was not distributed with this
   file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/**
 * @file jwt.h
 * @brief The C JSON Web Token Library +JWK + JWKS
 *
 * @include{doc} mainpage.dox
 * @include{doc} examples.dox
 * @include{doc} profiles.dox
 */

#ifndef JWT_H
#define JWT_H

#include <jwt_export.h>
#include <stdio.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @ingroup jwt_claims_helpers_grp
 * @brief Integer type used for numeric claim and header values
 *
 * Defined as ``long long`` when supported, otherwise ``long``; this is the
 * type of the integer member of @ref jwt_value_t.
 *
 * @since 3.2.2
 */
#if JWT_USES_LONG_LONG
typedef long long jwt_long_t;
#else
typedef long jwt_long_t;
#endif /* JWT_USES_LONG_LONG */

/** @ingroup jwt_object_grp
 * @brief Opaque JWT object
 *
 * Used in callbacks when generating or verifying a JWT
 * @since 3.0.0
 */
typedef struct jwt jwt_t;

/** @ingroup jwks_core_grp
 * @brief Opaque JWKS object
 *
 * Used for working with JSON Web Keys and JWK Sets (JWKS).
 *
 * @remark All JWK operations require that you import your JWK into a jwk_set_t
 * first. Internal, LibJWT creates a jwk_set_t even for single keys. This makes
 * code pretty much the same whether working with one JWK or a set of them.
 * @since 3.0.0
 */
typedef struct jwk_set jwk_set_t;

/** @ingroup jwt_alg_grp
 * @brief JWT algorithm types
 *
 * These are the supported algorithm types for LibJWT.
 *
 * @rfc{7518,3.1}
 * @since 3.0.0
 */
typedef enum {
	JWT_ALG_NONE = 0,	/**< No signature */
	JWT_ALG_HS256,		/**< HMAC using SHA-256 */
	JWT_ALG_HS384,		/**< HMAC using SHA-384 */
	JWT_ALG_HS512,		/**< HMAC using SHA-512 */
	JWT_ALG_RS256,		/**< RSASSA-PKCS1-v1_5 using SHA-256 */
	JWT_ALG_RS384,		/**< RSASSA-PKCS1-v1_5 using SHA-384 */
	JWT_ALG_RS512,		/**< RSASSA-PKCS1-v1_5 using SHA-512 */
	JWT_ALG_ES256,		/**< ECDSA using P-256 and SHA-256 */
	JWT_ALG_ES384,		/**< ECDSA using P-384 and SHA-384 */
	JWT_ALG_ES512,		/**< ECDSA using P-521 and SHA-512 */
	JWT_ALG_PS256,		/**< RSASSA-PSS using SHA-256 and MGF1 with SHA-256 */
	JWT_ALG_PS384,		/**< RSASSA-PSS using SHA-384 and MGF1 with SHA-384 */
	JWT_ALG_PS512,		/**< RSASSA-PSS using SHA-512 and MGF1 with SHA-512 */
	JWT_ALG_ES256K,		/**< ECDSA using secp256k1 and SHA-256 */
	JWT_ALG_EDDSA,		/**< EdDSA using Ed25519 or Ed448 */
	JWT_ALG_ML_DSA_44,	/**< ML-DSA-44 (FIPS 204, RFC 9964) (experimental) @since 3.5.0 */
	JWT_ALG_ML_DSA_65,	/**< ML-DSA-65 (FIPS 204, RFC 9964) (experimental) @since 3.5.0 */
	JWT_ALG_ML_DSA_87,	/**< ML-DSA-87 (FIPS 204, RFC 9964) (experimental) @since 3.5.0 */
	JWT_ALG_INVAL,		/**< An invalid algorithm from the caller or the token */
} jwt_alg_t;

/** @ingroup jwt_alg_grp
 * @brief Hash algorithm for a JWK Thumbprint and related digests
 *
 * Selects the digest used by jwks_item_thumbprint() /
 * jwks_item_thumbprint_uri(), the embedded-JWK pin
 * (jwt_checker_enable_embedded_jwk()), and jwt_token_hash(). SHA-256 is the
 * value 0, so it is the default for a zero-initialized argument and is what
 * virtually all deployments use.
 *
 * @since 3.6.0
 */
typedef enum {
	JWK_THUMBPRINT_SHA256 = 0,	/**< SHA-256 (default) */
	JWK_THUMBPRINT_SHA384,		/**< SHA-384 */
	JWK_THUMBPRINT_SHA512,		/**< SHA-512 */
} jwk_thumbprint_alg_t;

/** @ingroup jwt_alg_grp
 * @brief JWE key management algorithm types
 *
 * These are the supported JWE ``"alg"`` (key management) algorithm types for
 * LibJWT. They determine how the Content Encryption Key (CEK) is produced for
 * or recovered from a recipient. They are intentionally a separate type from
 * @ref jwt_alg_t (which is JWS/signing only); the ``"alg"`` values used in JWE
 * and JWS are not the same.
 *
 * @rfc{7518,4.1}
 * @since 3.4.0
 */
typedef enum {
	JWE_ALG_NONE = 0,	/**< No/unset key management algorithm */
	JWE_ALG_DIR,		/**< Direct use of a shared symmetric key as the CEK */
	JWE_ALG_A128KW,		/**< AES Key Wrap with 128-bit key */
	JWE_ALG_A192KW,		/**< AES Key Wrap with 192-bit key */
	JWE_ALG_A256KW,		/**< AES Key Wrap with 256-bit key */
	JWE_ALG_RSA_OAEP,	/**< RSAES-OAEP using default (SHA-1) parameters */
	JWE_ALG_RSA_OAEP_256,	/**< RSAES-OAEP using SHA-256 and MGF1 with SHA-256 */
	JWE_ALG_ECDH_ES,	/**< ECDH-ES using Concat KDF (Direct Key Agreement).
				 *   The agreed key is the CEK, derived at the
				 *   length the "enc" requires, so every
				 *   @ref jwe_enc_t works, including the 48- and
				 *   64-octet CEKs of A192CBC-HS384 and
				 *   A256CBC-HS512 (before 3.8.0 these were
				 *   rejected). */
	JWE_ALG_ECDH_ES_A128KW,	/**< ECDH-ES using Concat KDF and CEK wrapped with A128KW */
	JWE_ALG_ECDH_ES_A192KW,	/**< ECDH-ES using Concat KDF and CEK wrapped with A192KW */
	JWE_ALG_ECDH_ES_A256KW,	/**< ECDH-ES using Concat KDF and CEK wrapped with A256KW */
	JWE_ALG_A128GCMKW,	/**< Key wrapping with AES GCM using a 128-bit key @since 3.6.0 */
	JWE_ALG_A192GCMKW,	/**< Key wrapping with AES GCM using a 192-bit key @since 3.6.0 */
	JWE_ALG_A256GCMKW,	/**< Key wrapping with AES GCM using a 256-bit key @since 3.6.0 */
	JWE_ALG_PBES2_HS256_A128KW,	/**< PBES2 with HMAC SHA-256 and A128KW wrapping @since 3.6.0 */
	JWE_ALG_PBES2_HS384_A192KW,	/**< PBES2 with HMAC SHA-384 and A192KW wrapping @since 3.6.0 */
	JWE_ALG_PBES2_HS512_A256KW,	/**< PBES2 with HMAC SHA-512 and A256KW wrapping @since 3.6.0 */
	JWE_ALG_INVAL,		/**< An invalid algorithm from the caller or the token */
} jwe_key_alg_t;

/** @ingroup jwt_alg_grp
 * @brief JWE content encryption algorithm types
 *
 * These are the supported JWE ``"enc"`` (content encryption) algorithm types
 * for LibJWT. They determine the authenticated encryption applied to the
 * plaintext using the CEK.
 *
 * @rfc{7518,5.1}
 * @since 3.4.0
 */
typedef enum {
	JWE_ENC_NONE = 0,	/**< No/unset content encryption algorithm */
	JWE_ENC_A128GCM,	/**< AES GCM using 128-bit key */
	JWE_ENC_A192GCM,	/**< AES GCM using 192-bit key */
	JWE_ENC_A256GCM,	/**< AES GCM using 256-bit key */
	JWE_ENC_A128CBC_HS256,	/**< AES 128 CBC + HMAC SHA-256 (truncated) */
	JWE_ENC_A192CBC_HS384,	/**< AES 192 CBC + HMAC SHA-384 (truncated) */
	JWE_ENC_A256CBC_HS512,	/**< AES 256 CBC + HMAC SHA-512 (truncated) */
	JWE_ENC_INVAL,		/**< An invalid algorithm from the caller or the token */
} jwe_enc_t;

/** @ingroup jwt_alg_grp
 * @brief JWE serialization formats
 *
 * RFC 7516 defines two serializations. The Compact Serialization is the
 * five-part ``header.encrypted_key.iv.ciphertext.tag`` string and supports a
 * single recipient. The JSON Serialization is a JSON object; its Flattened
 * form is the single-recipient special case, and its General form carries a
 * ``recipients`` array for one or more recipients.
 *
 * @rfc{7516,7}
 * @since 3.4.0
 */
typedef enum {
	JWE_FORMAT_COMPACT = 0,	/**< @rfc{7516,7.1} Compact Serialization (default) */
	JWE_FORMAT_JSON_FLAT,	/**< @rfc{7516,7.2.2} Flattened JSON Serialization */
	JWE_FORMAT_JSON_GENERAL,/**< @rfc{7516,7.2.1} General JSON Serialization */
} jwe_serialization_t;

/** @ingroup jwt_crypto_grp
 * @brief  Different providers for crypto operations
 *
 * Used to set or test the underlying cryptographic library provider.
 *
 * @remark These being present are not a guarantee that the JWT library
 *  has been compiled to support it. Also, certain functions of the
 *  library may not be supported by each. For example, not all of them
 *  support JWKS operations.
 * @since 3.0.0
 **/
typedef enum {
	JWT_CRYPTO_OPS_NONE = 0,	/**< Used for error handling */
	JWT_CRYPTO_OPS_OPENSSL,		/**< OpenSSL Library */
	JWT_CRYPTO_OPS_GNUTLS,		/**< GnuTLS Library */
	JWT_CRYPTO_OPS_MBEDTLS,		/**< MBedTLS embedded library */
	JWT_CRYPTO_OPS_ANY,		/**< Used internally for hmac keys */
} jwt_crypto_provider_t;

/** @ingroup jwks_item_grp
 * @brief JWK Key Types
 *
 * Corresponds to the ``"kty"`` attribute of the JWK.
 *
 * @rfc{7517,4.1}
 * @rfc{7518,6.1}
 * @since 3.0.0
 */
typedef enum {
	JWK_KEY_TYPE_NONE = 0,		/**< The ``kty`` was not recognised (such a key is in error) */
	JWK_KEY_TYPE_EC,		/**< Elliptic Curve keys */
	JWK_KEY_TYPE_RSA,		/**< RSA keys (RSA and RSA-PSS) */
	JWK_KEY_TYPE_OKP,		/**< Octet Key Pair (e.g. EdDSA) */
	JWK_KEY_TYPE_OCT,		/**< Octet sequence (e.g. HS256) */
	JWK_KEY_TYPE_AKP,		/**< Algorithm Key Pair (e.g. ML-DSA) @rfc{9964,3} @since 3.5.0 */
} jwk_key_type_t;

/** @ingroup jwks_item_grp
 * @brief Usage types for JWK public keys
 *
 * Corresponds to the ``"use"`` attribute in a JWK the represents a public key.
 *
 * @rfc{7517,4.2}
 * @since 3.0.0
 **/
typedef enum {
	JWK_PUB_KEY_USE_NONE = 0,	/**< No usable attribute was set */
	JWK_PUB_KEY_USE_SIG,		/**< Signature key (JWS) */
	JWK_PUB_KEY_USE_ENC,		/**< Encryption key (JWE) */
} jwk_pub_key_use_t;

/** @ingroup jwks_item_grp
 * @brief Allowed key operations for JWK private keys
 *
 * Corresponds to the ``"key_ops"`` attribute in a JWK that represents a private
 * key. These can be bitwise compares to the key_ops attribute of a jwk_item_t.
 * These flags are used internally to decide if a JWK can be used
 * for certain operations.
 *
 * @code
 * if (jwk_item_t.key_ops & (JWK_KEY_OP_SIGN | JWK_KEY_OP_ENCRYPT)) {
 *     ...
 * }
 * @endcode
 *
 * @rfc{7517,4.3}
 * @since 3.0.0
 **/
typedef enum {
	JWK_KEY_OP_NONE		= 0x0000,	/**< No key_op set */
	JWK_KEY_OP_SIGN		= 0x0001,	/**< Signing */
	JWK_KEY_OP_VERIFY	= 0x0002,	/**< Signature verification */
	JWK_KEY_OP_ENCRYPT	= 0x0004,	/**< Used for encryption */
	JWK_KEY_OP_DECRYPT	= 0x0008,	/**< Used for decrypting */
	JWK_KEY_OP_WRAP		= 0x0010,	/**< For wrapping other keys */
	JWK_KEY_OP_UNWRAP	= 0x0020,	/**< For unwrappng other keys */
	JWK_KEY_OP_DERIVE_KEY	= 0x0040,	/**< Key derivation */
	JWK_KEY_OP_DERIVE_BITS	= 0x0080,	/**< Bits derivation */
	JWK_KEY_OP_INVALID	= 0xffff,	/**< Invalid key_ops in JWK */
} jwk_key_op_t;

/** @ingroup jwt_claims_helpers_grp
 * @brief Value types for claims and headers
 * @since 3.0.0
 */
typedef enum {
	JWT_VALUE_NONE = 0,	/**< No type (do not use this)		*/
	JWT_VALUE_INT,		/**< Integer				*/
	JWT_VALUE_STR,		/**< String				*/
	JWT_VALUE_BOOL,		/**< Boolean				*/
	JWT_VALUE_JSON,		/**< JSON String (``{..}`` or ``[..]``)	*/
	JWT_VALUE_INVALID,	/**< Invalid (used internally)		*/
} jwt_value_type_t;

/** @ingroup jwt_claims_helpers_grp
 * @brief Error values for header and claim requests
 * @since 3.0.0
 */
typedef enum {
	JWT_VALUE_ERR_NONE = 0,	/**< No error, success			*/
	JWT_VALUE_ERR_EXIST,	/**< Item exists (when setting)		*/
	JWT_VALUE_ERR_NOEXIST,	/**< Item doesn't exist (when getting)	*/
	JWT_VALUE_ERR_TYPE,	/**< Item is not of the type requested	*/
	JWT_VALUE_ERR_INVALID,	/**< Invalid request (general error)	*/
	JWT_VALUE_ERR_NOMEM,	/**< Memory allocation error		*/
} jwt_value_error_t;

/** @ingroup jwt_claims_helpers_grp
 * @brief Data type for get and set actions for JWT headers and claims
 *
 * This is used for both set and get requests. Specific rules for each type is
 * described in more detail for the set and get requests.
 *
 * @note There are helper macros to simplify setting this structure properly and
 *  reducing common mistakes. See the jwt_set_{SET,GET}_{INT,STR,BOOL,JSON}
 *  definitions.
 * @since 3.0.0
 */
typedef struct {
	jwt_value_type_t type;
	const char *name;
	union {
		jwt_long_t int_val;
		const char *str_val;
		int bool_val;
		char *json_val;
	};
	int replace;
	int pretty;
	jwt_value_error_t error;
} jwt_value_t;

/** @ingroup jwks_item_grp
 * @brief Object representation of a JWK
 *
 * This object is produced by importing a JWK or JWKS into a  @ref jwk_set_t
 * object. It represents single key and is used when generating or verifying
 * JWT.
 *
 * A JWK that fails to load is still added to its keyring, marked in error
 * (see jwks_item_error()). LibJWT never signs, verifies, encrypts or decrypts
 * with a key in error: giving one to a builder or checker fails, and a keyring
 * (jwt_checker_setkeyring()) skips it as if it were absent.
 *
 * @note Before 3.6.3 a key in error could still be used
 * (GHSA-4jp4-6w6j-ff4q).
 * @since 3.0.0
 */
typedef struct jwk_item jwk_item_t;

/** @ingroup jwt_memory_grp
 * @brief Prototype for malloc(3)
 * @since 3.0.0
 */
typedef void *(*jwt_malloc_t)(size_t);

/** @ingroup jwt_memory_grp
 * @brief Prototype for free(3)
 * @since 3.0.0
 */
typedef void (*jwt_free_t)(void *);

/** @ingroup jwt_alg_grp
 * Get the jwt_alg_t set for this JWT object.
 *
 * Returns the jwt_alg_t type for this JWT object. On the token that
 * jwt_checker_verified_jwt() returns, this is the algorithm its signature
 * verified with, or ::JWT_ALG_INVAL for a General JWS JSON Serialization
 * (see there).
 *
 * @param jwt Pointer to a JWT object.
 * @returns Returns a jwt_alg_t type for this object.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_alg_t jwt_get_alg(const jwt_t *jwt);

/** @ingroup jwt_object_grp
 * @brief Structure used to pass state with a user callback
 * @since 3.0.0
 */
typedef struct {
	const jwk_item_t *key;	/**< A JWK to use for key	*/
	jwt_alg_t alg;		/**< For algorithm matching	*/
	void *ctx;		/**< User controlled context	*/
} jwt_config_t;

/** @ingroup jwt_object_grp
 * @brief General callback for generation and verification of JWT
 * @since 3.0.0
 */
typedef int (*jwt_callback_t)(jwt_t *, jwt_config_t *);

/** @ingroup jwt_object_grp
 * @brief Callback to generate a ``jti`` (JWT ID) when building a token
 *
 * @rfc_t{7519,4.1.7} The returned string is set as the ``"jti"`` claim and
 * then freed by LibJWT, so it must be allocated with whatever allocator
 * LibJWT is currently using: plain malloc() if jwt_set_alloc() was never
 * called, otherwise the allocator passed to jwt_set_alloc(). Returning NULL
 * aborts token generation. The application is responsible for ensuring the
 * id is unique.
 * @since 3.4.0
 */
typedef char *(*jwt_jti_gen_cb_t)(const jwt_t *, jwt_config_t *);

/** @ingroup jwt_object_grp
 * @brief Callback to verify a ``jti`` (JWT ID) when checking a token
 *
 * @rfc_t{7519,4.1.7} Receives the ``"jti"`` claim from the token. Return 0 to
 * accept the token or non-zero to reject it (e.g. an unknown or
 * already-consumed id). This is where an application implements replay
 * protection against its own id pool.
 * @since 3.4.0
 */
typedef int (*jwt_jti_check_cb_t)(const jwt_t *, jwt_config_t *, const char *);

/** @ingroup jwt_claims_helpers_grp
 * @brief WFC defined claims
 * @since 3.0.0
 */
typedef enum {
        JWT_CLAIM_ISS           = 0x0001, /**< @rfc_t{7519,4.1.1} ``"iss"`` */
        JWT_CLAIM_SUB           = 0x0002, /**< @rfc_t{7519,4.1.2} ``"sub"`` */
        JWT_CLAIM_AUD           = 0x0004, /**< @rfc_t{7519,4.1.3} ``"aud"`` */
        JWT_CLAIM_EXP           = 0x0008, /**< @rfc_t{7519,4.1.4} ``"exp"`` */
        JWT_CLAIM_NBF           = 0x0010, /**< @rfc_t{7519,4.1.5} ``"nbf"`` */
        JWT_CLAIM_IAT           = 0x0020, /**< @rfc_t{7519,4.1.6} ``"iat"`` */
        JWT_CLAIM_JTI           = 0x0040, /**< @rfc_t{7519,4.1.7} ``"jti"`` */
} jwt_claims_t;

/**
 * @defgroup jwt_grp JSON Web Token
 *
 * @brief Create and consume JSON Web Tokens (JWS)
 * @{
 */

/**
 * @defgroup jwt_builder_grp Builder
 *
 * @brief Create and sign JWT tokens
 *
 * Creating a JWT token involves several steps. First is creating a
 * jwt_builder_t object, which can be thought of as a JWT factory. Once
 * configured, you can use it to create tokens with pre-defined claims.
 * @{
 */

/**
 * @brief Opaque Builder Object
 * @since 3.0.0
 */
typedef struct jwt_builder jwt_builder_t;

/**
 * @brief Function to create a new builder instance
 *
 * @return Pointer to a builder object on success, NULL on failure
 * @since 3.0.0
 */
JWT_EXPORT
jwt_builder_t *jwt_builder_new(void);

/**
 * @brief Frees a previously created builder object
 *
 * @param builder Pointer to a builder object
 * @since 3.0.0
 */
JWT_EXPORT
void jwt_builder_free(jwt_builder_t *builder);

#if defined(__GNUC__) || defined(__clang__) || defined(_DOXYGEN)
/**
 * @brief Helper function to free a builder and set the pointer to NULL
 *
 * This is mainly to use with the jwt_builder_auto_t type.
 *
 * @param Pointer to a pointer for a jwt_builder_t object
 * @since 3.0.0
 */
static inline void jwt_builder_freep(jwt_builder_t **builder) {
	if (builder) {
		jwt_builder_free(*builder);
		*builder = NULL;
	}
}
/**
 * @brief A jwt_builder_t pointer that is freed automatically at scope exit
 *
 * Declares a jwt_builder_t pointer carrying the GCC/Clang ``cleanup``
 * attribute so jwt_builder_free() is invoked on it automatically when the
 * variable goes out of scope. Initialize it where you declare it.
 *
 * @since 3.0.0
 */
#define jwt_builder_auto_t jwt_builder_t \
	__attribute__((cleanup(jwt_builder_freep)))
#endif

/**
 * @brief Checks error state of builder object
 *
 * @param builder Pointer to a builder object
 * @return 0 if no errors exist, non-zero otherwise
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_builder_error(const jwt_builder_t *builder);

/**
 * @brief Get the error message contained in a builder object
 *
 * @param builder Pointer to a builder object
 * @return Pointer to a string with the error message. Can be an empty string
 *  if there is no error. Never returns NULL.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwt_builder_error_msg(const jwt_builder_t *builder);

/**
 * @brief Clear error state in a builder object
 *
 * @param builder Pointer to a builder object
 * @since 3.0.0
 */
JWT_EXPORT
void jwt_builder_error_clear(jwt_builder_t *builder);

/**
 * @brief Sets a key and algorithm for a builder
 *
 * The values here must make sense. This table shows what will or won't pass as
 * far as algorithm matching between the alg param and the alg in jwk_item_t.
 * Where ``alg-A`` means one specific algorithm (not none) and ``alg-B``
 * represents another (also not none). The ``none`` is used to represent no
 * algorithm being set. ``NULL`` represents that jwk_item_t pointer is NULL.
 *
 *   alg     | jwt_item_t | Result
 * :-------: | :--------: | :-----------------------:
 * ``alg-A`` | ``alg-A``  | \emoji :white_check_mark:
 * ``none``  | ``alg-A``  | \emoji :white_check_mark:
 * ``alg-A`` | ``none``   | \emoji :white_check_mark:
 * ``none``  | ``NULL``   | \emoji :warning:
 * ``alg-A`` | ``alg-B``  | \emoji :x:
 * ``alg-A`` | ``NULL``   | \emoji :x:
 *
 * @warning The warning represents an insecure (unsigned, ``"alg":"none"``)
 * token. Producing one is rarely useful and strongly discouraged, and a
 * jwt_checker_t rejects it by default: the verifier must opt in by listing
 * ::JWT_ALG_NONE in jwt_checker_setalgs() to accept it (@rfc{8725} §3.2).
 *
 * A key that is in error (jwks_item_error()) is refused, whatever @p alg is,
 * and the builder keeps the key it has. A builder that has none is not left to
 * produce unsigned tokens for an application that ignores the failure:
 * jwt_builder_generate() fails rather than emit one, until this function
 * succeeds (with a key that works, or with ::JWT_ALG_NONE and a NULL key to
 * ask for unsigned tokens) or a callback supplies the key.
 *
 * **The setkey() signer.** This function owns one signer of its own, apart
 * from the ones jwt_builder_add_signature() adds, whatever the order of the
 * calls. The first call with a key makes it, the first signature of the token;
 * later calls replace its key and algorithm; ::JWT_ALG_NONE with a NULL key
 * removes it. It never changes or replaces a jwt_builder_add_signature()
 * signer, which keeps its key and its per-signature headers. With such a
 * signer present, adding this one makes two signers and selects
 * ::JWT_FORMAT_JSON_GENERAL, as a second jwt_builder_add_signature() does
 * (a later jwt_builder_set_format() still applies, and then
 * jwt_builder_generate() fails for a form that cannot carry them all).
 *
 * A Compact token (::JWT_FORMAT_COMPACT) carries this signer only: if a
 * jwt_builder_add_signature() signer is set, jwt_builder_generate() fails
 * rather than emit a Compact token without it, so removing this signer never
 * leaves an unsigned Compact token in place of one. A builder callback
 * (jwt_builder_setcb()) that sets a key and algorithm signs this signer's
 * signature with them, in every format.
 *
 * @note Before 3.8.0, a call after jwt_builder_add_signature() re-keyed that
 * signer (the first one) instead of adding its own, and a callback's key was
 * used for the Compact form only.
 *
 * @param builder Pointer to a builder object
 * @param alg A valid jwt_alg_t type
 * @param key A JWK key object
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_builder_setkey(jwt_builder_t *builder, const jwt_alg_t alg,
		       const jwk_item_t *key);

/**
 * @brief JWS serialization formats
 *
 * Selects what jwt_builder_generate() emits and is auto-detected by
 * jwt_checker_verify() on input. The Compact Serialization (the default and
 * historic behavior) is a single ``header.payload.signature`` string. The
 * two JSON Serializations (@rfc{7515,7.2}) wrap one or more signatures in a
 * JSON object and are the only forms that can carry multiple signatures or a
 * per-signature unprotected header.
 *
 * @since 3.6.0
 */
typedef enum {
	JWT_FORMAT_COMPACT = 0,	/**< @rfc{7515,7.1} Compact (default)		*/
	JWT_FORMAT_JSON_FLAT,	/**< @rfc{7515,7.2.2} Flattened (single sig)	*/
	JWT_FORMAT_JSON_GENERAL,/**< @rfc{7515,7.2.1} General ("signatures":[])	*/
} jwt_serialization_t;

/**
 * @brief An additional signer on a builder
 *
 * An opaque handle returned by jwt_builder_add_signature(), used to attach a
 * per-signature protected or unprotected header. It is owned by the builder
 * and is valid until jwt_builder_free(); the caller must not free it.
 *
 * @since 3.6.0
 */
typedef struct jwt_signature jwt_signature_t;

/**
 * @brief Select the serialization a builder emits
 *
 * The default is ::JWT_FORMAT_COMPACT. Selecting a JSON form makes
 * jwt_builder_generate() emit the JWS JSON Serialization. Adding a second
 * signer, with jwt_builder_add_signature() or with jwt_builder_setkey() beside
 * one, also selects ::JWT_FORMAT_JSON_GENERAL. A format selected after that
 * stands: jwt_builder_generate() then fails rather than drop a signer from a
 * form that carries only one.
 *
 * @param builder Pointer to a builder object
 * @param format A ::jwt_serialization_t value
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_set_format(jwt_builder_t *builder, jwt_serialization_t format);

/**
 * @brief Add an additional signer to a builder
 *
 * This adds a signer of its own for a JWS JSON Serialization, beside the one
 * jwt_builder_setkey() sets, whatever the order of the calls: the
 * jwt_builder_setkey() signer's signature comes first, then these in the
 * order they were added. jwt_builder_setkey() never changes or replaces a
 * signer added here, so the returned handle keeps this key and its
 * per-signature headers (jwt_signature_add_protected_json(),
 * jwt_signature_add_header_json()) for every token, and a builder callback's
 * key and algorithm (jwt_builder_setcb()) apply to the jwt_builder_setkey()
 * signer only. The second signer, of either kind, automatically selects
 * ::JWT_FORMAT_JSON_GENERAL. Each signature signs over its own protected
 * header and the shared payload, so signers may use different algorithms
 * (e.g. RS256 and ES256). ``alg`` must not be ::JWT_ALG_NONE.
 *
 * A Compact token carries only the jwt_builder_setkey() signer. If the only
 * signer was added with this function, select ::JWT_FORMAT_JSON_FLAT or
 * ::JWT_FORMAT_JSON_GENERAL: in ::JWT_FORMAT_COMPACT, jwt_builder_generate()
 * fails rather than emit a token without it (also after
 * jwt_builder_setkey(::JWT_ALG_NONE, NULL), which removes only the
 * jwt_builder_setkey() signer).
 *
 * A key that is in error (jwks_item_error()) is refused, and no signer is
 * added. As with jwt_builder_setkey(), the builder then emits no unsigned
 * token in its place.
 *
 * @param builder Pointer to a builder object
 * @param alg A valid ::jwt_alg_t type (not ::JWT_ALG_NONE)
 * @param key A JWK private key matching @p alg (one in error is refused)
 * @return A borrowed ::jwt_signature_t handle (owned by the builder), or NULL
 *  on error with the error set in the builder
 * @since 3.6.0
 */
JWT_EXPORT
jwt_signature_t *jwt_builder_add_signature(jwt_builder_t *builder, jwt_alg_t alg,
					   const jwk_item_t *key);

/**
 * @brief Add a member to a signature's protected header
 *
 * The value is parsed as JSON. The member is integrity-protected (it is part
 * of the bytes this signature signs over) and is the right place for a
 * per-signer ``kid``. Library-managed names and duplicates are rejected: the
 * library sets ``alg`` from the signer, and ``b64`` from jwt_builder_setb64()
 * for every signature alike, since it describes the shared payload
 * (@rfc{7797,3}).
 *
 * A ``crit`` (@rfc{7515,4.1.11}) set here lists this signature's own critical
 * parameters. Like the builder's ``crit``, it must be a non-empty array of
 * distinct names that RFC 7515 and JWA do not define, each present in this
 * signature's protected header, which includes the builder's header (a member
 * set with jwt_signature_add_header_json() does not count).
 * jwt_builder_generate() lists the builder's critical names (its ``crit``
 * header, jwt_builder_setcrit(), and ``b64`` for an unencoded payload) first
 * and this signature's others after them, and fails rather than emit an
 * invalid ``crit``.
 *
 * @param signature A handle from jwt_builder_add_signature()
 * @param key The header parameter name
 * @param value_json The value as a JSON string
 * @return 0 on success, non-zero otherwise
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_signature_add_protected_json(jwt_signature_t *signature,
				     const char *key, const char *value_json);

/**
 * @brief Add a member to a signature's unprotected header
 *
 * The value is parsed as JSON. The member is NOT integrity-protected and is
 * only emitted in the JSON serializations (@rfc{7515,7.2.1}). It must be
 * disjoint from this signature's protected header, in which a parameter whose
 * value is JSON null counts (with either JSON backend; before 3.8.0, json-c
 * let such a name through to both headers). ``crit`` and ``b64`` must
 * be integrity protected (@rfc{7515,4.1.11}, @rfc{7797,3}) and are rejected
 * here, as are ``alg`` and duplicates; jwt_checker_verify() rejects a token
 * that carries either one unprotected.
 *
 * @param signature A handle from jwt_builder_add_signature()
 * @param key The header parameter name
 * @param value_json The value as a JSON string
 * @return 0 on success, non-zero otherwise
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_signature_add_header_json(jwt_signature_t *signature,
				  const char *key, const char *value_json);

/**
 * @brief Sign an opaque (non-claims) payload
 *
 * Sets a raw payload to be signed verbatim instead of JSON claims, for a
 * generic JWS (RFC 7515) — for example RFC 7797 unencoded payloads or a
 * detached signature over an arbitrary document (JAdES). This is mutually
 * exclusive with claims: when a raw payload is set it is used and any claims
 * are ignored. Pass @p data as NULL (or @p len 0) to clear it and return to
 * the claims model. The bytes are copied.
 *
 * jwt_checker_verify() reads a base64url-encoded (the default) payload as a
 * JWT claim set, so it must then be a JSON object; an unencoded one
 * (jwt_builder_setb64()) is never claims (@rfc{7797,7}), so a checker that
 * pins or requires claims rejects it.
 *
 * @param builder Pointer to a builder object
 * @param data The payload bytes (copied), or NULL to clear
 * @param len The payload length in bytes
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_setpayload(jwt_builder_t *builder, const unsigned char *data,
			   size_t len);

/**
 * @brief Select base64url or unencoded payload (RFC 7797)
 *
 * With @p b64 nonzero (the default) the payload is base64url-encoded as usual.
 * With @p b64 zero, @rfc{7797} unencoded payloads are produced: ``"b64":false``
 * is emitted in the protected header, ``"b64"`` is added to ``"crit"``, and the
 * signature is computed over the **raw** payload bytes. Requires a raw payload
 * (jwt_builder_setpayload()), since RFC 7797 forbids the option for JWTs.
 *
 * The result is not a JWT, even if its bytes spell a claim set: a checker
 * evaluates it as an empty claim set, so claim pins, jwt_checker_require() or
 * a ``jti`` callback reject it (see jwt_checker_verify()).
 *
 * The setting applies to every signature of a JSON serialization alike, as
 * @rfc{7797,3} requires, and is the only way to set ``"b64"``:
 * jwt_builder_header_set(), jwt_signature_add_protected_json() and
 * jwt_signature_add_header_json() refuse it, and jwt_builder_generate() fails
 * if a callback sets a ``"b64"`` header that does not match it.
 *
 * @param builder Pointer to a builder object
 * @param b64 Nonzero for base64url (default), zero for an unencoded payload
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_setb64(jwt_builder_t *builder, int b64);

/**
 * @brief Detach the payload from the output
 *
 * With @p detached nonzero, the produced token omits the payload (an empty
 * payload part in the Compact form, no ``"payload"`` member in the JSON forms).
 * The verifier must supply the payload out-of-band with
 * jwt_checker_verify_detached(). Orthogonal to jwt_builder_setb64().
 *
 * @param builder Pointer to a builder object
 * @param detached Nonzero to omit the payload from the output
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_set_detached(jwt_builder_t *builder, int detached);

/**
 * @brief Set the token media type ("typ" header)
 *
 * A convenience setter for the ``"typ"`` header parameter, naming the token's
 * media type — e.g. ``"at+jwt"`` (RFC 9068), ``"dpop+jwt"``, ``"secevent+jwt"``.
 * Equivalent to setting the ``"typ"`` header directly. Pair it with
 * jwt_checker_expect_typ() on the verifying side.
 *
 * @param builder Pointer to a builder object
 * @param typ The media type string, or NULL to clear it
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_settyp(jwt_builder_t *builder, const char *typ);

/**
 * @brief Set IssuedAt usage on builder
 *
 * By default, the builder will set the ``iat`` claim to all tokens. You can
 * enable or disable this using this function.
 *
 * @param builder Pointer to a builder object
 * @param enable 0 to disable, any other value to enable
 * @return Previous value (0 or 1), or -1 on error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_builder_enable_iat(jwt_builder_t *builder, int enable);

/**
 * @brief Set a callback for generating tokens
 *
 * When generating a token, this callback will be run after jwt_t has been
 * created, but before the token is encoded. During this, the callback can set,
 * change, or remove claims and header attributes. It can also use the
 * jwt_value_t structure to set a key and alg to use when signing the token.
 *
 * The config's ``key`` and ``alg`` start out as the jwt_builder_setkey()
 * signer's (none, if it was not set), and whatever the callback leaves there
 * makes that signer's signature, in every format: the Compact token's, and the
 * first signature of a JSON one. When jwt_builder_setkey() was not called, a
 * key the callback sets acts as that signer for this token (in a JSON form, one
 * more signature, ahead of the jwt_builder_add_signature() ones). Given a key
 * and ::JWT_ALG_NONE, it signs with the key's own ``"alg"``. The
 * jwt_builder_add_signature() signers always keep their own key and algorithm.
 * A JSON form cannot carry an unsigned signature, so jwt_builder_generate()
 * fails if the callback takes the key away from a jwt_builder_setkey() signer.
 *
 * The ctx value is also passed to the callback as part of the jwt_value_t
 * struct.
 *
 * @note Calling this with a NULL cb param and a new ctx param after already
 * setting the callback will allow updating the ctx passed to the callback.
 * Calling with both values as NULL will disable the callback completely.
 *
 * @note Before 3.8.0, a callback that set a key and left the algorithm as
 * ::JWT_ALG_NONE produced an unsigned (``"alg":"none"``) Compact token, unless
 * a key refused for being in error was pending; it is now signed with the
 * key's own ``"alg"``. The JSON forms ignored the callback's key and algorithm,
 * signing with the stored signers only.
 *
 * @param builder Pointer to a builder object
 * @param cb Pointer to a callback function
 * @param ctx Pointer to data to pass to the callback function
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_builder_setcb(jwt_builder_t *builder, jwt_callback_t cb, void *ctx);

/**
 * @brief Set a callback to generate the ``jti`` (JWT ID) claim (@rfc{7519,4.1.7})
 *
 * When set, the callback is run during generation to produce a unique ``jti``
 * for each token. The string it returns is set as the ``"jti"`` claim and then
 * freed by LibJWT; returning NULL aborts generation. The application is
 * responsible for guaranteeing uniqueness (the RFC requires a negligible
 * collision probability, even across issuers).
 *
 * The ctx is passed to the callback via the @ref jwt_config_t structure.
 *
 * @note Calling this with a NULL cb and a new ctx updates the ctx. Calling with
 * both NULL disables the callback.
 *
 * @param builder Pointer to a builder object
 * @param cb Pointer to a jti generation callback
 * @param ctx Pointer to data to pass to the callback
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.4.0
 */
JWT_EXPORT
int jwt_builder_setjti(jwt_builder_t *builder, jwt_jti_gen_cb_t cb, void *ctx);

/**
 * @brief Retrieve the callback context that was previously set
 *
 * This is useful for accessing the context that was previously passed in the
 * setcb function.
 *
 * @param builder Pointer to a builder object
 * @return Pointer to the context or NULL
 * @since 3.0.0
 */
JWT_EXPORT
void *jwt_builder_getctx(jwt_builder_t *builder);

/**
 * @brief Mark a header parameter as critical (@rfc{7515,4.1.11})
 *
 * Registers a header parameter name to be listed in the ``crit`` (Critical)
 * header parameter of generated tokens. Use this when your application adds a
 * custom (extension) header that a recipient MUST understand and process; per
 * RFC 7515, a recipient that does not understand a listed parameter MUST reject
 * the token.
 *
 * Call this once for each name. The named header parameter must be present in
 * the header when the token is generated (typically set in your callback), and
 * it must not be a Header Parameter name defined by RFC 7515 or JWA (such as
 * ``alg`` or ``typ``); otherwise generation will fail. If no names are
 * registered, no ``crit`` header is emitted. A parameter whose value is JSON
 * null is present (before 3.8.0, json-c failed generation over it).
 *
 * @param builder Pointer to a builder object
 * @param header Name of the header parameter to mark as critical
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.4.0
 */
JWT_EXPORT
int jwt_builder_setcrit(jwt_builder_t *builder, const char *header);

/**
 * @brief Generate a token
 *
 * The result of this function is to generate a string containing a JWT. A
 * token is represetned by 3 parts: ``header``.``payload``.``sig``. Each part is
 * Base64url Encoded. An example would be:
 *
 * @code
 * eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3MzY0MzI0MzR9.iDn6N9JsAdUPF11ow0skIfc9eJc2wGRIq30RSRZ8_68
 * @endcode
 *
 * When decoded, the header and payload would look like this (excluding the
 * signature block)::
 *
 * @code
 * {"alg":"HS256","typ":"JWT"}.{"iat":1736432434}
 * @endcode
 *
 * If pretty printed:
 *
 * @code
 * {
 *    "alg": "HS256",
 *    "typ": "JWT"
 * }
 * .
 * {
 *    "iat": 1736432434
 * }
 * @endcode
 *
 * The signature block is a cryptographic hash. Its length and format is
 * dependent on the algorithm being used.
 *
 * A signed token gets the ``"typ":"JWT"`` above only when its header has no
 * ``typ``: an application's own is kept, a JSON null one included (before
 * 3.8.0, json-c replaced a null one).
 *
 * A simple usage with no signature or payload would be:
 *
 * @code
 * jwt_builder_t *builder = NULL;
 *
 * builder = jwt_builder_new();
 *
 * if (builder) {
 *     char *out = jwt_builder_generate(builder);
 *
 *     if (out) {
 *         printf("%s\n", out);
 *         free(out);
 *     }
 * }
 *
 * jwt_builder_free(builder);
 * @endcode
 *
 * @note If you set a callback for this builder, this is when it will be called.
 *
 * @param builder Pointer to a builder object
 * @return A string containing a JWT. Caller is respondible for freeing the
 *  memory for this string. On error, NULL is returned and error is set in
 *  the builder object.
 * @since 3.0.0
 */
JWT_EXPORT
char *jwt_builder_generate(jwt_builder_t *builder);

/**
 * @}
 * @noop jwt_builder_grp
 */

/**
 * @defgroup jwt_checker_grp Checker
 *
 * @brief Verify and validate JWT tokens
 *
 * Validating a JWT involves decoding the Base64url parts of the JWT then
 * verifying claims and the signature hash. The checker object allows you to
 * configure how you want to perform these steps so you can easily process
 * tokens with one simple call.
 * @{
 */

/**
 * @brief Opaque Checker object
 * @since 3.0.0
 */
typedef struct jwt_checker jwt_checker_t;

/**
 * @brief Function to create a new checker instance
 *
 * @return Pointer to a checker object on success, NULL on failure
 * @since 3.0.0
 */
JWT_EXPORT
jwt_checker_t *jwt_checker_new(void);

/**
 * @brief Frees a previously created checker object
 *
 * @param checker Pointer to a checker object
 * @since 3.0.0
 */
JWT_EXPORT
void jwt_checker_free(jwt_checker_t *checker);

#if defined(__GNUC__) || defined(__clang__) || defined(_DOXYGEN)
/**
 * @brief Helper function to free a checker and set the pointer to NULL
 *
 * This is mainly to use with the jwt_checker_auto_t type. Example usage:
 *
 * @code
 * int run_check (const char *token)
 * {
 *     jwt_checker_auto_t *checker = NULL; // This is important to set to NULL
 *
 *     checker = jwt_checker_new();
 *     // Do some things
 *
 *     return 0; // checker is freed here
 * }
 * @endcode
 *
 * @param Pointer to a pointer for a jwt_checker_t object
 * @since 3.0.0
 */
static inline void jwt_checker_freep(jwt_checker_t **checker) {
        if (checker) {
                jwt_checker_free(*checker);
                *checker = NULL;
        }
}
/**
 * @brief A jwt_checker_t pointer that is freed automatically at scope exit
 *
 * Declares a jwt_checker_t pointer carrying the GCC/Clang ``cleanup``
 * attribute so jwt_checker_free() is invoked on it automatically when the
 * variable goes out of scope. Initialize it where you declare it.
 *
 * @since 3.0.0
 */
#define jwt_checker_auto_t jwt_checker_t \
        __attribute__((cleanup(jwt_checker_freep)))
#endif

/**
 * @brief Checks error state of checker object
 *
 * @param checker Pointer to a checker object
 * @return 0 if no errors exist, non-zero otherwise
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_error(const jwt_checker_t *checker);

/**
 * @brief Get the error message contained in a checker object
 *
 * @param checker Pointer to a checker object
 * @return Pointer to a string with the error message. Can be an empty string
 *  if there is no error. Never returns NULL.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwt_checker_error_msg(const jwt_checker_t *checker);

/**
 * @brief Clear error state in a checker object
 *
 * @param checker Pointer to a checker object
 * @since 3.0.0
 */
JWT_EXPORT
void jwt_checker_error_clear(jwt_checker_t *checker);

/**
 * @brief Sets a key and algorithm for a checker
 *
 * See @ref jwt_builder_setkey for detailed information.
 *
 * A signature, of a Compact token or of a JWS JSON Serialization alike,
 * verifies only if it uses exactly that algorithm (with ::JWT_ALG_NONE, the
 * key's ``"alg"``, and a key with none verifies nothing), not merely one the
 * key could check (e.g. RS512 or PS256 when pinned to RS256). A verify
 * callback that sets config->alg pins that algorithm instead. The key is
 * used whatever its ``"use"`` or ``"key_ops"``, unlike the keys of a
 * keyring (see jwt_checker_setkeyring()), but a key that is in error
 * (jwks_item_error()) is refused. The checker keeps the key or keyring it
 * has, and one that has neither is not left unkeyed: it rejects every
 * token, an unsigned one included, until it is given a key or keyring,
 * its verify callback supplies the key, or this is called with a NULL
 * key (which leaves it unkeyed; see below).
 *
 * A NULL key (with ::JWT_ALG_NONE) also drops a keyring. Unless embedded-JWK
 * verification is enabled (this does not turn it off), the checker is then
 * unkeyed: it verifies no JWS JSON Serialization, and no Compact token unless a
 * verify callback supplies a key. An unsigned (``"alg":"none"``) Compact token
 * is the one kind an unkeyed checker can still verify, but only once unsigned
 * tokens are allowed by listing ::JWT_ALG_NONE in jwt_checker_setalgs();
 * otherwise it, too, is rejected (@rfc{8725} §3.2).
 *
 * Called from a verify or jti callback, though, it only removes the key: a
 * checker that was given a key or keyring still requires one, so every later
 * token fails unless a callback supplies the key, until this is called with a
 * NULL key outside a verify. It does not fail the token being verified, whose
 * signature is still checked with config->key (a jti callback runs only after
 * that check), though later signatures of the same JWS JSON Serialization find
 * no key. To reject that token, the verify callback returns non-zero.
 *
 * @param checker Pointer to a checker object
 * @param alg A valid jwt_alg_t type
 * @param key A JWK key object
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_setkey(jwt_checker_t *checker, const jwt_alg_t alg, const
		       jwk_item_t *key);

/**
 * @brief Multi-signature verification policy
 *
 * Governs how jwt_checker_verify() decides on a JWS JSON Serialization that
 * carries more than one signature (@rfc{7515,7.2} leaves this to the
 * application). It has no effect on a Compact or single-signature token.
 *
 * @since 3.6.0
 */
typedef enum {
	JWT_VERIFY_POLICY_ANY = 0,	/**< Accept if >=1 signature verifies	*/
	JWT_VERIFY_POLICY_ALL,		/**< Accept only if every signature does	*/
} jwt_verify_policy_t;

/**
 * @brief Set a keyring and policy for verification
 *
 * Supplies a set of candidate keys (a JWKS) instead of the single key set by
 * jwt_checker_setkey(), e.g. for key rotation, several issuers, or a JWS JSON
 * Serialization with multiple signatures. Every token is verified against it:
 * a JSON Serialization signature by signature, and a Compact token exactly as
 * the equivalent one-signature (Flattened) JSON token.
 *
 * Only ring keys that loaded and are meant for signatures are candidates: not
 * a key in error (jwks_item_error()), nor one whose ``"use"`` is present and
 * is not ``"sig"``, nor one whose ``"key_ops"`` is present and includes
 * neither ``"verify"`` nor ``"sign"`` (e.g. a key-wrapping key). A key that is
 * not a candidate is skipped as if it were not in the ring, and the other
 * keys are used as usual. Every key that libjwt imports (jwks_load_fromkey())
 * or generates (jwks_generate()) is a candidate. A signature whose protected
 * header names a ``kid`` is verified only against the candidate with that
 * ``kid``; if there is none, that signature does not verify (there is no
 * fallback to the other keys). A ``kid`` that is not a string, in either
 * header, fails the verification. A signature without a ``kid`` is tried
 * against every compatible candidate, in ring order, until one verifies; that
 * first key is the one jwt_checker_sig_key() reports.
 *
 * Each candidate is held to the usual algorithm/key-type binding and, when the
 * key declares an ``"alg"``, to exactly that algorithm. The ``"typ"`` and
 * algorithm policy, the verify callback (run once for each signature that
 * meets that policy, until an error such as an unsupported ``"crit"`` header
 * ends the verification), the claim checks and the jti check all apply, and
 * an unsigned (``"alg":"none"``) token is never accepted. The callback may
 * supply the key, which is then the only one tried, whatever its ``"use"`` or
 * ``"key_ops"`` (unless it is in error: then none is); if it sets
 * config->alg, a signature with another ``"alg"`` does not verify, and if it
 * sets it to ::JWT_ALG_NONE each candidate is pinned to the candidate's own
 * ``"alg"`` (a candidate without one then verifies nothing).
 *
 * A ring key is not tied to an issuer: when the ring holds the keys of several
 * issuers, a token without a ``kid`` verifies with whichever of them signed
 * it. To bind an issuer to its keys, select the key from the token's ``iss``
 * in the verify callback and return non-zero for an unknown or missing ``iss``
 * (leaving the key NULL lets a token without a ``kid`` be tried against the
 * whole ring), or use one checker and keyring per issuer.
 *
 * Under ::JWT_VERIFY_POLICY_ANY (the default and the generalization of the
 * single-key behavior) the token is accepted if at least one signature
 * verifies; under ::JWT_VERIFY_POLICY_ALL every signature in the token must
 * verify. A Compact token carries exactly one signature, so it meets either
 * policy when that signature verifies. The keyring is borrowed: the caller
 * retains ownership and must keep it valid for the lifetime of the checker.
 * Setting a keyring and setting a single key are mutually exclusive; the last
 * call wins. When embedded-JWK verification is enabled
 * (jwt_checker_enable_embedded_jwk()), a Compact token is still verified with
 * the confirmed header key rather than the keyring, while a JWS JSON
 * Serialization is verified against the keyring.
 *
 * A Compact token is checked against a keyring directly, over its own bytes:
 * it is split and decoded once, as on the single-key path, and costs about as
 * much. Each further candidate key adds only its own signature check. A JWS
 * JSON Serialization is parsed as JSON first.
 *
 * @note Before 3.8.0 a Compact token was verified against a keyring by
 * converting it to the JSON Serialization and parsing that again: a hostile
 * token, e.g. one full of control characters, could cost about 15 bytes of
 * memory per byte of token and some 50 to 100 times the CPU time of the
 * single-key path, and with the Jansson JSON backend a token whose unencoded
 * (@rfc{7797}) payload was not valid UTF-8 failed with "Token is not valid
 * UTF-8".
 *
 * @note Before 3.6.2 a Compact token was not checked against the keyring at
 * all: a checker given only a keyring rejected every signed Compact token
 * (unless its verify callback supplied the key) and accepted an unsigned one
 * (GHSA-mhc9-xvg5-qg29).
 *
 * @note Before 3.6.3 a ring key in error was still a candidate, as was a key
 * in error that the callback supplied (GHSA-4jp4-6w6j-ff4q).
 *
 * @note A signature without a ``kid`` costs one pass over the ring, plus a
 * verify for each compatible candidate, and a token that verifies with none
 * of them always pays for all of it. Before 3.8.0 that pass took time
 * quadratic in the size of the ring (about 0.4 s for a ring of 10,000 keys).
 *
 * @param checker Pointer to a checker object
 * @param keyring A JWKS of candidate keys (borrowed, not freed by the checker)
 * @param policy A ::jwt_verify_policy_t value
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_setkeyring(jwt_checker_t *checker, const jwk_set_t *keyring,
			   jwt_verify_policy_t policy);

/**
 * @brief Require a specific token media type ("typ" header)
 *
 * When set, jwt_checker_verify() rejects a token whose ``"typ"`` header does not
 * match @p typ. The comparison is case-insensitive and tolerates the optional
 * ``application/`` prefix (RFC 6838), so ``expect_typ(c, "at+jwt")`` accepts both
 * ``"at+jwt"`` and ``"application/at+jwt"``. This is the standardized
 * cross-JWT-confusion defense (@rfc{8725} §3.11).
 *
 * @param checker Pointer to a checker object
 * @param typ The required media type, or NULL to clear the requirement
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_expect_typ(jwt_checker_t *checker, const char *typ);

/**
 * @brief Set an allowlist of acceptable algorithms
 *
 * Restricts the algorithms jwt_checker_verify() will accept to the given set,
 * checked before any signature work (@rfc{8725}). Useful when verifying against
 * a keyring (jwt_checker_setkeyring()) where several algorithms are acceptable,
 * e.g. ``{JWT_ALG_RS256, JWT_ALG_ES256}``. A token whose ``"alg"`` is not in the
 * set is rejected, which also blocks an ``alg:none`` downgrade. Passing @p n as
 * 0 (or @p algs as NULL) clears the allowlist.
 *
 * With no allowlist set (the default, or once cleared) any signed algorithm is
 * accepted, but an unsigned (``"alg":"none"``) token is not: accepting one is
 * opt-in (@rfc{8725} §3.2). List ::JWT_ALG_NONE here (alone, or alongside the
 * signed algorithms) to accept unsigned tokens; a signed-only set keeps them
 * out, as it always has. This is the supported way to consume unsigned tokens
 * on purpose, and the only one.
 *
 * @note Before 3.7.0 a checker with no key, keyring or allowlist accepted an
 * unsigned token by default; now that too requires the ::JWT_ALG_NONE opt-in.
 *
 * @param checker Pointer to a checker object
 * @param algs An array of acceptable ::jwt_alg_t values (copied)
 * @param n The number of entries in @p algs
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_setalgs(jwt_checker_t *checker, const jwt_alg_t *algs, size_t n);

/**
 * @brief Require that a set of claims is present
 *
 * @rfc{9068,4}
 *
 * When set, jwt_checker_verify() rejects a token that is missing any of the
 * named claims, independent of any value match (a value check is a separate
 * concern -- see jwt_checker_claim_set()). LibJWT otherwise requires only the
 * claims whose value it is told to compare (a pinned ``iss``, ``sub`` or
 * ``aud``) and tolerates an absent ``exp``, ``nbf`` or any other claim; this
 * asserts the mandatory-claims discipline that profiles such as RFC 9068
 * (@c at+jwt) require -- e.g. @c {"iss","exp","aud","sub","client_id","jti"}.
 * The names are copied. Passing @p count as 0 (or @p claims as NULL) clears the
 * requirement. A claim whose value is JSON null is present (before 3.8.0,
 * json-c called it missing).
 *
 * An @rfc{7797} unencoded (``"b64":false``) payload carries no claims
 * (@rfc{7797,7}), so any requirement rejects it (see jwt_checker_verify()).
 *
 * @param checker Pointer to a checker object
 * @param claims An array of claim names that must be present (copied)
 * @param count The number of names in @p claims
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_require(jwt_checker_t *checker, const char **claims,
			unsigned int count);

/**
 * @brief Set the maximum size of a token this checker verifies
 *
 * jwt_checker_verify() and jwt_checker_verify_detached() reject a token
 * longer than this many bytes (not counting its terminating NUL) with the
 * error "Token too large", before any of it is copied, decoded or parsed,
 * and reading no more of it than the limit plus one byte. Every token is
 * held to it: Compact and JWS JSON Serialization alike, leading whitespace
 * included. For jwt_checker_verify_detached() it applies both to the
 * detached token as given and to the token rebuilt with the payload
 * attached, which is the one that is verified, so a large detached payload
 * needs a higher limit too.
 *
 * A new checker allows 1048576 bytes (1 MiB), far more than any real token
 * needs. Lower it to match the tokens a service expects, or raise it if it
 * genuinely handles larger ones. The limit stays until it is set again or
 * the checker is freed; a new checker starts at the default.
 *
 * @p size must be at least 1 and at most ``INT_MAX - 1``, the longest token
 * the library can handle. Anything else is refused: this returns non-zero
 * with the error set in the checker, and the limit is left as it was.
 *
 * @note Before 3.8.0 there was no limit short of ``INT_MAX``, so a token
 * over 1 MiB that verified then is now rejected unless the limit is raised.
 *
 * @param checker Pointer to a checker object
 * @param size The maximum token length in bytes
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.8.0
 */
JWT_EXPORT
int jwt_checker_setmaxsize(jwt_checker_t *checker, size_t size);

/**
 * @brief Verify using the key embedded in the header, pinned by thumbprint
 *
 * @rfc{7515,4.1.3} @rfc{9449}
 *
 * Enables taking the verification key from the token's protected-header @c "jwk"
 * (a self-contained token, as used by DPoP and OpenID4VCI key proofs). Because
 * that key is supplied by whoever made the token, it is **never trusted on its
 * own**: it is accepted only if its JWK Thumbprint (@p alg) equals @p
 * expected_jkt -- the value you obtained out of band and are pinning to, such as
 * the @c cnf.jkt of a presented access token (read with jwt_get_cnf()). The
 * confirmed key is still held to the usual key-type/algorithm binding. Combine
 * with jwt_checker_setalgs() to bound the acceptable algorithms.
 *
 * The header key has to be a public key (@rfc{7515,4.1.3}). A @c "jwk" that
 * is a private key, the signer's own included, or a symmetric (``"oct"``)
 * key is refused like one that does not match the pin: verification fails
 * with "Embedded JWK is missing or not confirmed" and no signature is
 * checked. So is one that merely carries a member a public JWK does not have
 * (``"d"``, ``"k"`` and the others that jwks_item_export() strips, whatever
 * its value), or that is a JWK set (a ``"keys"`` member). Put the public JWK
 * in the header, e.g. as jwks_item_export() gives it when its ``priv``
 * argument is zero; the key must carry its public member (a seed-only private
 * key has no public form to embed).
 *
 * Passing a NULL or empty @p expected_jkt fails: there is no "trust whatever is
 * embedded" mode. Applies to the Compact Serialization (what DPoP/OpenID4VCI
 * use). Mutually exclusive with the keyring form; the last call wins.
 *
 * @note Before 3.6.3 a header @c "jwk" that was a private or a symmetric key
 * was confirmed, and used to verify, like a public one
 * (GHSA-vmf4-mvgm-7vpv).
 *
 * @param checker Pointer to a checker object
 * @param alg The hash for the thumbprint comparison (see @ref jwk_thumbprint_alg_t)
 * @param expected_jkt The pinned base64url JWK Thumbprint the embedded key must match
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_enable_embedded_jwk(jwt_checker_t *checker,
				    jwk_thumbprint_alg_t alg,
				    const char *expected_jkt);

/**
 * @brief Verify using the key embedded in the header, allowed by a keyring
 *
 * @rfc{7515,4.1.3}
 *
 * As jwt_checker_enable_embedded_jwk(), but the protected-header @c "jwk" is
 * accepted only if its JWK Thumbprint (@p alg) matches that of some key in @p
 * allowed (via jwks_find_bythumbprint()). A key in error, in the header or in
 * @p allowed, has no thumbprint and so never matches. Use this when the set of
 * acceptable holder keys is known in advance rather than pinned per token. The
 * keyring is borrowed: the caller retains ownership and must keep it valid
 * for the lifetime of the checker.
 *
 * As with the pin, a header @c "jwk" that is a private or a symmetric key is
 * refused, even if its thumbprint is that of a key in @p allowed. The keys in
 * @p allowed may themselves be private keys: only their thumbprints are used.
 *
 * Passing a NULL @p allowed fails. Mutually exclusive with the pinned form; the
 * last call wins.
 *
 * @param checker Pointer to a checker object
 * @param alg The hash for the thumbprint comparison (see @ref jwk_thumbprint_alg_t)
 * @param allowed A JWKS of acceptable keys (borrowed, not freed by the checker)
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_enable_embedded_jwk_keyring(jwt_checker_t *checker,
					    jwk_thumbprint_alg_t alg,
					    const jwk_set_t *allowed);

/**
 * @brief Set a callback for verifying tokens
 *
 * When verifying a token, this callback will be run after jwt_t has been
 * parsed, but before the token is verified (including signature
 * verification). During this, the callback must only inspect the header and
 * claims in the JWT, never change them: the checks that follow read the jwt_t
 * as the callback leaves it, so deleting the ``exp`` claim, for example, lets
 * an expired token pass.
 *
 * Treat what the callback sees as unverified: the header and claims count as
 * verified only once jwt_checker_verify() (or jwt_checker_verify_detached())
 * returns 0. Act on them (e.g. record them) only then, reading them from
 * jwt_checker_verified_jwt() and jwt_checker_sig_header_get(), or act on the
 * claims in a jti callback (jwt_checker_setjti()), which runs after the
 * signature and claim checks. Keep no pointer into the @ref jwt_t the
 * callback receives: it may be freed as soon as the verify returns. In a JWS
 * JSON Serialization with several signatures,
 * each has its own header, and under ::JWT_VERIFY_POLICY_ANY the token is
 * accepted if one of them verifies, so a header the callback saw may belong
 * to a signature that did not. The callback is not told which signature it
 * runs for, and one that the ``"typ"`` or algorithm policy skips gets no
 * call, so its calls do not line up with the indexes of
 * jwt_checker_sig_verified(): rely on such a header only under
 * ::JWT_VERIFY_POLICY_ALL, where every signature of an accepted token
 * verified.
 *
 * The callback can also set the key and algorithm used to verify the signature.
 * A key in error (jwks_item_error()) is never used: the signature it was set
 * for does not verify.
 * If the callback returns non-zero, then processing will stop and return an
 * error, except as described next for a JWS JSON Serialization. A JWS JSON
 * Serialization needs a key or keyring on the checker: one with neither fails
 * it before the callback runs.
 *
 * For a JWS JSON Serialization, and a Compact token checked against a keyring
 * (which is verified as one), the callback runs once for each signature that
 * meets the ``"typ"`` and algorithm policy (until an error such as an
 * unsupported ``"crit"`` header ends the verification), just before that
 * signature is verified. It sees that signature's protected header, but not
 * its unprotected ``"header"``, and the token's claims. config->alg is the
 * algorithm given to jwt_checker_setkey(), if any, or else that signature's
 * own ``"alg"``, and the signature verifies only if its ``"alg"`` is the one
 * in config->alg when the callback returns (for ::JWT_ALG_NONE, the key's
 * ``"alg"``, if it has one, and nothing if it has none, just as on the
 * single-key Compact path). A non-zero return only leaves that signature
 * unverified, for the ::jwt_verify_policy_t to decide: under
 * ::JWT_VERIFY_POLICY_ANY the token is still accepted if another of its
 * signatures verifies, and under ::JWT_VERIFY_POLICY_ALL it is rejected. A
 * Compact token has only the one signature, so it is rejected under either
 * policy.
 *
 * What config->key holds when the callback runs, and what leaving it NULL
 * means:
 * - After jwt_checker_setkey(), or with a header key confirmed by
 *   embedded-JWK verification (which, for a Compact token, takes precedence
 *   over a keyring), it is that key. The callback may replace the key but not
 *   remove it: a NULL key leaves the signature unverified, even if the
 *   callback also reconfigures the checker. Nor does a callback that calls
 *   jwt_checker_setkey() with no key make the checker unkeyed for later
 *   tokens (see there).
 * - With a keyring (jwt_checker_setkeyring()), it is the candidate key that
 *   the signature's ``kid`` names (see there), or NULL. A key the callback
 *   sets is the only one tried; a NULL key lets a signature without a ``kid``
 *   be tried against every compatible candidate.
 * - Otherwise it is NULL. If the callback leaves it so, and has not given the
 *   checker a key or keyring, no token verifies -- not even an unsigned
 *   (``"alg":"none"``) one, unless unsigned tokens were allowed by listing
 *   ::JWT_ALG_NONE in jwt_checker_setalgs() (@rfc{8725} §3.2, issue #352).
 *
 * @warning A callback that selects the key (e.g. by ``kid``) on a checker with
 * no key, keyring or embedded-JWK verification fails closed when it finds none:
 * leaving config->key NULL rejects the token rather than accepting it unsigned.
 * Returning non-zero (or setting config->alg) still makes the intent explicit.
 * Only a checker that opted in to unsigned tokens (::JWT_ALG_NONE in
 * jwt_checker_setalgs()) accepts a forged ``"alg":"none"`` token here, which is
 * then the application's deliberate choice. Before 3.7.0 such a token was
 * accepted by default (GHSA-mhc9-xvg5-qg29 for the keyed/keyring variants).
 *
 * The ctx value is also passed to the callback as part of the jwt_config_t
 * struct.
 *
 * @note The callback must not free a key or keyring the checker that invoked
 * it is using, and must return (not, e.g., longjmp() out): a checker it does
 * not return to refuses every later verify. Nor can it verify with that
 * checker: a nested jwt_checker_verify() or jwt_checker_verify_detached()
 * fails with "Checker is already verifying a token" and leaves that error on
 * the checker, which then fails a JWS JSON Serialization, or a Compact token
 * checked against a keyring, unless the callback clears it. Verify a nested
 * token with another checker. All of this applies to a jti callback
 * (jwt_checker_setjti()) too.
 *
 * @note Calling this with a NULL cb param and a new ctx param after already
 * setting the callback will allow updating the ctx passed to the callback.
 * Calling with both values as NULL will disable the callback completely.
 *
 * @note Before 3.7.0 a verify callback that set config->alg to ::JWT_ALG_NONE
 * unpinned the algorithm on the JWS JSON Serialization path (and on a Compact
 * token checked against a keyring, which takes that path): any algorithm of
 * the key's type then verified, instead of the key's own ``"alg"`` (or
 * nothing, for a key without one) as on the single-key Compact path (#353).
 *
 * @param checker Pointer to a checker object
 * @param cb Pointer to a callback function
 * @param ctx Pointer to data to pass to the callback function
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_setcb(jwt_checker_t *checker, jwt_callback_t cb, void *ctx);

/**
 * @brief Set a callback to verify the ``jti`` (JWT ID) claim (@rfc{7519,4.1.7})
 *
 * When set, verification reads the token's ``"jti"`` claim and passes it to the
 * callback, which returns 0 to accept or non-zero to reject the token. This is
 * where an application implements replay protection against its own id pool
 * (look the id up and consume it). When this callback is set, a token that has
 * no ``"jti"`` claim is rejected.
 *
 * It runs once per token, last: only after the signature check (for a JWS
 * JSON Serialization, the ::jwt_verify_policy_t) and every claim check have
 * passed, so the claims it sees are verified, and a non-zero return rejects
 * the token under either policy. For a JWS JSON Serialization, and a Compact
 * token checked against a keyring, the jwt_t it receives holds the claims
 * but no header (jwt_header_get() fails), and jwt_get_alg() names the last
 * signature's algorithm, whether or not that signature verified. Once
 * jwt_checker_verify() returns 0, jwt_checker_verified_jwt() and
 * jwt_checker_sig_header_get() give the claims, the protected headers and the
 * verified algorithm.
 *
 * The ctx is passed to the callback via the @ref jwt_config_t structure.
 *
 * @note The callback is held to the same rules as the verify callback (see
 * jwt_checker_setcb()): it must return, must not free a key or keyring the
 * checker is using, and cannot verify with that checker.
 *
 * @note Calling this with a NULL cb and a new ctx updates the ctx. Calling with
 * both NULL disables the callback.
 *
 * @param checker Pointer to a checker object
 * @param cb Pointer to a jti verification callback
 * @param ctx Pointer to data to pass to the callback
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.4.0
 */
JWT_EXPORT
int jwt_checker_setjti(jwt_checker_t *checker, jwt_jti_check_cb_t cb, void *ctx);

/**
 * @brief Retrieve the callback context that was previously set
 *
 * This is useful for accessing the context that was previously passed in the
 * setcb function.
 *
 * @param checker Pointer to a checker object
 * @return Pointer to the context or NULL
 * @since 3.0.0
 */
JWT_EXPORT
void *jwt_checker_getctx(jwt_checker_t *checker);

/**
 * @brief Declare a critical header parameter as understood (@rfc{7515,4.1.11})
 *
 * Per RFC 7515, if a token's ``crit`` (Critical) header parameter lists a
 * header name, the recipient MUST understand and process that header or else
 * reject the token. LibJWT understands no extension header parameters on its
 * own, so by default any token carrying a ``crit`` header will fail
 * verification.
 *
 * Use this function to declare each extension header parameter that your
 * application is prepared to handle (typically inspected in your verify
 * callback). During verification, every name listed in ``crit`` must both be
 * present in the header and have been declared here; otherwise the token is
 * rejected.
 *
 * @param checker Pointer to a checker object
 * @param header Name of the critical header parameter the application understands
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.4.0
 */
JWT_EXPORT
int jwt_checker_understands(jwt_checker_t *checker, const char *header);

/**
 * @brief Verify a token
 *
 * Accepts the Compact Serialization or the JWS JSON Serialization
 * (@rfc{7515,7.2}), auto-detected by a ``{`` as the first byte after any
 * leading space, tab, CR or LF.
 *
 * An @rfc{7797} unencoded (``"b64":false``) token is accepted only if
 * ``"b64"`` is listed in its ``"crit"`` header. In a JSON token, ``"b64"`` and
 * ``"crit"`` may appear only in protected headers (@rfc{7515,4.1.11}), and
 * every signature must carry the same ``"b64"`` value (@rfc{7797,3}); a token
 * that breaks either rule is rejected under any keyring policy.
 *
 * An unencoded payload is never JWT claims (@rfc{7797,7}), so it is checked as
 * an empty claim set: the default ``exp``/``nbf`` checks (validate if present)
 * pass it, but a checker that pins ``iss``, ``sub`` or ``aud``
 * (jwt_checker_claim_set()), requires claims (jwt_checker_require()) or checks
 * ``jti`` (jwt_checker_setjti()) rejects it with the error ``Claims cannot be
 * validated on an unencoded ("b64":false) payload (RFC 7797)``. Verify such
 * documents with a separate checker that does none of these. Before 3.6.2,
 * the pinned-value and required-claim checks were skipped for an unencoded
 * payload.
 *
 * These rules apply equally to jwt_checker_verify_detached().
 *
 * A token longer than the checker's maximum size, 1 MiB unless changed with
 * jwt_checker_setmaxsize(), is rejected with the error "Token too large"
 * before it is parsed. Before 3.8.0 only a token of ``INT_MAX`` bytes or
 * more was rejected that way.
 *
 * @note If you set a callback for this checker, this is when it will be called.
 *
 * Once this returns 0, jwt_checker_verified_jwt() gives the accepted token
 * (its claims and, for a Compact or Flattened token, its protected header and
 * verified algorithm) and jwt_checker_sig_header_get() each verified
 * signature's protected header, until the next verify call on @p checker.
 * This call releases the previous token first, whatever its outcome.
 *
 * @param checker Pointer to a checker object
 * @param token A string containing a token to be verified
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_verify(jwt_checker_t *checker, const char *token);

/**
 * @brief Number of signatures in the last verified token
 *
 * After jwt_checker_verify() or jwt_checker_verify_detached(), returns how
 * many signatures the token carried: 1 for a Compact or Flattened token, N
 * for a General one. It is 0 if verification failed before the signatures
 * were parsed and, for a Compact token not checked against a keyring (see
 * jwt_checker_setkeyring()), whenever the token was rejected. A non-zero
 * count does not mean that the token was accepted (see
 * jwt_checker_sig_verified()).
 *
 * @param checker Pointer to a checker object
 * @return The signature count of the last token
 * @since 3.6.0
 */
JWT_EXPORT
unsigned int jwt_checker_sig_count(const jwt_checker_t *checker);

/**
 * @brief Whether a given signature of the last token verified
 *
 * After jwt_checker_verify() or jwt_checker_verify_detached(), reports
 * per-signature results. Useful under ::JWT_VERIFY_POLICY_ANY to learn which
 * signature(s) passed.
 *
 * @warning This reports the signature check alone, not whether the token was
 * accepted: a signature can show as verified although jwt_checker_verify()
 * rejected the token, e.g. because it expired, failed a claim check or did
 * not meet ::JWT_VERIFY_POLICY_ALL. Only the return value of
 * jwt_checker_verify() (or jwt_checker_verify_detached()) says whether to
 * accept the token.
 *
 * @param checker Pointer to a checker object
 * @param index A signature index in ``[0, jwt_checker_sig_count())``
 * @return 1 if signature @p index verified, 0 otherwise (including an
 *  out-of-range index). An unsigned token that an unkeyed checker accepted
 *  counts as verified, with no key.
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_sig_verified(const jwt_checker_t *checker, unsigned int index);

/**
 * @brief The key a given signature of the last token verified against
 *
 * Like jwt_checker_sig_verified(), this reports the signature check alone: it
 * returns a verified signature's key even if jwt_checker_verify() rejected
 * the token.
 *
 * @param checker Pointer to a checker object
 * @param index A signature index in ``[0, jwt_checker_sig_count())``
 * @return The key that verified signature @p index, or NULL if it did not
 *  verify, it is an accepted unsigned token's (which has no key) or the
 *  index is out of range. It is borrowed, so do not free it: it belongs to
 *  the keyring, or to whoever supplied it (jwt_checker_setkey() or the
 *  verify callback), except that a key confirmed by embedded-JWK
 *  verification (always a public key) belongs to the checker, which keeps it
 *  only until the next jwt_checker_verify() or jwt_checker_verify_detached()
 *  call on @p checker (even one that fails at once, as on a NULL or empty
 *  token) or jwt_checker_free().
 * @since 3.6.0
 */
JWT_EXPORT
const jwk_item_t *jwt_checker_sig_key(const jwt_checker_t *checker,
				      unsigned int index);

/**
 * @brief The token that the last verify accepted
 *
 * After jwt_checker_verify() or jwt_checker_verify_detached() returns 0, the
 * checker keeps the token it accepted. Read it with jwt_claim_get(),
 * jwt_header_get(), jwt_get_alg() and jwt_get_cnf():
 *
 * - **Claims.** The token's claims. An @rfc{7797} unencoded
 *   (``"b64":false``) payload is not JWT claims, so its claim set is empty.
 * - **Header and algorithm.** For a Compact or Flattened token, its protected
 *   header and the algorithm its signature verified with, which is how to
 *   learn it when the key has no ``"alg"``. A General JWS JSON Serialization
 *   has a header per signature, so here the header is empty and jwt_get_alg()
 *   returns ::JWT_ALG_INVAL: read each verified signature's header, ``"alg"``
 *   included, with jwt_checker_sig_header_get().
 * - **Unprotected members.** A JWS JSON signature's unprotected ``"header"``
 *   is not integrity protected, so it is never part of the token returned.
 *
 * Nothing is returned after a failed verify, even where
 * jwt_checker_sig_verified() reports a signature as verified (e.g. the token
 * expired, failed a claim check or did not meet ::JWT_VERIFY_POLICY_ALL), nor
 * to a verify or ``jti`` callback, which runs while the token is being
 * verified: use the @ref jwt_t passed to the callback there.
 *
 * A ::JWT_VALUE_STR read from the token (e.g. with jwt_claim_get()) points
 * into it, so it lasts only as long as the token does. Do not free or modify
 * the token.
 *
 * @param checker Pointer to a checker object
 * @return The accepted token, or NULL if there is none (including a NULL
 *  @p checker). It belongs to @p checker, which keeps it only until the next
 *  jwt_checker_verify() or jwt_checker_verify_detached() call on @p checker
 *  (even one that fails at once, as on a NULL or empty token) or
 *  jwt_checker_free().
 * @since 3.8.0
 */
JWT_EXPORT
jwt_t *jwt_checker_verified_jwt(jwt_checker_t *checker);

/**
 * @brief Get a protected-header member of one verified signature
 *
 * After jwt_checker_verify() or jwt_checker_verify_detached() returns 0,
 * reads a member of the protected header of signature @p index the way
 * jwt_header_get() reads one from a @ref jwt_t. Set @p value up with one of
 * the jwt_set_GET_*() macros, e.g. jwt_set_GET_STR(&value, "kid"), or
 * jwt_set_GET_JSON(&value, NULL) for the whole header. This is how to read
 * each signature's header, including its ``"alg"``, in a General JWS JSON
 * Serialization; for a Compact or Flattened token (index 0) it reads the same
 * header as jwt_header_get() on jwt_checker_verified_jwt().
 *
 * Only a signature that verified is readable, and only once the token was
 * accepted: under ::JWT_VERIFY_POLICY_ANY a signature that did not verify is
 * not, and after a failed verify none is, nor during one (from a verify or
 * ``jti`` callback). A signature's unprotected ``"header"`` is never read.
 *
 * As with jwt_checker_verified_jwt(), a ::JWT_VALUE_STR value points into
 * data the checker owns until its next verify call or jwt_checker_free(); a
 * ::JWT_VALUE_JSON value is a new string for the caller to free, as from
 * jwt_header_get().
 *
 * @param checker Pointer to a checker object
 * @param index A signature index in ``[0, jwt_checker_sig_count())``
 * @param value A jwt_value_t structure with relevant actions filled in
 * @return JWT_VALUE_ERR_NONE on success; JWT_VALUE_ERR_INVALID if @p checker
 *  or @p value is NULL, the last verify did not accept a token, or signature
 *  @p index does not exist or did not verify; otherwise as jwt_header_get()
 *  (e.g. JWT_VALUE_ERR_NOEXIST for an absent member). The value.error field
 *  matches the return value whenever @p value is not NULL.
 * @since 3.8.0
 */
JWT_EXPORT
jwt_value_error_t jwt_checker_sig_header_get(jwt_checker_t *checker,
					     unsigned int index,
					     jwt_value_t *value);

/**
 * @brief Verify a token whose payload was detached
 *
 * Verifies a token produced with jwt_builder_set_detached() (or any JWS with a
 * detached payload), supplying the payload out-of-band. Works for both
 * base64url and @rfc{7797} unencoded (``"b64":false``) payloads; the signing
 * input is reconstructed from @p payload according to the token's ``"b64"``
 * header. As with jwt_checker_verify(), an unencoded payload is accepted only
 * if ``"b64"`` is present in the token's ``"crit"`` header (RFC 7797 §6).
 *
 * A base64url payload is verified byte for byte, NULs included. An unencoded
 * payload is spliced into the token as text, so it must not contain a NUL byte
 * (jwt_builder_generate() will not sign one either): such a payload is
 * rejected, never verified only up to the NUL. In the JWS JSON Serialization
 * it must also be a valid JSON string, which with the Jansson JSON backend
 * means valid UTF-8. A Compact token takes any other bytes, whether checked
 * with a single key or against a keyring (before 3.8.0, with Jansson, a
 * keyring refused a payload that was not valid UTF-8).
 *
 * jwt_checker_verify() reads a base64url payload as a JWT claim set, though,
 * so it must be a JSON object (see jwt_builder_setpayload()): a binary
 * document can be signed base64url-encoded, but not verified.
 *
 * The checker's maximum token size (see jwt_checker_setmaxsize()) applies to
 * @p token as given and to the token rebuilt with the payload attached (in
 * its base64url form, about 4/3 of @p len, for a base64url payload), so the
 * payload counts toward it. Either one over the limit, or a @p len over it
 * on its own, fails with "Token too large" (since 3.8.0).
 *
 * Any error already set in @p checker is cleared on entry and every failure
 * sets one, so jwt_checker_error() and jwt_checker_error_msg() always reflect
 * this call. Likewise the token the last verify accepted is released on entry,
 * and on success jwt_checker_verified_jwt() returns this one (see there).
 *
 * @param checker Pointer to a checker object
 * @param token A string containing the (detached) token to verify
 * @param payload The out-of-band payload bytes
 * @param len The payload length in bytes. For a C string pass its strlen():
 *  an unencoded payload that counts the terminating NUL is rejected.
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_checker_verify_detached(jwt_checker_t *checker, const char *token,
				const unsigned char *payload, size_t len);

/**
 * @}
 * @noop jwt_checker_grp
 */

/**
 * @defgroup jwt_claims_grp Claims and Headers
 *
 * @brief Get and set JWT claims and header parameters
 *
 * Working with claims and header elements across checker and builder
 * objects is similar, but the usage for it is not.
 *
 * @{
 */

/**
 * @defgroup jwt_claims_helpers_grp Utility Functions
 *
 * @brief Set up a jwt_value_t for getting and setting claims and headers
 * @{
 */

/**
 * @defgroup jwt_helpers_get_grp Getters
 *
 * @brief Set up a jwt_value_t to retrieve a claim or header value
 *
 * When getting a value, you must set type and name. On a successful return, the
 * the value specific to the type will be filled in. Common error responses for
 * this function are JWT_VALUE_ERR_NOEXIST when the name does not exist, and
 * JWT_VALUE_ERR_TYPE, when the named object is not of the type you requested
 * (e.g. you requested a string, but it's an integer value).
 *
 * A member whose value is JSON null exists, and is of no type you can
 * request: every getter returns JWT_VALUE_ERR_TYPE for it. A JWT_VALUE_JSON
 * getter of a named member returns an object or an array; for a string,
 * number or boolean it returns JWT_VALUE_ERR_TYPE too. Both hold with either
 * JSON backend.
 *
 * @note Before 3.8.0, with json-c a JSON null member gave
 *  JWT_VALUE_ERR_NOEXIST, and a JWT_VALUE_JSON getter returned the JSON text
 *  of a scalar member, where with Jansson it failed with
 *  JWT_VALUE_ERR_INVALID.
 *
 * @remarks When getting a JSON value, you can set value.name = NULL, in which
 *  case the entire header is returned. Also, the resulting value.json_val
 *  will be using allocated memory and must be freed by the caller.
 *
 * @note Normally JSON is retrieved in compact form. If you set
 *  jwt_value_t.pretty, then you will get a tabbed format suitable for human
 *  viewing. This must be set after calling jwt_set_GET_JSON().
 *
 * @code
 *     jwt_value_error_t ret;
 *     jwt_value_t jval;
 *
 *     jwt_set_GET_INT(&jval, "h1");
 *     ret = jwt_builder_claim_get(builder, &jval);
 *     if (ret == JWT_VALUE_ERR_NONE)
 *         printf("h1 = %d\n", jval.int_val);
 * @endcode
 *
 * @{
 */

/**
 * @brief Setup a jwt_value_t to get an integer value
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_GET_INT(__v, __n) ({	\
	(__v)->type=JWT_VALUE_INT;	\
	(__v)->name=(__n);(__v)->int_val=0;(__v)->error=0;\
	(__v);})

/**
 * @brief Setup a jwt_value_t to get a string value
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_GET_STR(__v, __n) ({	\
	(__v)->type=JWT_VALUE_STR;	\
	(__v)->name=(__n);(__v)->str_val=NULL;(__v)->error=0;\
	(__v);})

/**
 * @brief Setup a jwt_value_t to get a boolean value
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_GET_BOOL(__v, __n) ({	\
	(__v)->type=JWT_VALUE_BOOL;	\
	(__v)->name=(__n);(__v)->bool_val=0;(__v)->error=0;\
	(__v);})

/**
 * @brief Setup a jwt_value_t to get a JSON string
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_GET_JSON(__v, __n) ({			\
	(__v)->type=JWT_VALUE_JSON;(__v)->pretty=0;	\
	(__v)->name=(__n);(__v)->json_val=NULL;(__v)->error=0;\
	(__v);})

/**
 * @}
 * @noop jwt_helpers_get_grp
 */

/**
 * @defgroup jwt_helpers_set_grp Setters
 *
 * @brief Set up a jwt_value_t to store a claim or header value
 *
 * When setting a value, you must set the type, name, and the specific val for
 * the type. If the value already exists, then the function will return
 * JWT_VALUE_ERR_EXISTS and value.error will be set the same. If value.replace
 * is non-zero, then any existing value will be overwritten. A member whose
 * value is JSON null exists (before 3.8.0, json-c overwrote it).
 *
 * @remarks When setting a JSON value, you can set value.name = NULL, in which case
 *  the entire header will be set to the JSON string pointed to by
 *  value.json_val. If value.replace is not set, only values that do not already
 *  exist will be set. If replace is set, then existing values will also be
 *  updated. There is no indication of which values are or aren't updated in
 *  either case.
 *
 * @note The replace flag must be set after calling jwt_set_SET_*() macro, as
 *  the macros will reset it back to 0.
 *
 * @code
 *     jwt_value_error_t ret;
 *     jwt_value_t jval;
 *
 *     jwt_set_SET_STR(&jval, "iss", "foo.example.com");
 *     ret = jwt_builder_header_set(jwt, &jval);
 *
 *     if (ret == JWT_VALUE_ERR_NONE)
 *         printf("iss updated to: %s\n", jval.str_val);
 * @endcode
 *
 * @{
 */

/**
 * @brief Setup a jwt_value_t to set an integer value
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @param __x Value to set
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_SET_INT(__v, __n, __x) ({		\
	(__v)->type=JWT_VALUE_INT;(__v)->replace=0;	\
	(__v)->name=(__n);(__v)->int_val=(__x);(__v)->error=0;\
	(__v);})

/**
 * @brief Setup a jwt_value_t to set a string value
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @param __x Value to set
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_SET_STR(__v, __n, __x) ({		\
	(__v)->type=JWT_VALUE_STR;(__v)->replace=0;	\
	(__v)->name=(__n);(__v)->str_val=(__x);(__v)->error=0;\
	(__v);})

/**
 * @brief Setup a jwt_value_t to set a boolean value
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @param __x Value to set
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_SET_BOOL(__v, __n, __x) ({		\
	(__v)->type=JWT_VALUE_BOOL;(__v)->replace=0;	\
	(__v)->name=(__n);(__v)->bool_val=(__x);(__v)->error=0;\
	(__v);})

/**
 * @brief Setup a jwt_value_t to set a JSON string
 *
 * @param __v Pointer to a jwt_value_t object
 * @param __n Name of the value
 * @param __x Value to set
 * @return No return value
 * @since 3.0.0
 */
#define jwt_set_SET_JSON(__v, __n, __x) ({			\
	(__v)->type=JWT_VALUE_JSON;(__v)->replace=0;		\
	(__v)->name=(__n);(__v)->json_val=(__x);(__v)->error=0;	\
	(__v);})

/**
 * @}
 * @noop jwt_helpers_set_grp
 */

/**
 * @}
 * @noop jwt_claims_helpers_grp
 */

/**
 * @defgroup jwt_claims_builder_grp Builder Functions
 *
 * @brief Get, set, and delete claims and headers on a builder object
 *
 * For the builder function, you can create a set of values in the header and
 * payload that will be copied verbatim to any token generated from it. The
 * special claims, ``nbf`` and ``exp``, can be handled more dynamically by
 * LibJWT, if they are enabled (see jwt_builder_time_offset).
 *
 * For any claims that you want to handle on a per token basis (e.g. you may
 * want a different ``sub`` depending on the user context), this can be done in
 * a callback on the jwt_t object.
 *
 * These functions rely on the @ref jwt_helpers_set_grp macros to better handle
 * the data being passed to them.
 *
 * @{
 */

/**
 * @brief Set a header in a builder object
 *
 * ``"b64"`` (@rfc{7797}) is refused, by name or inside a merged JSON object,
 * with the error set in the builder: the payload encoding is chosen with
 * jwt_builder_setb64().
 *
 * @param builder Pointer to a builder object
 * @param value Pointer to a jwt_value_t object representing the value to set
 * @return JWT_VALUE_ERR_NONE on success, one of the jwt_value_error_t return
 *  on error.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_builder_header_set(jwt_builder_t *builder, jwt_value_t
					 *value);

/**
 * @brief Get a header from a builder object
 *
 * @param builder Pointer to a builder object
 * @param value Pointer to a jwt_value_t object representing the value to get
 * @return JWT_VALUE_ERR_NONE on success, one of the jwt_value_error_t return
 *  on error. Also, the relevant value.*_val will be set on success.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_builder_header_get(jwt_builder_t *builder, jwt_value_t
					 *value);

/**
 * @brief Delete a header from a builder object
 *
 * @param builder Pointer to a builder object
 * @param header Name of the header delete
 * @return JWT_VALUE_ERR_NONE on success, one of the jwt_value_error_t return
 *  on error.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_builder_header_del(jwt_builder_t *builder, const char
					 *header);

/**
 * @brief Set a claim in a builder object
 *
 * @param builder Pointer to a builder object
 * @param value Pointer to a jwt_value_t object representing the value to set
 * @return JWT_VALUE_ERR_NONE on success, one of the jwt_value_error_t return
 *  on error.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_builder_claim_set(jwt_builder_t *builder, jwt_value_t
					*value);

/**
 * @brief Get a claim from a builder object
 *
 * @param builder Pointer to a builder object
 * @param value Pointer to a jwt_value_t object representing the value to get
 * @return JWT_VALUE_ERR_NONE on success, one of the jwt_value_error_t return
 *  on error. Also, the relevant value.*_val will be set on success.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_builder_claim_get(jwt_builder_t *builder, jwt_value_t
					*value);

/**
 * @brief Delete a header from a builder object
 *
 * @param builder Pointer to a builder object
 * @param claim Name of the claim delete
 * @return JWT_VALUE_ERR_NONE on success, one of the jwt_value_error_t return
 *  on error.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_builder_claim_del(jwt_builder_t *builder, const char
					*claim);

/**
 * @brief Disable, or enable and set the ``nbf`` or ``exp`` time offsets
 *
 * The time offset is in seconds and will be added to ``now`` when a token is
 * created. Negative values are not allowed. Setting the secs to 0 or less will
 * disable adding the specified claim to the token.
 *
 * @param builder Pointer to a builder object
 * @param claim One of JWT_CLAIM_NBF or JWT_CLAIM_EXP
 * @param secs Seconds of offset to add to ``now`` when generating the
 *  specified claim
 * @return 0 on success, any other value for an error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_builder_time_offset(jwt_builder_t *builder, jwt_claims_t claim,
			    time_t secs);

/**
 * @}
 * @noop jwt_claims_builder_grp
 */

/**
 * @defgroup jwt_claims_checker_grp Checker Functions
 *
 * @brief Get, set, and delete the claims a checker validates
 *
 * For a checker object, claims will be used to verify the token. This
 * verification is very simplistic and only supports standards-defined
 * claims like ``nbf``, ``iss``, etc. Even for some of these, LibJWT can
 * only perform simple time or string comparison. For example, if you wanted
 * to accept tokens from multiple issuers, you would need to handle that
 * yourself, most likely in a callback.
 *
 * This is a list of the claims that LibJWT can check on its own, and the
 * method that is used to decide success:
 *
 * Claim   | Type            | Comparison for Validation
 * ------- | --------------- | -----------------------------
 * ``exp`` | Timestamp       | ``exp`` > (now + leeway)
 * ``nbf`` | Timestamp       | ``nbf`` <= (now - leeway)
 * ``iss`` | String          | !strcmp(``iss``, ``userval``)
 * ``aud`` | String or Array | ``userval`` equals ``aud``, or is among its elements
 * ``sub`` | String          | !strcmp(``sub``, ``userval``)
 *
 * @note ``exp`` and ``nbf`` are "validate if present": the check only fails a
 * token when the claim @b is present and does not satisfy the comparison
 * above. A token that @b omits it passes, so enabling ``JWT_CLAIM_EXP`` does
 * @b not by itself require that a token carry an ``exp``. One whose value is
 * not an integer is present and fails, a JSON null included (before 3.8.0,
 * json-c read a null one as absent and passed it). A value pinned with
 * jwt_checker_claim_set() (``iss``, ``aud`` or ``sub``) is different: the
 * claim must be present @b and match, so a token that omits it fails. To
 * reject tokens lacking any other claim, use jwt_checker_require().
 *
 * @note An @rfc{7797} unencoded (``"b64":false``) payload carries no claims
 * (@rfc{7797,7}) and is checked as an empty set: it passes ``exp`` and
 * ``nbf``, but fails any pinned value, required claim or ``jti`` check (see
 * jwt_checker_verify()).
 *
 * @note Per @rfc{7519,4.1.3}, ``aud`` may be a single string or an array of
 * strings; the token is accepted when your configured audience matches the
 * string or appears among the array elements.
 *
 * @note Besides ``alg``, the checker object itself evaluates only the ``crit``
 * and ``b64`` header parameters and, when configured to, ``typ``
 * (jwt_checker_expect_typ()), ``kid`` (keyring lookup) and an embedded
 * ``jwk``. Anything else you need to do there can be done in a callback with
 * the jwt_t.
 *
 * @{
 */

/**
 * @brief Get the value of a validation claim
 *
 * @param checker Pointer to a checker object
 * @param type One of JWT_CLAIM_ISS, JWT_CLAIM_AUD, or JWT_CLAIM_SUB
 * @return A string representation of the claim, or NULL if it isn't set
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwt_checker_claim_get(jwt_checker_t *checker, jwt_claims_t type);

/**
 * @brief Set the value of a validation claim
 *
 * @param checker Pointer to a checker object
 * @param type One of JWT_CLAIM_ISS, JWT_CLAIM_AUD, or JWT_CLAIM_SUB
 * @param value A string to set as the new value of the validation
 * @return 0 on success, any other value is an error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_claim_set(jwt_checker_t *checker, jwt_claims_t type,
			  const char *value);

/**
 * @brief Delete the value of a validation claim
 *
 * @param checker Pointer to a checker object
 * @param type One of JWT_CLAIM_ISS, JWT_CLAIM_AUD, or JWT_CLAIM_SUB
 * @return 0 on success, any other value is an error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_claim_del(jwt_checker_t *checker, jwt_claims_t type);

/**
 * @brief Setup the exp or nbf claim leeway values
 *
 * This allows you to set a leeway for exp and nbf claims to account for any
 * skew. The value is in seconds.
 *
 * To disable either one, set the secs to -1.
 *
 * @param checker Pointer to a checker object
 * @param claim One of JWT_CLAIM_NBF or JWT_CLAIM_EXP
 * @param secs The number of seconds of leeway to account for being valid
 * @return 0 on success, any other value is an error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_checker_time_leeway(jwt_checker_t *checker, jwt_claims_t claim,
			    time_t secs);

/**
 * @}
 * @noop jwt_claims_checker_grp
 */

/**
 * @defgroup jwt_object_grp JWT Functions
 *
 * @brief Get and set claims and headers on a jwt_t
 *
 * A @ref jwt_t is never created by the application. LibJWT passes one to a
 * builder or checker callback, while the token is being generated or
 * verified, and jwt_checker_verified_jwt() returns the token a checker
 * accepted.
 *
 * For most usage, setting values in the builder object is enough to provide
 * all the information you would like set in a JWT token. However, if some
 * information is dynamic, meaning it is only known at the time the token is
 * created, then you can provide this during the builder callback on the jwt_t
 * object.
 *
 * When verifying a token, the checker callback must not modify the jwt_t
 * object at all, since LibJWT's own checks that follow see the change (see
 * jwt_checker_setcb()). Access to the jwt_t is provided only to allow
 * additional validation beyond LibJWT's internal checks.
 * @{
 */

/**
 * @brief Set a value in the header of a JWT
 *
 * @param jwt Pointer to a jwt_t token: the one passed to a builder callback
 *  (jwt_builder_setcb()). A checker's token is read-only (see
 *  jwt_checker_setcb() and jwt_checker_verified_jwt()).
 * @param value A jwt_value_t structure with relevant actions filled in
 * @return A jwt_value_error_t value, JWT_VALUE_ERR_NONE being success. The
 *  value.error field will match this return value.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_header_set(jwt_t *jwt, jwt_value_t *value);

/**
 * @brief Get a value from the header of a JWT
 *
 * @param jwt Pointer to a jwt_t token: the one passed to a builder or checker
 *  callback, or the one jwt_checker_verified_jwt() returns
 * @param value A jwt_value_t structure with relevant actions filled in
 * @return A jwt_value_error_t value, JWT_VALUE_ERR_NONE being success. The
 *  value.error field will match this return value.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_header_get(jwt_t *jwt, jwt_value_t *value);

/**
 * @brief Delete a value from the header of a JWT
 *
 * @param jwt Pointer to a jwt_t token: the one passed to a builder callback
 *  (jwt_builder_setcb()). A checker's token is read-only (see
 *  jwt_checker_setcb() and jwt_checker_verified_jwt()).
 * @param header The name of the header to delete, or NULL to clear the entire
 *  header
 * @return A jwt_value_error_t value, JWT_VALUE_ERR_NONE being success.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_header_del(jwt_t *jwt, const char *header);

/**
 * @brief Set a value in the claims of a JWT
 *
 * @param jwt Pointer to a jwt_t token: the one passed to a builder callback
 *  (jwt_builder_setcb()). A checker's token is read-only (see
 *  jwt_checker_setcb() and jwt_checker_verified_jwt()).
 * @param value A jwt_value_t structure with relevant actions filled in
 * @return A jwt_value_error_t value, JWT_VALUE_ERR_NONE being success. The
 *  value.error field will match this return value.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_claim_set(jwt_t *jwt, jwt_value_t *value);

/**
 * @brief Get a value from the claims of a JWT
 *
 * @param jwt Pointer to a jwt_t token: the one passed to a builder or checker
 *  callback, or the one jwt_checker_verified_jwt() returns
 * @param value A jwt_value_t structure with relevant actions filled in
 * @return A jwt_value_error_t value, JWT_VALUE_ERR_NONE being success. The
 *  value.error field will match this return value.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_claim_get(jwt_t *jwt, jwt_value_t *value);

/**
 * @brief Delete a value from the claims of a JWT
 *
 * @param jwt Pointer to a jwt_t token: the one passed to a builder callback
 *  (jwt_builder_setcb()). A checker's token is read-only (see
 *  jwt_checker_setcb() and jwt_checker_verified_jwt()).
 * @param claim The name of the claim to delete, or NULL to clear all claims
 * @return A jwt_value_error_t value, JWT_VALUE_ERR_NONE being success.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_value_error_t jwt_claim_del(jwt_t *jwt, const char *claim);

/**
 * @brief Set the "cnf" (confirmation) claim to a key thumbprint
 *
 * @rfc{7800} @rfc{9449,6}
 *
 * Sets @c "cnf" to a single @c "jkt" member holding the RFC 7638 SHA-256 JWK
 * thumbprint of @p key (the DPoP confirmation method). Any existing @c "cnf"
 * is replaced, so the object always carries exactly one confirmation member.
 *
 * @param builder Pointer to a builder object
 * @param key The proof-of-possession public key to bind the token to
 * @return 0 on success, non-zero on error (including a key in error, which
 *  has no thumbprint)
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_setcnf_jkt(jwt_builder_t *builder, const jwk_item_t *key);

/**
 * @brief Set the "cnf" (confirmation) claim to an embedded JWK
 *
 * @rfc{7800,3.2}
 *
 * Sets @c "cnf" to a single @c "jwk" member holding the public JWK of @p key.
 * Only public parameters are embedded: the public form of the key, as
 * jwks_item_export() gives it. Any existing @c "cnf" is replaced.
 *
 * @note A key in error is refused, which includes a public key the active
 * crypto backend cannot load (it has no thumbprint, e.g. an ``"AKP"`` public
 * key in a build without ML-DSA). Before 3.6.3 a key in error was embedded as
 * it was loaded, and one whose ``kty`` was not recognised was embedded whole,
 * private members included (GHSA-4jp4-6w6j-ff4q).
 *
 * @param builder Pointer to a builder object
 * @param key The proof-of-possession public key to embed
 * @return 0 on success, non-zero on error (including a key in error)
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_setcnf_jwk(jwt_builder_t *builder, const jwk_item_t *key);

/**
 * @brief Set the "cnf" (confirmation) claim to a single string member
 *
 * @rfc{7800}
 *
 * Sets @c "cnf" to a single member named @p member with string value @p value
 * -- e.g. @c "kid" (RFC 7800), @c "x5t#S256" (RFC 8705 mTLS), or @c "jku". Any
 * existing @c "cnf" is replaced, so the object always carries exactly one
 * confirmation member.
 *
 * @param builder Pointer to a builder object
 * @param member The confirmation member name (e.g. @c "kid", @c "x5t#S256")
 * @param value The member's string value
 * @return 0 on success, non-zero on error
 * @since 3.6.0
 */
JWT_EXPORT
int jwt_builder_setcnf(jwt_builder_t *builder, const char *member,
		       const char *value);

/**
 * @brief Read a string-valued "cnf" (confirmation) member from a token
 *
 * @rfc{7800}
 *
 * Returns the value of @c cnf.@p member (e.g. @c "jkt", @c "kid",
 * @c "x5t#S256") of a token. A verifier can call it on the @ref jwt_t that
 * jwt_checker_verified_jwt() returns once jwt_checker_verify() returns 0, to
 * confirm a presented proof-of-possession key against a verified value, or in
 * its jwt_checker_setcb() callback, where, as with anything the callback
 * reads, the value counts as verified only once jwt_checker_verify() returns
 * 0.
 *
 * @param jwt Pointer to a jwt_t token
 * @param member The confirmation member name to read
 * @return A newly allocated, nil-terminated string the caller must free with
 *   free(), or NULL if @c cnf or the member is absent or not a string
 * @since 3.6.0
 */
JWT_EXPORT
char *jwt_get_cnf(const jwt_t *jwt, const char *member);

/**
 * @brief Compute a base64url token hash (full digest)
 *
 * @rfc{9449,4.1}
 *
 * Returns @c base64url(SHA-x(@p value)) over the @em full digest. This is the
 * DPoP @c "ath" (access token hash): bind a DPoP proof to an access token with
 * @c jwt_token_hash(access_token, ::JWK_THUMBPRINT_SHA256) and set the result as
 * the proof's @c "ath" claim (RFC 9449 pins SHA-256). It is also the generic
 * "hash this string and base64url it" helper.
 *
 * @param value The string to hash (e.g. the access token), nil-terminated
 * @param alg The digest to use (see @ref jwk_thumbprint_alg_t); RFC 9449 @c ath
 *   uses @ref JWK_THUMBPRINT_SHA256
 * @return A newly allocated, nil-terminated base64url string the caller must
 *   free with free(), or NULL on error
 * @since 3.6.0
 */
JWT_EXPORT
char *jwt_token_hash(const char *value, jwk_thumbprint_alg_t alg);

/**
 * @brief Compute a base64url token hash (left half of the digest)
 *
 * Returns @c base64url(left-half(SHA-x(@p value))), where the digest width is
 * the one the JWS algorithm @p alg signs with (HS/RS/ES/PS-256 -> SHA-256, -384
 * -> SHA-384, -512 and EdDSA -> SHA-512). This is the OpenID Connect @c "at_hash"
 * and @c "c_hash" construction (OIDC Core 3.1.3.6 / 3.3.2.11): take the
 * left-most half of the hash @em bytes before base64url. Distinct from
 * jwt_token_hash(), which uses the full digest and is keyed to a hash selector.
 *
 * @param value The string to hash (an access token or authorization code)
 * @param alg The signing ::jwt_alg_t whose hash width is used
 * @return A newly allocated, nil-terminated base64url string the caller must
 *   free with free(), or NULL on error (including an @p alg with no SHA-2 width)
 * @since 3.6.0
 */
JWT_EXPORT
char *jwt_token_hash_half(const char *value, jwt_alg_t alg);

/**
 * @}
 * @noop jwt_object_grp
 */

/**
 * @}
 * @noop jwt_claims_grp
 */

/**
 * @defgroup jwt_alg_grp Algorithms
 *
 * @brief Convert between algorithm types and their string names
 *
 * Utility functions to convert between string and type for ``alg``
 * @{
 */

/**
 * Convert alg type to it's string representation.
 *
 * Returns a string that matches the alg type provided.
 *
 * @param alg A valid jwt_alg_t specifier.
 * @returns Returns a string (e.g. "RS256") matching the alg or NULL for
 *     invalid alg.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwt_alg_str(jwt_alg_t alg);

/**
 * Convert alg string to type.
 *
 * Returns an alg type based on the string representation.
 *
 * @rfc{7518,3.1}
 *
 * @param alg A valid string for algorithm type (e.g. "RS256").
 * @returns Returns a @ref jwt_alg_t matching the string
 *  or @ref JWT_ALG_INVAL if no  matches were found.
 *
 * @note This only works for algorithms that LibJWT supports or knows about.
 * @since 3.0.0
 */
JWT_EXPORT
jwt_alg_t jwt_str_alg(const char *alg);

/**
 * Convert a JWE key management alg type to its string representation.
 *
 * @param alg A valid jwe_key_alg_t specifier.
 * @returns Returns a string (e.g. "RSA-OAEP") matching the alg or NULL for
 *     an invalid alg.
 * @since 3.4.0
 */
JWT_EXPORT
const char *jwe_alg_str(jwe_key_alg_t alg);

/**
 * Convert a JWE key management alg string to type.
 *
 * @rfc{7518,4.1}
 *
 * @param alg A valid string for a JWE key management algorithm (e.g. "A128KW").
 * @returns Returns a @ref jwe_key_alg_t matching the string or
 *  @ref JWE_ALG_INVAL if no matches were found.
 * @since 3.4.0
 */
JWT_EXPORT
jwe_key_alg_t jwe_str_alg(const char *alg);

/**
 * Convert a JWE content encryption enc type to its string representation.
 *
 * @param enc A valid jwe_enc_t specifier.
 * @returns Returns a string (e.g. "A256GCM") matching the enc or NULL for
 *     an invalid enc.
 * @since 3.4.0
 */
JWT_EXPORT
const char *jwe_enc_str(jwe_enc_t enc);

/**
 * Convert a JWE content encryption enc string to type.
 *
 * @rfc{7518,5.1}
 *
 * @param enc A valid string for a JWE content encryption algorithm
 *  (e.g. "A256GCM").
 * @returns Returns a @ref jwe_enc_t matching the string or
 *  @ref JWE_ENC_INVAL if no matches were found.
 * @since 3.4.0
 */
JWT_EXPORT
jwe_enc_t jwe_str_enc(const char *enc);

/**
 * @}
 * @noop jwt_alg_grp
 */

/**
 * @}
 * @noop jwt_grp
 */

/**
 * @defgroup jwe_grp JSON Web Encryption
 *
 * @brief Create and consume JSON Web Encryption (JWE) tokens
 *
 * JWE support is built around two objects that parallel the JWS
 * @ref jwt_builder_t / @ref jwt_checker_t pair but are intentionally
 * distinct types: a JWE is structurally and cryptographically different from
 * a JWS, and keeping the types separate prevents accidentally treating one as
 * the other.
 *
 * Unlike JWS, JWE requires two algorithms: a key management algorithm
 * (@ref jwe_key_alg_t, the ``"alg"`` header) that produces or recovers the
 * Content Encryption Key (CEK), and a content encryption algorithm
 * (@ref jwe_enc_t, the ``"enc"`` header) that authenticates and encrypts the
 * payload with that CEK.
 *
 * Both the Compact Serialization and the JSON Serialization are supported
 * (@ref jwe_serialization_t). The General JSON Serialization carries one or
 * more recipients (@ref jwe_builder_add_recipient): the plaintext is encrypted
 * once with a single CEK and each recipient wraps that CEK independently, so
 * any recipient's key can decrypt the token.
 *
 * @rfc{7516}
 * @{
 */

/**
 * @defgroup jwe_builder_grp Builder
 *
 * @brief Create and encrypt JWE tokens
 *
 * Creating a JWE token mirrors the JWS builder: create a jwe_builder_t,
 * configure it with a recipient key plus a key management (``"alg"``) and
 * content encryption (``"enc"``) algorithm, then generate encrypted tokens.
 * @{
 */

/**
 * @brief Opaque JWE Builder (encryption) object
 * @since 3.4.0
 */
typedef struct jwe_builder jwe_builder_t;

/**
 * @brief Opaque JWE recipient handle
 *
 * Returned by @ref jwe_builder_add_recipient to address one recipient of a
 * General JSON Serialization. The handle is borrowed: it is owned by the
 * builder and valid until the builder is freed; do not free it directly.
 *
 * @rfc{7516,7.2.1}
 * @since 3.4.0
 */
typedef struct jwe_recipient jwe_recipient_t;

/**
 * @brief Create a new JWE builder instance
 *
 * @return Pointer to a JWE builder object on success, NULL on failure
 * @since 3.4.0
 */
JWT_EXPORT
jwe_builder_t *jwe_builder_new(void);

/**
 * @brief Free a previously created JWE builder object
 *
 * @param builder Pointer to a JWE builder object
 * @since 3.4.0
 */
JWT_EXPORT
void jwe_builder_free(jwe_builder_t *builder);

#if defined(__GNUC__) || defined(__clang__) || defined(_DOXYGEN)
/**
 * @brief Helper to free a JWE builder and set the pointer to NULL
 * @param builder Pointer to a pointer for a jwe_builder_t object
 * @since 3.4.0
 */
static inline void jwe_builder_freep(jwe_builder_t **builder) {
	if (builder) {
		jwe_builder_free(*builder);
		*builder = NULL;
	}
}
/**
 * @brief A jwe_builder_t pointer that is freed automatically at scope exit
 *
 * Declares a jwe_builder_t pointer carrying the GCC/Clang ``cleanup``
 * attribute so jwe_builder_free() is invoked on it automatically when the
 * variable goes out of scope. Initialize it where you declare it.
 *
 * @since 3.4.0
 */
#define jwe_builder_auto_t jwe_builder_t \
	__attribute__((cleanup(jwe_builder_freep)))
#endif

/**
 * @brief Check error state of a JWE builder object
 * @param builder Pointer to a JWE builder object
 * @return 0 if no errors exist, non-zero otherwise
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_error(const jwe_builder_t *builder);

/**
 * @brief Get the error message contained in a JWE builder object
 * @param builder Pointer to a JWE builder object
 * @return Pointer to the error message string (empty if none). Never NULL.
 * @since 3.4.0
 */
JWT_EXPORT
const char *jwe_builder_error_msg(const jwe_builder_t *builder);

/**
 * @brief Clear error state in a JWE builder object
 * @param builder Pointer to a JWE builder object
 * @since 3.4.0
 */
JWT_EXPORT
void jwe_builder_error_clear(jwe_builder_t *builder);

/**
 * @brief Set the key and algorithms for a JWE builder
 *
 * A key that is in error (jwks_item_error()) is refused, and the builder keeps
 * the key it has, as for jwt_builder_setkey().
 *
 * @param builder Pointer to a JWE builder object
 * @param alg The JWE key management algorithm (``"alg"`` header)
 * @param enc The JWE content encryption algorithm (``"enc"`` header)
 * @param key The recipient key (a JWK) used for key management (one in
 *  error is refused)
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_setkey(jwe_builder_t *builder, jwe_key_alg_t alg,
		       jwe_enc_t enc, const jwk_item_t *key);

/**
 * @brief Set the ECDH-ES PartyUInfo / PartyVInfo
 *
 * For ECDH-ES key agreement (@ref JWE_ALG_ECDH_ES and the ``+A*KW``
 * variants), these optional octet strings are bound into the Concat KDF and
 * emitted as the ``"apu"`` and ``"apv"`` header parameters. They have no
 * effect for non-ECDH-ES algorithms. Pass NULL (with length 0) to leave one
 * unset. Calling this again replaces any previous values.
 *
 * @param builder Pointer to a JWE builder object
 * @param apu PartyUInfo octets, or NULL
 * @param apu_len Length of @p apu in bytes
 * @param apv PartyVInfo octets, or NULL
 * @param apv_len Length of @p apv in bytes
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_set_partyinfo(jwe_builder_t *builder,
			      const unsigned char *apu, size_t apu_len,
			      const unsigned char *apv, size_t apv_len);

/**
 * @brief Add a recipient to a General JSON Serialization JWE
 *
 * The plaintext is encrypted once with a single CEK; each recipient wraps or
 * encrypts that same CEK independently with its own key management algorithm
 * and key. The first recipient may equivalently be configured with
 * @ref jwe_builder_setkey; this call appends further ones. Adding more than one
 * recipient forces @ref JWE_FORMAT_JSON_GENERAL.
 *
 * The shared content encryption algorithm (``"enc"``) must be set via
 * @ref jwe_builder_setkey. ``dir`` and ECDH-ES Direct (@ref JWE_ALG_ECDH_ES)
 * dictate the CEK from the key, so they cannot be combined with any other
 * recipient.
 *
 * @param builder Pointer to a JWE builder object
 * @param alg The recipient's key management algorithm (``"alg"`` header)
 * @param key The recipient's key (a JWK; one in error is refused)
 * @return A borrowed recipient handle (owned by the builder, valid until it is
 *  freed) on success, or NULL on error (with the error set in the builder)
 *
 * @rfc{7516,7.2.1}
 * @since 3.4.0
 */
JWT_EXPORT
jwe_recipient_t *jwe_builder_add_recipient(jwe_builder_t *builder,
					   jwe_key_alg_t alg,
					   const jwk_item_t *key);

/**
 * @brief Set the ECDH-ES PartyUInfo / PartyVInfo for one recipient
 *
 * The per-recipient equivalent of @ref jwe_builder_set_partyinfo, addressing
 * the recipient identified by @p recipient. Has no effect for non-ECDH-ES
 * algorithms. Pass NULL (with length 0) to leave one unset.
 *
 * @param recipient A recipient handle from @ref jwe_builder_add_recipient
 * @param apu PartyUInfo octets, or NULL
 * @param apu_len Length of @p apu in bytes
 * @param apv PartyVInfo octets, or NULL
 * @param apv_len Length of @p apv in bytes
 * @return 0 on success, non-zero otherwise
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_recipient_set_partyinfo(jwe_recipient_t *recipient,
				const unsigned char *apu, size_t apu_len,
				const unsigned char *apv, size_t apv_len);

/**
 * @brief Add a parameter to one recipient's unprotected header
 *
 * Adds an application-defined member to the per-recipient (unprotected) header
 * emitted for @p recipient. @p value_json is parsed as JSON (see
 * @ref jwe_builder_add_protected_json). The library-managed names
 * (``alg``/``enc``/``epk``/``apu``/``apv``) and a duplicate name are rejected;
 * the same name must not also appear in the protected or shared unprotected
 * header (@rfc{7516,7.2.1}).
 *
 * @param recipient A recipient handle from @ref jwe_builder_add_recipient
 * @param key The header parameter name
 * @param value_json The parameter value as a JSON fragment
 * @return 0 on success, non-zero otherwise
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_recipient_add_header_json(jwe_recipient_t *recipient, const char *key,
				  const char *value_json);

/**
 * @brief Select the serialization @ref jwe_builder_generate produces
 *
 * The default is @ref JWE_FORMAT_COMPACT (the five-part string). Selecting
 * @ref JWE_FORMAT_JSON_FLAT or @ref JWE_FORMAT_JSON_GENERAL produces the
 * Flattened or General JSON Serialization respectively. The JSON
 * serializations are required to carry a shared unprotected header
 * (@ref jwe_builder_add_unprotected_json), a per-recipient header, or a JWE
 * AAD member (@ref jwe_builder_set_aad); the Compact Serialization supports
 * none of these.
 *
 * @param builder Pointer to a JWE builder object
 * @param format The serialization to emit
 * @return 0 on success, non-zero otherwise with error set in the builder
 *
 * @rfc{7516,7}
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_set_format(jwe_builder_t *builder, jwe_serialization_t format);

/**
 * @brief Add a parameter to the JWE Protected Header
 *
 * Adds an application-defined member to the integrity-protected JWE header
 * (the ``protected`` member of the JSON serializations, and part of the AAD).
 * The library sets ``"enc"`` (and, for the Compact Serialization, ``"alg"``
 * and the ECDH-ES parameters) itself; those reserved names are rejected here.
 *
 * @p value_json is parsed as JSON, so a string value must include its quotes
 * (the four-byte fragment quote-p-r-o-d-quote for the string @c prod); objects,
 * arrays, numbers and booleans are accepted as written. A bare ``null`` is
 * refused (the json-c backend cannot store one, so both backends refuse it
 * alike). The same parameter name must not also appear in the shared
 * unprotected or any per-recipient header (@rfc{7516,7.2.1}).
 *
 * @param builder Pointer to a JWE builder object
 * @param key The header parameter name
 * @param value_json The parameter value as a JSON fragment
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_add_protected_json(jwe_builder_t *builder, const char *key,
				   const char *value_json);

/**
 * @brief Add a parameter to the shared JWE Unprotected Header
 *
 * Adds an application-defined member to the shared (not integrity-protected)
 * JWE header, emitted as the ``unprotected`` member of the JSON
 * serializations. Only the JSON serializations can carry it. @p value_json is
 * parsed as JSON (see @ref jwe_builder_add_protected_json). The same parameter
 * name must not also appear in the protected or any per-recipient header.
 *
 * @param builder Pointer to a JWE builder object
 * @param key The header parameter name
 * @param value_json The parameter value as a JSON fragment
 * @return 0 on success, non-zero otherwise with error set in the builder
 *
 * @rfc{7516,7.2.1}
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_add_unprotected_json(jwe_builder_t *builder, const char *key,
				     const char *value_json);

/**
 * @brief Set the JWE Additional Authenticated Data
 *
 * Sets the optional application AAD emitted as the ``aad`` member of the JSON
 * serializations. It is authenticated (bound into the AEAD tag) but not
 * encrypted. Per @rfc{7516,5.1} the AEAD AAD becomes
 * ``ASCII(BASE64URL(protected)) || '.' || BASE64URL(aad)``. Only the JSON
 * serializations can carry it. Pass NULL (with length 0) to clear it.
 *
 * @param builder Pointer to a JWE builder object
 * @param aad The AAD octets, or NULL
 * @param aad_len Length of @p aad in bytes
 * @return 0 on success, non-zero otherwise with error set in the builder
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_builder_set_aad(jwe_builder_t *builder, const unsigned char *aad,
			size_t aad_len);

/**
 * @brief Set the PBES2 iteration count
 *
 * Sets the PBKDF2 iteration count (the ``p2c`` header parameter) used by the
 * ``PBES2-*`` password-based key-management algorithms. Pass 0 to use the
 * library default. A higher count increases resistance to password guessing at
 * the cost of more work per encrypt/decrypt; it has no effect on non-PBES2
 * algorithms. On decrypt the library enforces a hard maximum on an
 * attacker-supplied ``p2c`` regardless of this setting.
 *
 * @param builder Pointer to a JWE builder object
 * @param p2c The PBKDF2 iteration count, or 0 for the library default
 * @return 0 on success, non-zero otherwise
 * @since 3.6.0
 */
JWT_EXPORT
int jwe_builder_setpbes2(jwe_builder_t *builder, unsigned int p2c);

/**
 * @brief Encrypt a plaintext into a JWE
 *
 * Produces a JWE using the key and algorithms configured with
 * @ref jwe_builder_setkey. The serialization is the Compact Serialization (a
 * five-part string) unless changed with @ref jwe_builder_set_format.
 *
 * @param builder Pointer to a JWE builder object
 * @param plaintext The bytes to encrypt
 * @param plaintext_len Length of @p plaintext in bytes
 * @return A newly allocated, nil-terminated JWE string the caller must free,
 *  or NULL on error (with the error set in the builder)
 * @since 3.4.0
 */
JWT_EXPORT
char *jwe_builder_generate(jwe_builder_t *builder,
			   const unsigned char *plaintext,
			   size_t plaintext_len);

/**
 * @}
 * @noop jwe_builder_grp
 */

/**
 * @defgroup jwe_checker_grp Checker
 *
 * @brief Decrypt and authenticate JWE tokens
 *
 * Consuming a JWE token mirrors the JWS checker: create a jwe_checker_t,
 * configure it with the key and the expected algorithms, then decrypt and
 * authenticate tokens.
 * @{
 */

/**
 * @brief Opaque JWE Checker (decryption) object
 * @since 3.4.0
 */
typedef struct jwe_checker jwe_checker_t;

/**
 * @brief Create a new JWE checker instance
 *
 * @return Pointer to a JWE checker object on success, NULL on failure
 * @since 3.4.0
 */
JWT_EXPORT
jwe_checker_t *jwe_checker_new(void);

/**
 * @brief Free a previously created JWE checker object
 *
 * @param checker Pointer to a JWE checker object
 * @since 3.4.0
 */
JWT_EXPORT
void jwe_checker_free(jwe_checker_t *checker);

#if defined(__GNUC__) || defined(__clang__) || defined(_DOXYGEN)
/**
 * @brief Helper to free a JWE checker and set the pointer to NULL
 * @param checker Pointer to a pointer for a jwe_checker_t object
 * @since 3.4.0
 */
static inline void jwe_checker_freep(jwe_checker_t **checker) {
	if (checker) {
		jwe_checker_free(*checker);
		*checker = NULL;
	}
}
/**
 * @brief A jwe_checker_t pointer that is freed automatically at scope exit
 *
 * Declares a jwe_checker_t pointer carrying the GCC/Clang ``cleanup``
 * attribute so jwe_checker_free() is invoked on it automatically when the
 * variable goes out of scope. Initialize it where you declare it.
 *
 * @since 3.4.0
 */
#define jwe_checker_auto_t jwe_checker_t \
	__attribute__((cleanup(jwe_checker_freep)))
#endif

/**
 * @brief Check error state of a JWE checker object
 * @param checker Pointer to a JWE checker object
 * @return 0 if no errors exist, non-zero otherwise
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_checker_error(const jwe_checker_t *checker);

/**
 * @brief Get the error message contained in a JWE checker object
 * @param checker Pointer to a JWE checker object
 * @return Pointer to the error message string (empty if none). Never NULL.
 * @since 3.4.0
 */
JWT_EXPORT
const char *jwe_checker_error_msg(const jwe_checker_t *checker);

/**
 * @brief Clear error state in a JWE checker object
 * @param checker Pointer to a JWE checker object
 * @since 3.4.0
 */
JWT_EXPORT
void jwe_checker_error_clear(jwe_checker_t *checker);

/**
 * @brief Set the key and algorithms for a JWE checker
 *
 * A key that is in error (jwks_item_error()) is refused, and the checker keeps
 * the key it has, as for jwt_checker_setkey().
 *
 * @param checker Pointer to a JWE checker object
 * @param alg The expected JWE key management algorithm (``"alg"`` header)
 * @param enc The expected JWE content encryption algorithm (``"enc"`` header)
 * @param key The key (a JWK) used to recover the CEK (one in error is
 *  refused)
 * @return 0 on success, non-zero otherwise with error set in the checker
 * @since 3.4.0
 */
JWT_EXPORT
int jwe_checker_setkey(jwe_checker_t *checker, jwe_key_alg_t alg,
		       jwe_enc_t enc, const jwk_item_t *key);

/**
 * @brief Decrypt and authenticate a Compact Serialization JWE
 *
 * Parses the five-part token, recovers the CEK using the configured key and
 * algorithms (@ref jwe_checker_setkey), and verifies the authentication tag.
 *
 * A protected ``crit`` or ``zip`` header whose value is JSON null is present,
 * and of the wrong type, with either JSON backend: it fails the token (before
 * 3.8.0, json-c read it as absent and decrypted the token).
 *
 * @param checker Pointer to a JWE checker object
 * @param token A nil-terminated compact JWE string
 * @param plaintext_len If non-NULL, set to the length of the returned
 *  plaintext on success
 * @return A newly allocated buffer of decrypted plaintext the caller must
 *  free, or NULL on error (with the error set in the checker). The buffer is
 *  nil-terminated for convenience, but @p plaintext_len gives the true length.
 * @since 3.4.0
 */
JWT_EXPORT
unsigned char *jwe_checker_decrypt(jwe_checker_t *checker, const char *token,
				   size_t *plaintext_len);

/**
 * @brief Decrypt and authenticate a JWE in any serialization
 *
 * Like @ref jwe_checker_decrypt, but auto-detects the serialization: a token
 * beginning with ``{`` is parsed as a JSON Serialization (Flattened or
 * General), otherwise as the Compact Serialization. For a General JWE the
 * checker selects the recipient matching its configured key and algorithm.
 *
 * A member whose value is JSON null is present, with either JSON backend: a
 * null ``crit`` or ``zip`` header, or a null ``protected``, ``unprotected``,
 * ``recipients``, ``header``, ``aad`` or ``encrypted_key`` member, is of the
 * wrong type and fails the token, and a null header parameter counts in the
 * rule that the protected, shared and per-recipient headers be disjoint
 * (@rfc{7516,7.2.1}). Otherwise, a null parameter in the shared or
 * per-recipient header is merged like any other, and the token decrypts.
 * Before 3.8.0, json-c read such a member as absent, and failed a token with a
 * null parameter in the shared or per-recipient header with an allocation
 * error.
 *
 * @param checker Pointer to a JWE checker object
 * @param token A nil-terminated JWE string (compact or JSON)
 * @param plaintext_len If non-NULL, set to the length of the returned
 *  plaintext on success
 * @return A newly allocated, nil-terminated buffer of decrypted plaintext the
 *  caller must free, or NULL on error (with the error set in the checker)
 *
 * @rfc{7516,7}
 * @since 3.4.0
 */
JWT_EXPORT
unsigned char *jwe_checker_decrypt_all(jwe_checker_t *checker,
				       const char *token, size_t *plaintext_len);

/**
 * @brief Get the JWE AAD recovered from a JSON-serialized token
 *
 * After a successful @ref jwe_checker_decrypt_all on a JSON Serialization that
 * carried an ``aad`` member, returns the authenticated application AAD octets.
 * Returns NULL if the last token had no AAD member (or was compact). The
 * returned buffer is owned by the checker and valid until the next decrypt or
 * until the checker is freed.
 *
 * @param checker Pointer to a JWE checker object
 * @param aad_len If non-NULL, set to the length of the returned AAD in bytes
 * @return Pointer to the AAD octets, or NULL if none
 * @since 3.4.0
 */
JWT_EXPORT
const unsigned char *jwe_checker_get_aad(const jwe_checker_t *checker,
					 size_t *aad_len);

/**
 * @}
 * @noop jwe_checker_grp
 */

/**
 * @}
 * @noop jwe_grp
 */

/**
 * @defgroup jwks_grp JSON Web Keys
 *
 * @brief Load and use JSON Web Keys (JWK) and Key Sets (JWKS)
 * @{
 */

/**
 * @defgroup jwks_core_grp JWK Management
 *
 * @brief Create and manage keyrings of JWK and JWKS keys
 *
 * Functions to handle JSON that represents JWK and JWKS for use in validating
 * or signing JWT objects.
 *
 * @note The jwks_create functions are convenience wrappers around the same-named
 *  jwks_load functions. They explicitly create a keyring.
 *
 * @note If you want to create an empty keyring, simply call jwks_create(NULL)
 *
 * @{
 */

/**
 * @brief Create or add to a keyring from a null terminated string
 *
 * This function, and the utility versions, allow you to create a keyring
 * used to verify and/or create JSON Web Tokens. It accepts either single
 * JWK or a JWKS (JSON Web Token Set).
 *
 * If you want to create a new set, then pass NULL as the first argument. If
 * you want to add to an existing keyring, then pass that as the first
 * argument.
 *
 * If non-NULL is returned, you should then check to make sure there
 * is no error with jwks_error(). There may be errors on individual
 * JWK items in the set. You can check if there are any with
 * jwks_error_any(). A JWK in error stays in the keyring, where LibJWT never
 * uses it (see ::jwk_item_t); jwks_item_free_bad() removes those.
 *
 * A private key that also states its public key has to agree with itself:
 * the ``x`` of an ``OKP`` key (@rfc{8037}) must be the public key of its
 * ``d``, and the ``pub`` of an ``AKP`` key (ML-DSA) that of its ``priv``
 * seed. The OpenSSL and GnuTLS backends compare the two, and a key whose
 * public member is another key's is in error ("OKP private key does not
 * match its public key", "AKP private key does not match its public key").
 * So is one whose public member is there but cannot be read (not a string,
 * not base64url, or of the wrong length). A private key without the public
 * member is taken as it is. The MbedTLS backend does not compare them: it
 * keeps ``x`` and ``d`` apart, encrypts to the one and decrypts with the
 * other, and has no EdDSA and no ML-DSA. Nor are ``EC`` and ``RSA`` keys
 * compared: every backend verifies and encrypts with their public members as
 * stated.
 *
 * @note Before 3.6.3 the two members were not compared. Under OpenSSL and
 * GnuTLS a key that stated another key's public member verified with the key
 * of its private member (under OpenSSL it encrypted to that key as well),
 * while its thumbprint (jwks_item_thumbprint()) and its public form were
 * those of the member it stated (GHSA-vmf4-mvgm-7vpv).
 *
 * A document with a ``"keys"`` member is a JWK Set (@rfc{7517,5}): that
 * member must be an array, and one that is not (a JSON null included) sets
 * the error of the set (jwks_error()) and adds no key. A document without one
 * is a single JWK.
 *
 * @note Before 3.8.0 a ``"keys"`` that was not an array gave no key and no
 * error, and with json-c a ``"keys":null`` was read as a single JWK (in error,
 * as it has no ``kty``). An ``"alg":null`` or ``"x5c":null`` was read as
 * absent (with json-c only, before 3.6.3), and so was a private member that
 * was null with json-c; a private member that was not a string loaded the
 * public key with some crypto backends. Each now puts the key in error with
 * every backend (see jwks_item_error()).
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwt_set
 *   to add new keys to it.
 * @param jwk_json_str JSON string representation of a single key
 *   or array of "keys".
 * @return A valid jwt_set_t on success. On failure, either NULL
 *   or a jwt_set_t with error set. NULL generally means ENOMEM.
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_load(jwk_set_t *jwk_set, const char *jwk_json_str);

/**
 * @brief Create or add to a keyring from a string of known length
 *
 * Useful if the string is not null terminated. Otherwise, it works the same
 * as jwks_load().
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwt_set
 *   to add new keys to it.
 * @param jwk_json_str JSON string representation of a single key
 *   or array of "keys".
 * @param len The length of jwk_json_str that represents the key(s) being
 *   read.
 * @return A valid jwt_set_t on success. On failure, either NULL
 *   or a jwt_set_t with error set. NULL generally means ENOMEM.
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_strn(jwk_set_t *jwk_set, const char *jwk_json_str,
			    const size_t len);

/**
 * @brief Create or add to a keyring from a file
 *
 * The JSON will be read from a file on the system. Must be readable by the
 * running process. The end result of this function is the same as jwks_load.
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwt_set
 *   to add new keys to it.
 * @param file_name A file containing a JSON representation of a single key
 *   or array of "keys".
 * @return A valid jwt_set_t on success. On failure, either NULL
 *   or a jwt_set_t with error set. NULL generally means ENOMEM.
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_fromfile(jwk_set_t *jwk_set, const char *file_name);

/**
 * @brief Create or add to a keyring from a FILE pointer
 *
 * The JSON will be read from a FILE pointer. The end result of this function
 * is the same as jwks_load. The FILE pointer must be set to the starting
 * position of the JWK data. This function will read until it reaches EOF or
 * invalid JSON data.
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwt_set
 *   to add new keys to it.
 * @param input A FILE pointer where the JSON representation of a single key
 *   or array of "keys" can be fread() from.
 * @return A valid jwt_set_t on success. On failure, either NULL
 *   or a jwt_set_t with error set. NULL generally means ENOMEM.
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_fromfp(jwk_set_t *jwk_set, FILE *input);

/**
 * @brief Create or add to a keyring from a URL
 *
 * The JSON will be retrieved from a URL. This can be any URL understood by
 * by Libcurl.
 *
 * Example: https://example.com/.well-known/jwks.json
 *
 * @warning You should not have private keys available on public web sites.
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwt_set
 *   to add new keys to it.
 * @param url A string URL to where the JSON representation of a single key
 *   or array of "keys" can be retrieved from. Generally a json file.
 * @param verify Set to non-zero to fully verify the TLS connection
 *   (certificate chain/peer @b and hostname); set to 0 to disable
 *   verification entirely. Non-zero is strongly recommended: hostname
 *   verification on its own is meaningless, so any value >= 1 enables
 *   both peer and host verification. 0 disables all verification and is
 *   insecure (use only for testing).
 * @return A valid jwt_set_t on success. On failure, either NULL
 *   or a jwt_set_t with error set. NULL generally means ENOMEM.
 * @since 3.2.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_fromurl(jwk_set_t *jwk_set, const char *url, int verify);

/**
 * @brief Wrapper around jwks_load() that explicitly creates a new keyring
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_create(const char *jwk_json_str);

/**
 * @brief Wrapper around jwks_load_strn() that explicitly creates a new keyring
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_strn(const char *jwk_json_str, const size_t len);

/**
 * @brief Wrapper around jwks_load_fromfile() that explicitly creates a new
 *  keyring
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_fromfile(const char *file_name);

/**
 * @brief Wrapper around jwks_load_fromfp() that explicitly creates a new
 *  keyring
 * @since 3.0.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_fromfp(FILE *input);

/**
 * @brief Wrapper around jwks_load_fromurl() that explicitly creates a new
 *  keyring
 * @since 3.2.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_fromurl(const char *url, int verify);

/**
 * @brief Configuration for a cached remote JWKS source
 *
 * Passed to jwks_load_fromurl_cached(). All fields may be 0 to take the
 * defaults. @since 3.6.0
 */
typedef struct {
	int verify;	/**< TLS verification: peer + host (0 = insecure)	*/
	int ttl;	/**< Fallback cache lifetime in seconds when the
			 *   server sends no ``Cache-Control: max-age``
			 *   (<= 0 = a built-in default)			*/
	int cooldown;	/**< Minimum seconds between forced (kid-miss)
			 *   refreshes (< 0 = a built-in default)		*/
} jwks_url_config_t;

/**
 * @brief Load a JWKS from a URL with caching, TTL, and conditional refresh
 *
 * A caching wrapper around the network fetch (only with libcurl). The keyring
 * @p jwk_set holds the cache: on the first call it is fetched and stored; on a
 * later call with the same @p jwk_set and @p url the cached keys are returned
 * without a network request while they are still fresh. Freshness comes from
 * the response ``Cache-Control: max-age`` if present, otherwise
 * @ref jwks_url_config_t.ttl. Once stale, a conditional GET (``If-None-Match``
 * with the stored ``ETag``) refreshes the cache; a ``304 Not Modified`` keeps
 * the existing keys.
 *
 * Only ``http`` and ``https`` URLs are accepted (an SSRF guard; unlike
 * jwks_load_fromurl(), which also allows ``file://``). On a refresh failure the
 * previously cached keys are retained and the error is set on the keyring.
 *
 * @param jwk_set An existing cached keyring to reuse, or NULL to create one
 * @param url The JWKS URL (``http``/``https``)
 * @param config Cache configuration, or NULL for the defaults
 * @return The keyring (cached or refreshed), or NULL on allocation failure or
 *  when built without libcurl
 * @since 3.6.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_fromurl_cached(jwk_set_t *jwk_set, const char *url,
				    const jwks_url_config_t *config);

/**
 * @brief Force a refresh of a cached JWKS source (key rotation)
 *
 * Intended for an unknown-``kid`` (key rotation) miss: re-fetch the JWKS even if
 * the cache is still fresh. The refresh is rate-limited by the cooldown
 * configured in jwks_load_fromurl_cached() — within the cooldown window this is
 * a no-op, which bounds outbound requests an attacker could trigger by
 * presenting random ``kid`` values.
 *
 * @param jwk_set A keyring previously populated by jwks_load_fromurl_cached()
 * @return The keyring (possibly refreshed); a keyring with no cache is returned
 *  unchanged
 * @since 3.6.0
 */
JWT_EXPORT
jwk_set_t *jwks_refresh_fromurl(jwk_set_t *jwk_set);

/**
 * @brief Flags controlling how a native key is imported into a keyring
 *
 * Used with the jwks_load_fromkey() and jwks_create_fromkey() family. The
 * input to those functions may be a PEM file, a DER file, or (with
 * ::JWK_KEY_TRY_HMAC) raw bytes treated as an HMAC key, so these flags are
 * named JWK_KEY_* rather than anything PEM-specific.
 * @since 3.4.0
 */
typedef enum {
	JWK_KEY_NONE		= 0x0000,	/**< No options */
	JWK_KEY_GEN_KID		= 0x0001,	/**< Generate a deterministic
						     "kid" (the @rfc{7638} JWK
						     SHA-256 thumbprint) for each
						     imported key */
	JWK_KEY_TRY_HMAC	= 0x0002,	/**< If the input does not parse
						     as a PEM/DER key, treat the
						     raw bytes as an "oct" (HMAC)
						     key */
} jwk_key_flags_t;

/**
 * @brief Create or add to a keyring by importing a native key
 *
 * Import a key that is NOT already in JWK form — a PEM or DER encoded public
 * or private key (RSA, RSA-PSS, EC, or EdDSA), or (with ::JWK_KEY_TRY_HMAC)
 * raw bytes treated as an HMAC key — and convert it into a JWK in the keyring.
 * This is the inverse of jwks_item_pem().
 *
 * As with jwks_load(), pass NULL as @p jwk_set to create a new keyring, or an
 * existing one to add to it. On success you should check jwks_error() and
 * jwks_error_any() as with any other loader.
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwk_set_t to
 *   add the imported key to.
 * @param key A buffer holding a single PEM, DER, or raw key.
 * @param len The length of @p key in bytes.
 * @param flags A bitwise OR of ::jwk_key_flags_t values (or ::JWK_KEY_NONE).
 * @return A valid jwk_set_t on success. On failure, either NULL or a
 *   jwk_set_t with error set. NULL generally means ENOMEM or that the key
 *   could not be parsed.
 * @since 3.4.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_fromkey(jwk_set_t *jwk_set, const char *key,
			     const size_t len, unsigned int flags);

/**
 * @brief Create or add to a keyring by importing a native key from a file
 *
 * Like jwks_load_fromkey(), but reads the key from a file (PEM or DER).
 *
 * @param jwk_set Either NULL to create a new set, or an existing jwk_set_t to
 *   add the imported key to.
 * @param file_name Path to a file holding a single PEM, DER, or raw key.
 * @param flags A bitwise OR of ::jwk_key_flags_t values (or ::JWK_KEY_NONE).
 * @return A valid jwk_set_t on success. On failure, either NULL or a
 *   jwk_set_t with error set.
 * @since 3.4.0
 */
JWT_EXPORT
jwk_set_t *jwks_load_fromkey_file(jwk_set_t *jwk_set, const char *file_name,
				  unsigned int flags);

/**
 * @brief Wrapper around jwks_load_fromkey() that explicitly creates a new
 *  keyring
 * @since 3.4.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_fromkey(const char *key, const size_t len,
			       unsigned int flags);

/**
 * @brief Wrapper around jwks_load_fromkey_file() that explicitly creates a new
 *  keyring
 * @since 3.4.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_fromkey_file(const char *file_name, unsigned int flags);

/**
 * @brief Generate a new key and add it to a keyring as a JWK
 *
 * Generates a fresh key of type @p kty and appends it to @p jwk_set as a new
 * ::jwk_item_t (a private JWK), returning the set. Pass NULL for @p jwk_set to
 * create a new keyring. The generated key is bound to the active crypto backend,
 * so it can be used directly for signing/verifying or JWE.
 *
 * @p param selects the key geometry, interpreted by @p kty (NULL or "" picks a
 * sensible default):
 *  - EC: the curve — ``"P-256"`` (default), ``"P-384"``, ``"P-521"``,
 *    ``"secp256k1"``. With an ``ES*`` @p alg the default is that algorithm's
 *    curve instead (``"P-384"`` for ::JWT_ALG_ES384, ``"secp256k1"`` for
 *    ::JWT_ALG_ES256K, and so on)
 *  - OKP: the curve — ``"Ed25519"`` (default), ``"Ed448"``, ``"X25519"``, ``"X448"``
 *  - RSA: the modulus size in bits — ``"2048"`` (default), ``"3072"``, ``"4096"``.
 *    Anything but a plain decimal number from 2048 to 16384 is an error. A
 *    backend may have a lower maximum
 *  - oct: the key size in bits — ``"256"`` (default), ``"384"``, ``"512"``
 *  - AKP (ML-DSA): ignored (the variant comes from @p alg)
 *
 * @p alg is the JWA discriminator. It is optional for EC/OKP/oct (it stamps the
 * JWK ``"alg"``), distinguishes RSA (``RS*``) from RSA-PSS (``PS*``) for
 * ``kty=RSA``, and is REQUIRED for AKP to pin the ML-DSA variant
 * (``JWT_ALG_ML_DSA_44/65/87``). Pass ::JWT_ALG_NONE for none. It must be
 * compatible with @p kty, and an ``ES*`` algorithm with the curve: ES256 is
 * only defined on ``"P-256"``, ES256K on ``"secp256k1"``, ES384 on
 * ``"P-384"`` and ES512 on ``"P-521"`` (@rfc{7518,3.4}, @rfc{8812,3.2}).
 * A mismatch is an error on the keyring (jwks_error()), and no key is added.
 *
 * @p flags is a bitwise OR of ::jwk_key_flags_t; ::JWK_KEY_GEN_KID stamps the
 * RFC 7638 thumbprint as the ``"kid"``.
 *
 * A backend that cannot generate the requested key (e.g. MbedTLS has no EdDSA)
 * does not crash: the appended item carries an error (jwks_item_error()).
 *
 * @param jwk_set A keyring to append to, or NULL to create a new one
 * @param kty The key type to generate
 * @param param The key geometry selector (see above), or NULL for the default
 * @param alg The JWA algorithm discriminator, or ::JWT_ALG_NONE
 * @param flags A bitwise OR of ::jwk_key_flags_t values (or ::JWK_KEY_NONE)
 * @return The keyring with the new key appended, or NULL on allocation failure
 * @since 3.6.0
 */
JWT_EXPORT
jwk_set_t *jwks_generate(jwk_set_t *jwk_set, jwk_key_type_t kty,
			 const char *param, jwt_alg_t alg, unsigned int flags);

/**
 * @brief Wrapper around jwks_generate() that explicitly creates a new keyring
 * @since 3.6.0
 */
JWT_EXPORT
jwk_set_t *jwks_create_generate(jwk_key_type_t kty, const char *param,
				jwt_alg_t alg, unsigned int flags);

/**
 * @brief Check if there is an error with a jwk_set
 *
 * An Error in a jwk_set is usually passive and generally means there was an
 * issue loading the JWK(S) data.
 *
 * To get a string describing the error, use jwks_error_msg(). You can clear
 * the error with jwks_error_clear().
 *
 * @param jwk_set An existing jwk_set_t
 * @return 0 if no error exists, 1 if it does exists.
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_error(const jwk_set_t *jwk_set);

/**
 * @brief Check if there is an error within the jwk_set and any of
 * the jwk_item_t in the set.
 *
 * @param jwk_set An existing jwk_set_t
 * @return 0 if no error exists, or the number of errors in the set
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_error_any(const jwk_set_t *jwk_set);

/**
 * @brief Retrieve an error message from a jwk_set
 *
 * @note A zero length string is valid even if jwks_error() returns non-zero.
 *
 * @param jwk_set An existing jwk_set_t
 * @return A string message. The string may be empty.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwks_error_msg(const jwk_set_t *jwk_set);

/**
 * @brief Clear an error condition in a jwk_set
 *
 * @param jwk_set An existing jwk_set_t
 * @since 3.0.0
 */
JWT_EXPORT
void jwks_error_clear(jwk_set_t *jwk_set);

/**
 * Free all memory associated with a jwt_set_t, including any jwk_item_t in
 * the set.
 *
 * @param jwk_set An existing jwk_set_t
 * @since 3.0.0
 */
JWT_EXPORT
void jwks_free(jwk_set_t *jwk_set);

#if defined(__GNUC__) || defined(__clang__) || defined(_DOXYGEN)
/**
 * @brief Helper function to free a JWK Set and set the pointer to NULL
 *
 * This is mainly to use with the jwk_set_auto_t type.
 *
 * @param Pointer to a pointer for a jwk_set_t object
 * @since 3.0.0
 */
static inline void jwks_freep(jwk_set_t **jwks) {
	if (jwks) {
		jwks_free(*jwks);
		*jwks = NULL;
	}
}
/**
 * @brief A jwk_set_t pointer that is freed automatically at scope exit
 *
 * Declares a jwk_set_t pointer carrying the GCC/Clang ``cleanup`` attribute
 * so jwks_free() is invoked on it automatically when the variable goes out
 * of scope. Initialize it where you declare it.
 *
 * @since 3.0.0
 */
#define jwk_set_auto_t jwk_set_t __attribute__((cleanup(jwks_freep)))
#endif

/**
 * @}
 * @noop jwks_core_grp
 */

/**
 * @defgroup jwks_item_grp JSON Web Key Usage
 *
 * @brief Inspect and use individual JWK items from a keyring
 *
 * Functionality for using a JWK (represented as a jwk_item_t) to sign and
 * validate JWT objects.
 *
 * @{
 */

/**
 * @brief Return the index'th jwk_item in the jwk_set
 *
 * Allows you to obtain the raw jwk_item. NOTE, this is not a copy of the item,
 * which means if the jwk_set is freed, then this data is freed and cannot be
 * used.
 *
 * @param jwk_set An existing jwk_set_t
 * @param index Index of the jwk_set
 * @return A valid jwk_item_t or NULL if it doesn't exist
 *
 * @warning The index of an item in a keyring can change if items are deleted.
 *  Effort is made to add new JWK to the end of the set, so this should not
 *  affect the index of previous items.
 * @since 3.0.0
 */
JWT_EXPORT
const jwk_item_t *jwks_item_get(const jwk_set_t *jwk_set, size_t index);

/**
 * @brief Find a jwk_item_t with a specific kid (Key ID)
 *
 * LibJWT does not ensure that kid's are unique in a given keyring, so care
 * must be taken. This will return the first match, which can be a key in
 * error (check jwks_item_error()) even if a later key with that ``kid`` is
 * not. A keyring given to jwt_checker_setkeyring() skips keys in error itself.
 *
 * @param jwk_set An existing jwk_set_t
 * @param kid String representing a ``kid`` to find
 * @return A jwk_item_t object or NULL if none found
 * @since 3.2.0
 */
JWT_EXPORT
jwk_item_t *jwks_find_bykid(jwk_set_t *jwk_set, const char *kid);

/**
 * @brief Whether this key is private (or public)
 *
 * @param item A JWK Item
 * @return 1 for a private key, 0 for a public key. Also 0 for a key that
 *  failed to load (jwks_item_error()): a backend need not have learned whether
 *  it was private, so 0 here does not by itself mean the key is public.
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_item_is_private(const jwk_item_t *item);

/**
 * @brief Check the error condition for this JWK
 *
 * A key is in error when it could not be loaded (a malformed or unsupported
 * JWK, a private member that is not a string, one the active crypto backend
 * rejected, or a private ``OKP`` or ``AKP`` key that does not match the public
 * key it states, see jwks_load()) or was flagged after it loaded (an ``alg``
 * that is not a string, a malformed ``x5c``, an ``x5t#S256`` that is not that
 * of its ``x5c`` leaf certificate, or a leaf that does not hold the key of the
 * JWK, see jwks_item_x5c()). A member whose value is JSON null is there, with
 * a value of the wrong type, with either JSON backend: an ``"alg":null`` or
 * ``"x5c":null`` puts the key in error, and so does a private member
 * (``d``, ``p``, ``q``, ``dp``, ``dq`` or ``qi`` of ``RSA``, ``d`` of ``EC``
 * or ``OKP``, ``priv`` of ``AKP``) that is null or another non-string, with
 * every crypto backend, with the message ``Invalid JWK: "<name>" is not a
 * string``. Such a key is unusable: LibJWT refuses it for signing,
 * verifying, encrypting and decrypting, and it has no thumbprint, certificate
 * chain or certificate thumbprints to read -- nor any in its public form
 * (jwks_item_export()), which drops its ``x5c`` binding too.
 * jwks_item_error_msg() says what is wrong with it.
 *
 * @param item A JWK Item
 * @return 1 for true, 0 for false
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_item_error(const jwk_item_t *item);

/**
 * @brief Check the error message for a JWK Item
 *
 * @param item A JWK Item
 * @return A string message. Empty string if no error.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwks_item_error_msg(const jwk_item_t *item);

/**
 * @brief A curve name, if applicable, for this key
 *
 * Mainly applies to EC and OKP (EdDSA) type keys.
 *
 * @param item A JWK Item
 * @return A string of the curve name if one exists. NULL otherwise.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwks_item_curve(const jwk_item_t *item);

/**
 * @brief A kid (Key ID) for this JWK
 *
 * @param item A JWK Item
 * @return A string of the kid if one exists. NULL otherwise.
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwks_item_kid(const jwk_item_t *item);

/**
 * @brief The algorithm for this JWK
 *
 * It is perfectly valid for this to be JWT_ALG_NONE.
 *
 * @param item A JWK Item
 * @return A jwt_alg_t type of this key
 * @since 3.0.0
 */
JWT_EXPORT
jwt_alg_t jwks_item_alg(const jwk_item_t *item);

/**
 * @brief The Key Type of this JWK
 *
 * @param item A JWK Item
 * @return A jwk_key_type_t type for this key
 * @since 3.0.0
 */
JWT_EXPORT
jwk_key_type_t jwks_item_kty(const jwk_item_t *item);

/**
 * @brief The ``"use"`` field for this JWK
 *
 * @param item A JWK Item
 * @return A jwk_pub_key_use_t type for this key
 * @since 3.0.0
 */
JWT_EXPORT
jwk_pub_key_use_t jwks_item_use(const jwk_item_t *item);

/**
 * @brief The ``"key_ops"`` field for this JWK
 *
 * @param item A JWK Item
 * @return A jwk_key_op_t type for this key which represents all of the
 *   ``"key_ops"`` supported as a bit field.
 * @since 3.0.0
 */
JWT_EXPORT
jwk_key_op_t jwks_item_key_ops(const jwk_item_t *item);

/**
 * @brief The PEM generated for the JWK
 *
 * This is an optional field that may or may not be supported depending on
 * which crypto backend is in use. It is provided as a courtesy. A key in
 * error can have one too, when it parsed and was rejected afterwards: check
 * jwks_item_error() before using it.
 *
 * @param item A JWK Item
 * @return A string of the PEM file for this key or NULL if none exists
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwks_item_pem(const jwk_item_t *item);

/**
 * @brief Number of certificates in the JWK ``x5c`` chain
 *
 * @param item A JWK Item
 * @return The number of X.509 certificates in the ``x5c`` chain, or 0 if the
 *  JWK has none (RFC 7517 §4.7; an empty ``x5c`` array is not an error) or
 *  is in error.
 * @since 3.6.0
 */
JWT_EXPORT
size_t jwks_item_x5c_count(const jwk_item_t *item);

/**
 * @brief Get a certificate from the JWK ``x5c`` chain (DER)
 *
 * Returns the raw DER bytes of the certificate at @p index in the ``x5c``
 * chain. The bytes are owned by the JWK item and remain valid until it is
 * freed; the caller must not free them.
 *
 * Index 0 is the leaf. When the JWK was loaded, LibJWT followed the leaf's
 * ASN.1 framing to its SubjectPublicKeyInfo and compared that public key with
 * the key the other members of the JWK represent (RFC 7517 §4.7), so the leaf
 * of a JWK that is not in error holds that JWK's key. A JWK whose leaf holds
 * another key, or whose framing LibJWT cannot follow to a public key, is in
 * error (see jwks_item_error()), and so is an ``oct`` key that has
 * certificates. This confirms only that the leaf is bound to the key, not
 * that the leaf is a certificate an X.509 library would otherwise accept.
 *
 * Only the key is compared, and of a private JWK only its public members: the
 * leaf is matched against ``x``/``y``, ``n``/``e`` or ``x``/``pub`` whether
 * the JWK is public or private, and a private member (``d``, ``priv``) is not
 * checked against it. LibJWT does not verify the signature of any
 * certificate, does not read its names, validity dates or extensions, and
 * does not look at the certificates after the leaf: building and validating
 * the chain is the caller's responsibility.
 *
 * What the leaf has to be, for each kind of key:
 * - RSA: an rsaEncryption or id-RSASSA-PSS key (the parameters are not
 *   read). ``n`` and ``e`` are compared as numbers. An id-RSASSA-PSS leaf
 *   matches any RSA JWK: its PSS-only restriction is not read and does not
 *   limit the algorithms the JWK may be used with.
 * - EC: an id-ecPublicKey key on the named curve of ``crv`` (P-256, P-384,
 *   P-521 or secp256k1) with an uncompressed point. ``x`` and ``y`` are
 *   compared as numbers. A leaf with a compressed or hybrid point, or with
 *   explicit curve parameters, does not match.
 * - OKP (Ed25519, Ed448, X25519, X448) and AKP (ML-DSA-44, -65, -87): a key
 *   of the algorithm that ``crv`` or ``alg`` names, without parameters.
 *   ``x`` or ``pub`` is compared octet for octet, so a private JWK that
 *   leaves it out cannot be compared, and is in error if it has
 *   certificates.
 *
 * The elements LibJWT reads on the way to the key have to be DER: definite
 * lengths in their shortest form, none of more than 16,777,215 octets. The
 * rest of the certificate is not decoded, so its encoding is not checked.
 *
 * @note Before 3.6.3 the leaf was not compared with the key of the JWK, and
 * the chain of a JWK in error was returned too, as was its length by
 * jwks_item_x5c_count() (GHSA-4jp4-6w6j-ff4q).
 *
 * @param item A JWK Item
 * @param index The certificate index (0 is the leaf)
 * @param len If not NULL, set to the length of the DER in bytes
 * @return The DER bytes, or NULL if @p index is out of range or the JWK is in
 *  error
 * @since 3.6.0
 */
JWT_EXPORT
const unsigned char *jwks_item_x5c(const jwk_item_t *item, size_t index,
				   size_t *len);

/**
 * @brief The JWK ``x5t`` (SHA-1 certificate thumbprint)
 *
 * @param item A JWK Item
 * @return The base64url ``x5t`` value (RFC 7517 §4.8), or NULL if absent or
 *  the JWK is in error. The legacy SHA-1 thumbprint is exposed as stated:
 *  LibJWT never checks it against ``x5c``, so do not trust a key because of
 *  it.
 * @since 3.6.0
 */
JWT_EXPORT
const char *jwks_item_x5t(const jwk_item_t *item);

/**
 * @brief The JWK ``x5t#S256`` (SHA-256 certificate thumbprint)
 *
 * If the JWK also carries an ``x5c`` chain, this value was verified at parse
 * time to equal ``base64url(SHA-256(DER(leaf)))`` (RFC 7517 §4.9); a JWK whose
 * ``x5t#S256`` disagrees with its ``x5c`` leaf is rejected (the item carries an
 * error), and for a JWK in error this returns NULL. This comes before the
 * comparison of the leaf with the key of the JWK (see jwks_item_x5c()): if
 * both fail, this is the error reported.
 *
 * Without an ``x5c`` chain there is nothing to verify the value against: it
 * is returned as stated, and anyone can state any thumbprint.
 *
 * @note Before 3.6.3 the stated value was returned for a JWK in error too
 * (GHSA-4jp4-6w6j-ff4q).
 *
 * @param item A JWK Item
 * @return The base64url ``x5t#S256`` value, or NULL if absent or the JWK is in
 *  error
 * @since 3.6.0
 */
JWT_EXPORT
const char *jwks_item_x5t_s256(const jwk_item_t *item);

/**
 * @brief Serialize a single JWK item to a JWK JSON string
 *
 * Produces the JSON Web Key representation of this item. This is the
 * serialization counterpart to the jwks_load_fromkey() import path.
 *
 * The JWK is serialized as it was loaded, whether or not it is in error
 * (jwks_item_error()). With @p priv zero it is reduced to its public form:
 * every member that is private in some key type is left out, whatever the
 * type of this key (``d``, ``p``, ``q``, ``dp``, ``dq``, ``qi``, ``oth``,
 * ``k`` and ``priv``). Nothing is added, so a private JWK that was loaded
 * without its public members (an ``OKP`` key with ``d`` and no ``x``) has a
 * public form that holds no key.
 *
 * A JWK whose ``kty`` LibJWT does not recognise at all (jwks_item_kty() is
 * ::JWK_KEY_TYPE_NONE: the member is missing, is not a string, or names an
 * unknown type) has no public form, because what is private in a key is known
 * only for the key types LibJWT knows. With @p priv zero this returns NULL for
 * it. A recognised type that this build cannot load -- an ``AKP`` (ML-DSA) key
 * in a build without ML-DSA -- is in error but still has its public form.
 *
 * The public form of a key in error (jwks_item_error()) also leaves out any
 * ``x5c``, ``x5t``, ``x5t#S256`` and ``x5u``: it was flagged over that X.509
 * binding, or could not be loaded, and the accessors read as absent for it, so
 * its public form carries no certificate binding for a relay to republish.
 *
 * @note Before 3.6.3 a JWK whose ``kty`` was not recognised was returned
 * whole with @p priv zero, private members included. The public form of an
 * RSA key kept ``oth``, that of a key in error kept the private members of
 * every key type but the one its ``kty`` names, and it kept the ``x5c`` the
 * key was rejected for (GHSA-4jp4-6w6j-ff4q).
 *
 * @param item A JWK Item
 * @param priv If non-zero, the JWK is serialized as loaded, private members
 *   included. If zero, only its public form is.
 * @return A newly allocated, nil-terminated JSON string the caller must free
 *   with free(). NULL on error, and when @p priv is zero and the JWK has no
 *   public form.
 * @since 3.4.0
 */
JWT_EXPORT
char *jwks_item_export(const jwk_item_t *item, int priv);

/**
 * @brief Serialize a whole keyring to a JWKS JSON string
 *
 * Produces a JWK Set (an object with a @c "keys" array) containing every item
 * in the set, in error or not. With @p priv zero each item is in its public
 * form, and an item that has none (its ``kty`` is not one LibJWT recognises,
 * see jwks_item_export()) is left out. Such an item is always in error
 * (jwks_item_error()); an item of a recognised type this build cannot load (an
 * ``AKP`` key without ML-DSA) is in error too but keeps its public form.
 *
 * @note Before 3.6.3 an item whose ``kty`` was not recognised was exported
 * whole with @p priv zero, private members included (GHSA-4jp4-6w6j-ff4q).
 *
 * @param jwk_set An existing jwk_set_t
 * @param priv If non-zero, each JWK is serialized as loaded, private members
 *   included. If zero, only public forms are.
 * @return A newly allocated, nil-terminated JSON string the caller must free
 *   with free(), or NULL on error.
 * @since 3.4.0
 */
JWT_EXPORT
char *jwks_export(const jwk_set_t *jwk_set, int priv);

/**
 * @brief Compute the JWK Thumbprint of a key
 *
 * @rfc{7638,3}
 *
 * Produces the base64url-encoded SHA-2 digest of the key's canonical JWK form:
 * a JSON object containing only the members required for the key type, with no
 * whitespace and the member names in lexicographic order. The result is a
 * stable, deterministic fingerprint of the (public) key parameters, commonly
 * used as a key id (@c "kid") or as the @c "jkt" confirmation value.
 *
 * The thumbprint is computed over public parameters and is identical whether
 * the item was loaded from a JWK or from a PEM/DER key.
 *
 * These are the public members as the JWK states them. A key in error has no
 * thumbprint, and under the OpenSSL and GnuTLS backends that includes a
 * private ``OKP`` or ``AKP`` key whose public member is not the public key of
 * its private one (see jwks_load()): the key that verifies a signature is
 * the key that the thumbprint names.
 *
 * @param item A JWK Item
 * @param alg The thumbprint hash algorithm (see @ref jwk_thumbprint_alg_t);
 *   @ref JWK_THUMBPRINT_SHA256 is the default.
 * @return A newly allocated, nil-terminated base64url string the caller must
 *   free with free(), or NULL on error (an unusable key, a missing required
 *   member, or an invalid @p alg).
 * @since 3.6.0
 */
JWT_EXPORT
char *jwks_item_thumbprint(const jwk_item_t *item, jwk_thumbprint_alg_t alg);

/**
 * @brief Compute the JWK Thumbprint URI of a key
 *
 * @rfc{9278}
 *
 * As jwks_item_thumbprint(), but returns the RFC 9278 URI form:
 * @c "urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>" (or
 * @c sha-384 / @c sha-512 to match @p alg).
 *
 * @param item A JWK Item
 * @param alg The thumbprint hash algorithm (see @ref jwk_thumbprint_alg_t);
 *   @ref JWK_THUMBPRINT_SHA256 is the default.
 * @return A newly allocated, nil-terminated URI string the caller must free
 *   with free(), or NULL on error.
 * @since 3.6.0
 */
JWT_EXPORT
char *jwks_item_thumbprint_uri(const jwk_item_t *item, jwk_thumbprint_alg_t alg);

/**
 * @brief Find a key in a set by its JWK Thumbprint
 *
 * @rfc{7638}
 *
 * Returns the first item in @p jwk_set whose thumbprint (for the given hash)
 * equals @p thumbprint. Unlike jwks_find_bykid(), this matches on the key's
 * canonical, deterministic identity rather than the advisory @c "kid", so it
 * works even when keys carry no (or an inconsistent) @c "kid" — e.g. matching a
 * proof-of-possession @c "cnf"/@c "jkt" value against a set of known keys.
 *
 * @param jwk_set An existing jwk_set_t
 * @param alg The hash used to produce @p thumbprint (see @ref jwk_thumbprint_alg_t)
 * @param thumbprint A base64url JWK thumbprint, as from jwks_item_thumbprint()
 * @return The matching jwk_item_t, or NULL if none matches or on bad input
 * @since 3.6.0
 */
JWT_EXPORT
jwk_item_t *jwks_find_bythumbprint(jwk_set_t *jwk_set, jwk_thumbprint_alg_t alg,
				   const char *thumbprint);

/**
 * @brief Find a key in a set by its JWK Thumbprint URI
 *
 * @rfc{9278}
 *
 * As jwks_find_bythumbprint(), but takes the RFC 9278 URI form
 * (@c "urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>"); the hash
 * is taken from the URI's @c sha-NNN label.
 *
 * @param jwk_set An existing jwk_set_t
 * @param uri A JWK Thumbprint URI, as from jwks_item_thumbprint_uri()
 * @return The matching jwk_item_t, or NULL if none matches or on bad input
 * @since 3.6.0
 */
JWT_EXPORT
jwk_item_t *jwks_find_bythumbprint_uri(jwk_set_t *jwk_set, const char *uri);

/**
 * @brief Retrieve binary octet data of a key
 *
 * Only valid for JWK_KEY_TYPE_OCT. A key in error can have its octets too,
 * when it loaded and was flagged afterwards: check jwks_item_error() before
 * using them.
 *
 * @param item A JWK Item
 * @param buf Pointer to a pointer buffer
 * @param len Pointer to a length
 * @return 0 on success. @p buf will point to data of @c len length. Non-zero on
 *  error.
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_item_key_oct(const jwk_item_t *item, const unsigned char **buf,
		      size_t *len);

/**
 * @brief The number of bits in this JWK
 *
 * This is relevant to the key type (kty). E.g. an RSA key would have at least
 * 2048 bits, and an EC key would be 256, 384, or 521 bits, etc.
 *
 * @param item A JWK Item
 * @return The number of bits for the key, or 0 for a key that failed to load
 *  (see jwks_item_error())
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_item_key_bits(const jwk_item_t *item);

/**
 * @brief Free remove and free the nth jwk_item_t in a jwk_set
 *
 * @param jwk_set Pointer to a JWKS object
 * @param index the position of the item in the index
 * @return 0 if no item was was deleted (found), 1 if it was
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_item_free(jwk_set_t *jwk_set, size_t index);

/**
 * @brief Remove and free all jwk_item_t in a jwk_set_t
 *
 * The jwk_set_t becomes an empty set.
 *
 * @param jwk_set Pointer to a JWKS object
 * @return The number of items deleted
 * @since 3.0.0
 */
JWT_EXPORT
int jwks_item_free_all(jwk_set_t *jwk_set);

/**
 * @brief Free all keys marked with an error in a jwk_set_t
 *
 * The jwk_set_t becomes an empty set.
 *
 * @param jwk_set Pointer to a JWKS object
 * @return The number of items with an error that were deleted
 * @since 3.1.0
 */
JWT_EXPORT
int jwks_item_free_bad(jwk_set_t *jwk_set);

/**
 * @brief Return the number of keys in a jwk_set_t
 *
 * @param jwk_set Pointer to a JWKS object
 * @return The number of items in the set
 * @since 3.1.0
 */
JWT_EXPORT
size_t jwks_item_count(const jwk_set_t *jwk_set);

/**
 * @}
 * @noop jwks_item_grp
 */

/**
 * @}
 * @noop jwks_grp
 */

/**
 * @defgroup jwt_advanced_grp Advanced Functionality
 *
 * @brief Configure memory allocators and crypto backends
 * @{
 */

/**
 * @defgroup jwt_memory_grp Memory Handlers
 *
 * @brief Get or set the memory allocation functions LibJWT uses
 *
 * These functions allow you to get or set memory allocation functions.
 * @{
 */

 /**
  * @brief Set functions to be used for memory management
  *
  * By default, LibJWT uses malloc and free for memory
  * management. This function allows the user of the library to
  * specify its own memory management functions. This is especially
  * useful on Windows where mismatches in runtimes across DLLs can
  * cause problems.
  *
  * The caller can specify either a valid function pointer for
  * any of the parameters or NULL to use the corresponding default
  * allocator function.
  *
  * @note This function will also set the memory allocator for the Jansson
  * library.
  *
  * @param pmalloc The function to use for allocating memory or
  *     NULL to use malloc
  * @param pfree The function to use for freeing memory or
  *     NULL to use free
  * @returns 0 on success or errno otherwise.
  * @since 3.0.0
  */
JWT_EXPORT
int jwt_set_alloc(jwt_malloc_t pmalloc, jwt_free_t pfree);

/**
 * Get functions used for allocating and freeing memory.
 *
 * @param pmalloc Pointer to malloc function output variable, or NULL
 * @param pfree Pointer to free function output variable, or NULL
 * @since 3.0.0
 */
JWT_EXPORT
void jwt_get_alloc(jwt_malloc_t *pmalloc, jwt_free_t *pfree);

 /**
  * @}
  * @noop jwt_memory_grp
  */

/**
 * @defgroup jwt_crypto_grp Cryptographic Ops
 *
 * @brief Select which crypto backend LibJWT uses
 *
 * Functions used to set and get which crypto operations are used
 *
 * LibJWT supports several crypto libraries, mainly "openssl", "gnutls",
 * and "mbedtls". By default, "openssl" is used.
 *
 * @warning Changing the crypto operations is not thread safe. You must
 *   protect changing them with some sort of lock, including locking
 *   around usage of the operations themselves. Ideally, you should only
 *   perform this at the start of your application before using any of
 *   LibJWTs functions. Failing to follow this guide can lead to crashes
 *   in certain situations.
 *
 * @remark ENVIRONMENT: You can set JWT_CRYPTO to the default operations you
 * wish to use. If JWT_CRYPTO is invalid, an error message will be
 * printed to the console when LibJWT is loaded by the application.
 * @{
 */

/**
 * Retrieve the name of the current crypto operations being used.
 *
 * @return name of the crypto operation set
 * @since 3.0.0
 */
JWT_EXPORT
const char *jwt_get_crypto_ops(void);

/**
 * Retrieve the type of the current crypto operations being used.
 *
 * @return jwt_crypto_provider_t of the crypto operation set
 * @since 3.0.0
 */
JWT_EXPORT
jwt_crypto_provider_t jwt_get_crypto_ops_t(void);

/**
 * Set the crypto operations to the named set.
 *
 * The opname is one of the available operators in the compiled version
 * of LibJWT. Most times, this is either "openssl" or "gnutls".
 *
 * @note A key (@ref jwk_item_t) remains bound to the backend that parsed it:
 *  signing, verifying, and JWE operations on that key always route to its
 *  origin backend, regardless of the backend selected here. So changing the
 *  active backend after loading keys is safe — each key keeps working. (Keys
 *  with no backend-specific material, i.e. @c "oct", use the active backend.)
 *  A key that the backend active at load time could not parse belongs to no
 *  backend: it stays in error (jwks_item_error()) and is never used, whichever
 *  backend is selected later. Load it again under a backend that supports it.
 *
 * @note Before 3.6.3 such a key reached the active backend, and the OpenSSL
 *  one crashed on a key that MbedTLS had rejected (GHSA-4jp4-6w6j-ff4q).
 *
 * @param opname the name of the crypto operation to set
 * @return 0 on success, 1 for error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_set_crypto_ops(const char *opname);

/**
 * Set the crypto operations to a jwt_crypto_provider_t type
 *
 * The same as jwt_set_crypto_ops(), but uses the type as opname
 *
 * @param opname A valid jwt_crypto_provider_t type
 * @return 0 on success, 1 for error
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_set_crypto_ops_t(jwt_crypto_provider_t opname);

/**
 * Check if the current crypto operations support JWK usage
 *
 * @return 1 if it does, 0 if not
 * @since 3.0.0
 */
JWT_EXPORT
int jwt_crypto_ops_supports_jwk(void);

/**
 * @}
 * @noop jwt_crypto_grp
 */

/**
 * @}
 * @noop jwt_advanced_grp
 */

#ifdef __cplusplus
}
#endif

#endif /* JWT_H */
