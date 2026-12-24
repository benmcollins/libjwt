/* Copyright (C) 2024-2026 maClara, LLC <info@maclara-llc.com>
   This file is part of the JWT C Library

   SPDX-License-Identifier:  MPL-2.0
   This Source Code Form is subject to the terms of the Mozilla Public
   License, v. 2.0. If a copy of the MPL was not distributed with this
   file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <stdlib.h>
#include <string.h>

#include <openssl/opensslv.h>
#include <jwt.h>
#include "jwt-private.h"

#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/param_build.h>

#include "openssl/jwt-openssl.h"

/* Sets a param for the public EC key */
static void *set_ec_pub_key(OSSL_PARAM_BLD *build, jwt_json_t *jx, jwt_json_t *jy,
			   const char *curve_name)
{
	EC_GROUP *group = NULL;
	EC_POINT *point = NULL;
	unsigned char *bin_x = NULL, *bin_y = NULL;
	int len_x, len_y;
	const char *str_x, *str_y;
	BIGNUM *x = NULL, *y = NULL;
	int nid;
	size_t pub_key_len = 0;
	unsigned char *pub_key = NULL;

	/* First, base64url decode */
	str_x = jwt_json_str_val(jx);
	str_y = jwt_json_str_val(jy);

	bin_x = jwt_base64uri_decode(str_x, &len_x);
	bin_y = jwt_base64uri_decode(str_y, &len_y);
	if (bin_x == NULL || bin_y == NULL)
		goto ec_pub_key_cleanup;

	/* Convert to BN */
	x = BN_bin2bn(bin_x, len_x, NULL);
	y = BN_bin2bn(bin_y, len_y, NULL);

	if (x == NULL || y == NULL)
		goto ec_pub_key_cleanup; // LCOV_EXCL_LINE

	/* Create the EC group and point */
	nid = OBJ_sn2nid(curve_name);
	group = EC_GROUP_new_by_curve_name(nid);
	if (group == NULL)
		goto ec_pub_key_cleanup;

	point = EC_POINT_new(group);
	if (point == NULL)
		goto ec_pub_key_cleanup; // LCOV_EXCL_LINE

	if (!EC_POINT_set_affine_coordinates(group, point, x, y, NULL))
		goto ec_pub_key_cleanup;

	pub_key_len = EC_POINT_point2buf(group, point,
					 POINT_CONVERSION_UNCOMPRESSED,
					 &pub_key, NULL);
	if (pub_key_len == 0)
		goto ec_pub_key_cleanup; // LCOV_EXCL_LINE

	OSSL_PARAM_BLD_push_octet_string(build, OSSL_PKEY_PARAM_PUB_KEY,
					 pub_key, pub_key_len);

ec_pub_key_cleanup:
	EC_POINT_free(point);
	EC_GROUP_free(group);
	BN_free(x);
	BN_free(y);
	jwt_freemem(bin_x);
	jwt_freemem(bin_y);

	/* Return this to be freed. */
	return pub_key;
}

/* b64url-decodes a single OSSL BIGNUM and sets the OSSL param. */
static BIGNUM *set_one_bn(OSSL_PARAM_BLD *build, const char *ossl_name,
		       jwt_json_t *val)
{
	unsigned char *bin;
	const char *str;
	int len = 0;
	BIGNUM *bn;

	/* decode it */
	str = jwt_json_str_val(val);
	if (str == NULL)
		return NULL;
	bin = jwt_base64uri_decode(str, &len);

	if (bin == NULL || len <= 0)
		return NULL;

	bn = BN_bin2bn(bin, len, NULL);
	jwt_scrub_and_free(bin, (size_t)len);

	if (bn == NULL)
		return NULL; // LCOV_EXCL_LINE

	OSSL_PARAM_BLD_push_BN(build, ossl_name, bn);

	return bn;
}

/* Sets a single OSSL string param. */
static void set_one_string(OSSL_PARAM_BLD *build, const char *ossl_name,
			   const char *str)
{
	OSSL_PARAM_BLD_push_utf8_string(build, ossl_name, str, strlen(str));
}

/* Free the params of a key. They hold a copy of its private values, which
 * OSSL_PARAM_free() does not wipe. */
static void free_key_params(OSSL_PARAM *params)
{
	OSSL_PARAM *p;

	if (params == NULL)
		return;

	for (p = params; p->key != NULL; p++)
		OPENSSL_cleanse(p->data, p->data_size);

	OSSL_PARAM_free(params);
}

/* b64url-decodes a single octet and creates an OSSL param. The length goes in
 * @out_len, for the caller to wipe a private value with. */
static unsigned char *set_one_octet(OSSL_PARAM_BLD *build,
				    const char *ossl_name, jwt_json_t *val,
				    size_t *out_len)
{
	unsigned char *bin;
	const char *str;
	int len = 0;

	/* decode it */
	str = jwt_json_str_val(val);
	if (str == NULL)
		return NULL;

	bin = jwt_base64uri_decode(str, &len);
	if (bin == NULL || len <= 0)
		return NULL;

	OSSL_PARAM_BLD_push_octet_string(build, ossl_name, bin, len);
	*out_len = (size_t)len;

	return bin;
}

/* Make the key that @params describe. Returns NULL, with the item's error set,
 * if OpenSSL will not have them. */
static EVP_PKEY *pctx_to_pkey(EVP_PKEY_CTX *pctx, OSSL_PARAM *params,
			      jwk_item_t *item)
{
	EVP_PKEY *pkey = NULL;

	if (EVP_PKEY_fromdata(pctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0 ||
	    pkey == NULL) {
		jwt_write_error(item, "Unable to create PEM from pkey");
		return NULL;
	}

	return pkey;
}

/* Does @pub (the "x" of an OKP JWK, the "pub" of an AKP one) hold the public
 * key of @pkey? 1 if it matches octet for octet, 0 if it is a base64url value
 * that is the wrong key or length (a true mismatch), -1 if it is not a usable
 * member at all (not a string, or not base64url), which the caller reports
 * apart from a mismatch. */
static int pkey_pub_is(EVP_PKEY *pkey, jwt_json_t *pub)
{
	unsigned char *want, *have = NULL;
	size_t have_len = 0;
	int want_len = 0, ret = 0;

	if (!jwt_json_is_string(pub))
		return -1;

	want = jwt_base64uri_decode(jwt_json_str_val(pub), &want_len);
	if (want == NULL || want_len <= 0) {
		jwt_freemem(want);
		return -1;
	}

	/* Ask for the length first: a key that does not fit the buffer is an
	 * error on OpenSSL's queue, and a wrong length is only a mismatch. */
	if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
					    NULL, 0, &have_len) &&
	    have_len == (size_t)want_len)
		have = jwt_malloc(have_len);

	if (have != NULL &&
	    EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
					    have, have_len, &have_len) &&
	    have_len == (size_t)want_len)
		ret = !memcmp(have, want, have_len);

	jwt_freemem(have);
	jwt_freemem(want);

	return ret;
}

/* Hand @pkey to the item, which owns it from here on, and add its PEM. */
static int pkey_to_pem(EVP_PKEY *pkey, jwk_item_t *item, int priv)
{
	BIO *bio = NULL;
	char *src = NULL, *dest = NULL;
	long len;
	int ret;

	item->provider = JWT_CRYPTO_OPS_OPENSSL;
	item->provider_data = pkey;

	EVP_PKEY_get_size_t_param(pkey, OSSL_PKEY_PARAM_BITS,
				  &item->bits);

	/* From here after, we don't fail. PEM is optional. */
	ret = 0;

	bio = BIO_new(BIO_s_mem());
	if (bio == NULL)
		goto cleanup_pem; // LCOV_EXCL_LINE

	if (priv)
		ret = PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0,
					       NULL, NULL);
	else
		ret = PEM_write_bio_PUBKEY(bio, pkey);

	if (!ret) {
		// LCOV_EXCL_START
		ret = 0;
		goto cleanup_pem;
		// LCOV_EXCL_STOP
	}

	len = BIO_get_mem_data(bio, &src);
	dest = OPENSSL_malloc(len + 1);
	if (dest == NULL)
		goto cleanup_pem; // LCOV_EXCL_LINE

	memcpy(dest, src, len);
	dest[len] = '\0';
	item->pem = dest;
	ret = 0;

cleanup_pem:
	BIO_free(bio);

	return ret;
}

/* 1 if @pkey passes its pairwise consistency check, 0 if it fails or the check
 * could not be set up. For an EC private key this is @rfc{7518,6.2.2.1}: the
 * private scalar "d" is in range and d*G is the public point (x, y). */
static int pkey_pairwise_ok(EVP_PKEY *pkey)
{
	EVP_PKEY_CTX *cc = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
	int ok = (cc != NULL && EVP_PKEY_pairwise_check(cc) == 1);

	EVP_PKEY_CTX_free(cc);

	return ok;
}

/* Both steps in one, for the key types with nothing to check in between. With
 * @check set (a private EC key), the made key must also pass a pairwise
 * consistency check, so a "d" that is not the private key for (x, y) is
 * rejected rather than silently loaded. */
static int pctx_to_pem(EVP_PKEY_CTX *pctx, OSSL_PARAM *params,
		       jwk_item_t *item, int priv, int check)
{
	EVP_PKEY *pkey = pctx_to_pkey(pctx, params, item);

	if (pkey != NULL && check && !pkey_pairwise_ok(pkey)) {
		ERR_clear_error();
		jwt_write_error(item,
			"EC private key does not match its public key");
		EVP_PKEY_free(pkey);
		pkey = NULL;
	}

	return pkey ? pkey_to_pem(pkey, item, priv) : -1;
}

/* For EdDSA keys */
JWT_NO_EXPORT
int openssl_process_eddsa(jwt_json_t *jwk, jwk_item_t *item)
{
	unsigned char *pub_bin = NULL, *priv_bin = NULL;
	size_t pub_len = 0, priv_len = 0;
	OSSL_PARAM *params = NULL;
	OSSL_PARAM_BLD *build = NULL;
	EVP_PKEY_CTX *pctx = NULL;
	EVP_PKEY *pkey;
	jwt_json_t *x, *d, *crv;
	const char *crv_str;
	int priv = 0;
	int ret = -1;

	/* EdDSA only need one or the other. */
	x = jwt_json_obj_get(jwk, "x");
	d = jwt_json_obj_get(jwk, "d");
	crv = jwt_json_obj_get(jwk, "crv");

	if (x == NULL && d == NULL) {
		jwt_write_error(item,
			"Need an 'x' or 'd' component and found neither");
		goto cleanup_eddsa;
	}
	if (crv == NULL || !jwt_json_is_string(crv)) {
		jwt_write_error(item,
                        "No curve component found for EdDSA key");
		goto cleanup_eddsa;
	}

	if (d != NULL)
		item->is_private_key = priv = 1;

	crv_str = jwt_json_str_val(crv);
	if (!strcmp(crv_str, "Ed25519"))
		pctx = EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);
	else if (!strcmp(crv_str, "Ed448"))
		pctx = EVP_PKEY_CTX_new_from_name(NULL, "ED448", NULL);
	else if (!strcmp(crv_str, "X25519"))
		pctx = EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL);
	else if (!strcmp(crv_str, "X448"))
		pctx = EVP_PKEY_CTX_new_from_name(NULL, "X448", NULL);
	else {
		jwt_write_error(item,
                        "Unknown curve [%s] (note, curves are case sensitive)",
			crv_str);
		goto cleanup_eddsa;
	}

	strncpy(item->curve, crv_str, sizeof(item->curve) - 1);
	item->curve[sizeof(item->curve) - 1] = '\0';

	if (pctx == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating pkey context");
		goto cleanup_eddsa;
		// LCOV_EXCL_STOP
	}

	if (EVP_PKEY_fromdata_init(pctx) <= 0) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error starting pkey init from data");
		goto cleanup_eddsa;
		// LCOV_EXCL_STOP
	}

	build = OSSL_PARAM_BLD_new();
	if (build == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error allocating params build");
		goto cleanup_eddsa;
		// LCOV_EXCL_STOP
	}

	/* A member that is not base64url, or decodes to nothing, fails here. */
	if (!priv) {
		pub_bin = set_one_octet(build, OSSL_PKEY_PARAM_PUB_KEY, x,
					&pub_len);
		if (pub_bin == NULL) {
			jwt_write_error(item, "Error parsing pub key");
			goto cleanup_eddsa;
		}
	} else {
		priv_bin = set_one_octet(build, OSSL_PKEY_PARAM_PRIV_KEY, d,
					 &priv_len);
		if (priv_bin == NULL) {
			jwt_write_error(item, "Error parsing private key");
			goto cleanup_eddsa;
		}
	}

	params = OSSL_PARAM_BLD_to_param(build);
	if (params == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating build params");
		goto cleanup_eddsa;
		// LCOV_EXCL_STOP
	}

	pkey = pctx_to_pkey(pctx, params, item);
	if (pkey == NULL)
		goto cleanup_eddsa;

	/* @rfc{8037,2} A private key is made from "d" alone. An "x" beside it
	 * is what names the key everywhere else (thumbprint, public export),
	 * so it has to be the public key of that "d". An "x" that is no usable
	 * octet string is told apart from one that is simply the wrong key. */
	if (priv && jwt_json_obj_has(jwk, "x")) {
		int m = pkey_pub_is(pkey, x);

		if (m <= 0) {
			jwt_write_error(item, m < 0 ? "Invalid OKP x" :
				"OKP private key does not match its public key");
			EVP_PKEY_free(pkey);
			goto cleanup_eddsa;
		}
	}

	/* Create PEM from the key */
	ret = pkey_to_pem(pkey, item, priv);

cleanup_eddsa:
	free_key_params(params);
	OSSL_PARAM_BLD_free(build);
	EVP_PKEY_CTX_free(pctx);
	jwt_freemem(pub_bin);
	jwt_scrub_and_free(priv_bin, priv_len);

	return ret;
}

#if defined(LIBJWT_HAVE_ML_DSA) && OPENSSL_VERSION_NUMBER >= 0x30500000L
/* For ML-DSA keys (ML-DSA-44/65/87), @rfc{9964}. AKP keys have no curve;
 * the variant is taken from the (required) "alg" member. The public key is
 * carried raw in "pub" and the private key as the 32-byte FIPS-204 seed in
 * "priv" (NOT the expanded private key). */
JWT_NO_EXPORT
int openssl_process_mldsa(jwt_json_t *jwk, jwk_item_t *item)
{
	unsigned char *pub_bin = NULL, *priv_bin = NULL;
	size_t pub_len = 0, priv_len = 0;
	OSSL_PARAM *params = NULL;
	OSSL_PARAM_BLD *build = NULL;
	EVP_PKEY_CTX *pctx = NULL;
	EVP_PKEY *pkey;
	jwt_json_t *pub, *priv, *alg;
	const char *alg_str;
	int is_priv = 0;
	int ret = -1;

	pub = jwt_json_obj_get(jwk, "pub");
	priv = jwt_json_obj_get(jwk, "priv");
	alg = jwt_json_obj_get(jwk, "alg");

	/* RFC 9964: "alg" is REQUIRED on AKP keys and selects the variant. */
	if (alg == NULL || !jwt_json_is_string(alg)) {
		jwt_write_error(item, "ML-DSA (AKP) key missing required 'alg'");
		goto cleanup_mldsa;
	}
	alg_str = jwt_json_str_val(alg);
	if (strcmp(alg_str, "ML-DSA-44") && strcmp(alg_str, "ML-DSA-65") &&
	    strcmp(alg_str, "ML-DSA-87")) {
		jwt_write_error(item, "Unsupported AKP alg [%s]", alg_str);
		goto cleanup_mldsa;
	}

	if (pub == NULL && priv == NULL) {
		jwt_write_error(item,
			"Need a 'pub' or 'priv' component and found neither");
		goto cleanup_mldsa;
	}

	if (priv != NULL)
		item->is_private_key = is_priv = 1;

	pctx = EVP_PKEY_CTX_new_from_name(NULL, alg_str, NULL);
	if (pctx == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating pkey context");
		goto cleanup_mldsa;
		// LCOV_EXCL_STOP
	}

	if (EVP_PKEY_fromdata_init(pctx) <= 0) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error starting pkey init from data");
		goto cleanup_mldsa;
		// LCOV_EXCL_STOP
	}

	build = OSSL_PARAM_BLD_new();
	if (build == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error allocating params build");
		goto cleanup_mldsa;
		// LCOV_EXCL_STOP
	}

	if (is_priv) {
		priv_bin = set_one_octet(build, OSSL_PKEY_PARAM_ML_DSA_SEED,
					 priv, &priv_len);
		if (priv_bin == NULL) {
			jwt_write_error(item, "Error parsing private key (seed)");
			goto cleanup_mldsa;
		}
	} else {
		pub_bin = set_one_octet(build, OSSL_PKEY_PARAM_PUB_KEY, pub,
					&pub_len);
		if (pub_bin == NULL) {
			jwt_write_error(item, "Error parsing pub key");
			goto cleanup_mldsa;
		}
	}

	params = OSSL_PARAM_BLD_to_param(build);
	if (params == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating build params");
		goto cleanup_mldsa;
		// LCOV_EXCL_STOP
	}

	pkey = pctx_to_pkey(pctx, params, item);
	if (pkey == NULL)
		goto cleanup_mldsa;

	/* As for OKP: a private key is made from the seed alone, and a "pub"
	 * beside it, which names the key, has to be that seed's public key. An
	 * unusable "pub" is told apart from one that is simply the wrong key. */
	if (is_priv && jwt_json_obj_has(jwk, "pub")) {
		int m = pkey_pub_is(pkey, pub);

		if (m <= 0) {
			jwt_write_error(item, m < 0 ? "Invalid AKP pub" :
				"AKP private key does not match its public key");
			EVP_PKEY_free(pkey);
			goto cleanup_mldsa;
		}
	}

	/* Create PEM from the key */
	ret = pkey_to_pem(pkey, item, is_priv);

cleanup_mldsa:
	free_key_params(params);
	OSSL_PARAM_BLD_free(build);
	EVP_PKEY_CTX_free(pctx);
	jwt_freemem(pub_bin);
	jwt_scrub_and_free(priv_bin, priv_len);

	return ret;
}
#endif /* LIBJWT_HAVE_ML_DSA */

/* For RSA keys (RS256, RS384, RS512). Also works for RSA-PSS
 * (PS256, PS384, PS512) */
JWT_NO_EXPORT
int openssl_process_rsa(jwt_json_t *jwk, jwk_item_t *item)
{
	OSSL_PARAM_BLD *build = NULL;
	jwt_json_t *n, *e, *d, *p, *q, *dp, *dq, *qi, *alg;
	BIGNUM *bn_n = NULL, *bn_e = NULL, *bn_d = NULL, *bn_p = NULL,
		*bn_q = NULL, *bn_dp = NULL, *bn_dq = NULL, *bn_qi = NULL;
	int is_rsa_pss = 0, priv = 0, ret = -1;
	OSSL_PARAM *params = NULL;
	EVP_PKEY_CTX *pctx = NULL;
	const char *alg_str = NULL;

	alg = jwt_json_obj_get(jwk, "alg");
	n = jwt_json_obj_get(jwk, "n");
	e = jwt_json_obj_get(jwk, "e");
	d = jwt_json_obj_get(jwk, "d");
	p = jwt_json_obj_get(jwk, "p");
	q = jwt_json_obj_get(jwk, "q");
	dp = jwt_json_obj_get(jwk, "dp");
	dq = jwt_json_obj_get(jwk, "dq");
	qi = jwt_json_obj_get(jwk, "qi");

	if (n == NULL || e == NULL) {
		jwt_write_error(item,
			"Missing required RSA component: n or e");
		goto cleanup_rsa;
	}

	/* Check alg to see if we can sniff RSA vs RSA-PSS */
	if (alg && jwt_json_is_string(alg)) {
		alg_str = jwt_json_str_val(alg);

		if (alg_str && alg_str[0] == 'P')
			is_rsa_pss = 1;
	}

	/* Priv vs PUB */
	if (d && p && q && dp && dq && qi) {
		item->is_private_key = priv = 1;
	} else if (!d && !p && !q && !dp && !dq && !qi) {
		priv = 0;
	} else {
		jwt_write_error(item,
			"Some priv key components exist, but some are missing");
		goto cleanup_rsa;
	}

	pctx = EVP_PKEY_CTX_new_from_name(NULL, is_rsa_pss ? "RSA-PSS" : "RSA",
					  NULL);
	if (pctx == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating pkey context");
		goto cleanup_rsa;
		// LCOV_EXCL_STOP
	}

	if (EVP_PKEY_fromdata_init(pctx) <= 0) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error preparing context for data");
		goto cleanup_rsa;
		// LCOV_EXCL_STOP
	}

	/* Set params */
	build = OSSL_PARAM_BLD_new();
	if (build == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating param build");
		goto cleanup_rsa;
		// LCOV_EXCL_STOP
	}

	bn_n = set_one_bn(build, OSSL_PKEY_PARAM_RSA_N, n);
	bn_e = set_one_bn(build, OSSL_PKEY_PARAM_RSA_E, e);
	if (!bn_n || !bn_e) {
		jwt_write_error(item, "Error decoding pub components");
		goto cleanup_rsa;
	}

	if (priv) {
		bn_d = set_one_bn(build, OSSL_PKEY_PARAM_RSA_D, d);
		bn_p = set_one_bn(build, OSSL_PKEY_PARAM_RSA_FACTOR1, p);
		bn_q = set_one_bn(build, OSSL_PKEY_PARAM_RSA_FACTOR2, q);
		bn_dp = set_one_bn(build, OSSL_PKEY_PARAM_RSA_EXPONENT1, dp);
		bn_dq = set_one_bn(build, OSSL_PKEY_PARAM_RSA_EXPONENT2, dq);
		bn_qi = set_one_bn(build, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, qi);
		if (!bn_d || !bn_p || !bn_q || !bn_dp || !bn_dq || !bn_qi) {
			jwt_write_error(item, "Error decoding priv components");
			goto cleanup_rsa;
		}
	}

	params = OSSL_PARAM_BLD_to_param(build);
	if (params == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error building params");
		goto cleanup_rsa;
		// LCOV_EXCL_STOP
	}

	/* Create PEM from params */
	ret = pctx_to_pem(pctx, params, item, priv, 0);

cleanup_rsa:
	free_key_params(params);
	OSSL_PARAM_BLD_free(build);
	EVP_PKEY_CTX_free(pctx);

	BN_free(bn_n);
	BN_free(bn_e);
	BN_clear_free(bn_d);
	BN_clear_free(bn_p);
	BN_clear_free(bn_q);
	BN_clear_free(bn_dp);
	BN_clear_free(bn_dq);
	BN_clear_free(bn_qi);

	return ret;
}

/* Map a JWK "crv" to its OpenSSL group name. Only the curves registered for
 * an EC JWK with an algorithm that libjwt implements are accepted (the same
 * set as the GnuTLS and MbedTLS parsers): passing any other name through
 * would let OpenSSL load a brainpool curve, or an alias such as
 * "prime256v1", under a "crv" that is not a JWK curve at all. NULL for any
 * other name. */
static const char *ec_crv_to_ossl_name(const char *crv)
{
	if (!strcmp(crv, "P-256"))
		return "prime256v1";
	if (!strcmp(crv, "P-384"))
		return "secp384r1";
	if (!strcmp(crv, "P-521"))
		return "secp521r1";
	if (!strcmp(crv, "secp256k1"))
		return "secp256k1";

	return NULL;
}

/* For EC Keys (ES256, ES384, ES512) */
JWT_NO_EXPORT
int openssl_process_ec(jwt_json_t *jwk, jwk_item_t *item)
{
	OSSL_PARAM *params = NULL;
	OSSL_PARAM_BLD *build = NULL;
	jwt_json_t *crv, *x, *y, *d;
	EVP_PKEY_CTX *pctx = NULL;
	const char *crv_str;
	const char *ossl_crv;
	BIGNUM *bn = NULL;
	int priv = 0, ret = -1;
	void *pub_key = NULL;

	crv = jwt_json_obj_get(jwk, "crv");
	x = jwt_json_obj_get(jwk, "x");
	y = jwt_json_obj_get(jwk, "y");
	d = jwt_json_obj_get(jwk, "d");

	/* Check the minimal for pub key */
	if (crv == NULL || x == NULL || y == NULL ||
	    !jwt_json_is_string(crv) || !jwt_json_is_string(x) || !jwt_json_is_string(y)) {
		jwt_write_error(item, "Missing or invalid type for one of crv, x, or y for pub key");
		goto cleanup_ec;
	}

	crv_str = jwt_json_str_val(crv);
	strncpy(item->curve, crv_str, sizeof(item->curve) - 1);
	item->curve[sizeof(item->curve) - 1] = '\0';

	/* Only private keys contain this field */
	if (d != NULL)
		item->is_private_key = priv = 1;

	pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (pctx == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error creating pkey context");
		goto cleanup_ec;
		// LCOV_EXCL_STOP
	}

	if (EVP_PKEY_fromdata_init(pctx) <= 0) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error preparing context for data");
		goto cleanup_ec;
		// LCOV_EXCL_STOP
	}

	/* Set params */
	build = OSSL_PARAM_BLD_new();
	if (build == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error allocating param build");
		goto cleanup_ec;
		// LCOV_EXCL_STOP
	}

	ossl_crv = ec_crv_to_ossl_name(crv_str);
	if (ossl_crv == NULL) {
		jwt_write_error(item, "Unsupported EC curve [%s]", crv_str);
		goto cleanup_ec;
	}
	set_one_string(build, OSSL_PKEY_PARAM_GROUP_NAME, ossl_crv);
	pub_key = set_ec_pub_key(build, x, y, ossl_crv);
	if (pub_key == NULL) {
		jwt_write_error(item, "Error generating pub key from components");
		goto cleanup_ec;
	}

	if (priv) {
		/* A "d" that is not base64url, or decodes to nothing. */
		bn = set_one_bn(build, OSSL_PKEY_PARAM_PRIV_KEY, d);
		if (bn == NULL) {
			jwt_write_error(item, "Error parsing component d");
			goto cleanup_ec;
		}
	}

	params = OSSL_PARAM_BLD_to_param(build);
	if (params == NULL) {
		// LCOV_EXCL_START
		jwt_write_error(item, "Error build params");
		goto cleanup_ec;
		// LCOV_EXCL_STOP
	}

	/* Create PEM from params (a private EC key is pairwise-checked). */
	ret = pctx_to_pem(pctx, params, item, priv, priv);

cleanup_ec:
	free_key_params(params);
	OSSL_PARAM_BLD_free(build);
	OPENSSL_free(pub_key);
	EVP_PKEY_CTX_free(pctx);
	BN_clear_free(bn);

	return ret;
}

JWT_NO_EXPORT
void openssl_process_item_free(jwk_item_t *item)
{
	if (item == NULL || item->provider != JWT_CRYPTO_OPS_OPENSSL)
		return;

	EVP_PKEY_free(item->provider_data);
	if (item->pem) {
		OPENSSL_cleanse(item->pem, strlen(item->pem));
		OPENSSL_free(item->pem);
	}

	item->pem = NULL;
	item->provider_data = NULL;
	item->provider = JWT_CRYPTO_OPS_NONE;
}

/* @rfc — Generate a fresh asymmetric key of @kty/@param/@alg and emit it as an
 * unencrypted PKCS#8 private-key PEM. EC/RSA/RSA-PSS/OKP supported; AKP (ML-DSA)
 * generation is not yet implemented here (returns non-zero -> clean error). */
int openssl_generate_pem(jwk_key_type_t kty, const char *param, jwt_alg_t alg,
			 char **pem_out, size_t *pem_len)
{
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *pkey = NULL;
	BIO *bio = NULL;
	char *data;
	long n;
	int ret = 1;

	switch (kty) {
	case JWK_KEY_TYPE_EC: {
		const char *crv = (param && param[0]) ? param : "P-256";
		const char *ossl;

		if (!strcmp(crv, "P-256"))		ossl = "prime256v1";
		else if (!strcmp(crv, "P-384"))		ossl = "secp384r1";
		else if (!strcmp(crv, "P-521"))		ossl = "secp521r1";
		else if (!strcmp(crv, "secp256k1"))	ossl = "secp256k1";
		else return 1;

		ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
		if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
			goto out; // LCOV_EXCL_LINE
		if (EVP_PKEY_CTX_set_group_name(ctx, ossl) <= 0)
			goto out; // LCOV_EXCL_LINE
		break;
	}
	case JWK_KEY_TYPE_OKP: {
		const char *crv = (param && param[0]) ? param : "Ed25519";

		if (strcmp(crv, "Ed25519") && strcmp(crv, "Ed448") &&
		    strcmp(crv, "X25519") && strcmp(crv, "X448"))
			return 1;
		ctx = EVP_PKEY_CTX_new_from_name(NULL, crv, NULL);
		if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
			goto out; // LCOV_EXCL_LINE
		break;
	}
	case JWK_KEY_TYPE_RSA: {
		int is_pss = (alg == JWT_ALG_PS256 || alg == JWT_ALG_PS384 ||
			      alg == JWT_ALG_PS512);
		unsigned int bits = jwt_rsa_gen_bits(param);

		if (bits == 0)
			return 1; // LCOV_EXCL_LINE
		ctx = EVP_PKEY_CTX_new_from_name(NULL, is_pss ? "RSA-PSS" : "RSA",
						 NULL);
		if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
			goto out; // LCOV_EXCL_LINE
		if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, (int)bits) <= 0)
			goto out; // LCOV_EXCL_LINE
		break;
	}
#if defined(LIBJWT_HAVE_ML_DSA) && OPENSSL_VERSION_NUMBER >= 0x30500000L
	case JWK_KEY_TYPE_AKP: {
		const char *name = (alg == JWT_ALG_ML_DSA_44) ? "ML-DSA-44" :
				   (alg == JWT_ALG_ML_DSA_65) ? "ML-DSA-65" :
				   (alg == JWT_ALG_ML_DSA_87) ? "ML-DSA-87" : NULL;

		if (name == NULL)
			return 1;
		ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
		if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
			goto out; // LCOV_EXCL_LINE
		break;
	}
#endif
	default:
		return 1;
	}

	if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
		goto out; // LCOV_EXCL_LINE

	bio = BIO_new(BIO_s_mem());
	if (bio == NULL)
		goto out; // LCOV_EXCL_LINE
	if (!PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL))
		goto out; // LCOV_EXCL_LINE

	n = BIO_get_mem_data(bio, &data);
	if (n <= 0)
		goto out; // LCOV_EXCL_LINE

	*pem_out = jwt_malloc((size_t)n + 1);
	if (*pem_out == NULL)
		goto out; // LCOV_EXCL_LINE
	memcpy(*pem_out, data, (size_t)n);
	(*pem_out)[n] = '\0';
	*pem_len = (size_t)n;
	ret = 0;

out:
	if (bio != NULL)
		BIO_free(bio);
	if (pkey != NULL)
		EVP_PKEY_free(pkey);
	if (ctx != NULL)
		EVP_PKEY_CTX_free(ctx);

	return ret;
}
