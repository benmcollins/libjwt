/* Public domain, no copyright. Use at your own risk. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#include "jwt_tests.h"

START_TEST(test_jwks_ec_pub_missing)
{
	const char *json = "{\"kty\":\"EC\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Missing or invalid type for one of crv, x, or y for pub key";

	SET_OPS();

	jwk_set = jwks_create(json);

	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));

	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);

	ck_assert_str_eq(exp, jwks_item_error_msg(item));

	jwks_free(jwk_set);
}
END_TEST

START_TEST(test_jwks_ec_pub_bad_type)
{
	const char *json = "{\"kty\":\"EC\",\"crv\":\"prime6v1\",\"x\":\"sd+#(@#($(ada\",\"y\":1}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Missing or invalid type for one of crv, x, or y for pub key";

	SET_OPS();

	jwk_set = jwks_create(json);

	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));

	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);

	ck_assert_str_eq(exp, jwks_item_error_msg(item));

	jwks_free(jwk_set);
}
END_TEST

START_TEST(test_jwks_ec_pub_bad64)
{
	const char *json = "{\"kty\":\"EC\",\"crv\":\"prime6v1\",\"x\":\"\",\"y\":\"asaad\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Unsupported EC curve [prime6v1]";

	SET_OPS();

	jwk_set = jwks_create(json);

	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));

	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);

	ck_assert_str_eq(exp, jwks_item_error_msg(item));

	jwks_free(jwk_set);
}
END_TEST

START_TEST(test_jwks_ec_pub_bad_points)
{
	const char *json = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"YmFkdmFsdWUK\",\"y\":\"YmFkdmFsdWUK\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Error generating pub key from components";

	SET_OPS();

	jwk_set = jwks_create(json);

	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));

	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);

	ck_assert_str_eq(exp, jwks_item_error_msg(item));

	jwks_free(jwk_set);
}
END_TEST

/* A valid curve with x or y that fails base64url decoding (a single char is an
 * invalid length, so jwt_base64uri_decode rejects it). This exercises the
 * component-decode failure path that the bad64 test above skips, since that one
 * trips on the curve name first. Rejected consistently on every backend. */
START_TEST(test_jwks_ec_pub_bad_component_decode)
{
	const char *json_x = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"A\","
		"\"y\":\"AQAB\"}";
	const char *json_y = "{\"kty\":\"EC\",\"crv\":\"P-256\","
		"\"x\":\"AQAB\",\"y\":\"A\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Error generating pub key from components";

	SET_OPS();

	jwk_set = jwks_create(json_x);
	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));
	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);
	ck_assert_str_eq(exp, jwks_item_error_msg(item));
	jwks_free(jwk_set);

	jwk_set = jwks_create(json_y);
	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));
	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);
	ck_assert_str_eq(exp, jwks_item_error_msg(item));
	jwks_free(jwk_set);
}
END_TEST

/* x/y that base64url-decode to more octets than the P-256 field length (32).
 * The point cannot be valid and must be rejected on every backend. */
START_TEST(test_jwks_ec_pub_oversized)
{
	const char *json = "{\"kty\":\"EC\",\"crv\":\"P-256\","
		"\"x\":\"" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "\","
		"\"y\":\"" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;

	SET_OPS();

	jwk_set = jwks_create(json);

	ck_assert_ptr_nonnull(jwk_set);
	ck_assert(!jwks_error(jwk_set));

	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	ck_assert_int_ne(jwks_item_error(item), 0);

	jwks_free(jwk_set);
}
END_TEST

/* Issue #407: an ES* algorithm is defined on exactly one curve (@rfc{7518,3.4},
 * @rfc{8812,3.2}), and the key size does not pin it. The test keys below are
 * the committed P-256 and secp256k1 keys (ec_key_prime256v1.json,
 * ec_key_secp256k1.json) with no "alg", so that only the curve decides. */
#define P256_XY	"\"x\":\"Y--DdSpCZ5oF3j__h-SdNJIwvB5aI4AXzpRErGUjWrM\"," \
		"\"y\":\"_bSTCXlDeU-pZZbOKDUVLANspSIeuKZfTM8rtXFG_RU\""
#define P256_D	"\"d\":\"wDvSCv8kxkqIVTYPpgEm4Efs6lKzf-95W8Qej4F1yEM\""
#define K1_XY	"\"x\":\"7xdE1j-vQLoWBnhP7Mn70yNhPDCO6pytCqMJTeJ7_90\"," \
		"\"y\":\"795Zo2s891l9E7Jb57g9CEvRVGk_LJ7Hy0ixzGcV8UE\""
#define K1_D	"\"d\":\"zTih0G_1ZdZupZhb7SgOyqsoe2dudSWNPtM4Vt2OYJk\""
#define P384_XY	"\"x\":\"omxC9ycc8AkXSwWQpu1kN5Fmgy_sD_KJqN3tlSZmUEZ3w3c6KYJfK97PMOSZQaUd\"," \
		"\"y\":\"eydBoq_IOglQQOj8zLqubq5IpaaUiDQ50eJg79PvXuLiVUH98cBL_o8sDVB_sGzz\""
#define P521_XY	"\"x\":\"_axE26pXWXesAjcTP_2Tfe4EcF4A3LuqgpIFzrftiztViq0-5deUvfcxuPIFk-ANVinlAOzgZWpFS0kheI7KJAY\"," \
		"\"y\":\"3fOHn5ZTU08AAjau0CoZe9GSPUC4cnSy1nqetiKBW0YpBvhaY5FXnngvfHUHdmkFSVLCS6N-LXoi_dm0Fbo6snE\""

#define EC_JWK(crv, rest)	"{\"kty\":\"EC\",\"crv\":\"" crv "\"," rest "}"

/* Signed outside libjwt (OpenSSL, from tests/keys/pem-files) with a valid
 * signature: an "ES256" token by the secp256k1 key, and an "ES256K" token by
 * the P-256 key. Each verifies cryptographically under its key; the alg is
 * the wrong one for the curve. */
#define TOK_K1_ES256 "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9." \
	"eyJzdWIiOiJleHRlcm5hbCIsImlhdCI6MTQ3NTk4MDU0NX0." \
	"RqUhpXoPFR7dtuRuE37zcr2L0MPJWnmahyjnfjm0LmCZIsm5Ez97Lj6ZJ3uO-sVxDCI0fjPb78tTOzyD4TwMoQ"
#define TOK_P256_ES256K "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ." \
	"eyJzdWIiOiJleHRlcm5hbCIsImlhdCI6MTQ3NTk4MDU0NX0." \
	"0rLl2a7qD-H0ex0Vj5xrW4V6XPwXx2IhLjHJV9sTtWVPKpJCka5-Nj0Yx3Dv4Js6kW1cVuazK7ikmgWqvqdQOw"

/* Load one JWK. The set itself never fails; the item may. */
static jwk_set_t *ec_load(const char *json, const jwk_item_t **item)
{
	jwk_set_t *set = jwks_create(json);

	ck_assert_ptr_nonnull(set);
	ck_assert(!jwks_error(set));
	*item = jwks_item_get(set, 0);
	ck_assert_ptr_nonnull(*item);

	return set;
}

/* Whether the active backend loads a curve at all (GnuTLS has no secp256k1).
 * A backend that cannot load it still rejects the key, just at load time. */
static int ec_curve_loads(const char *jwk)
{
	const jwk_item_t *item;
	jwk_set_t *set = ec_load(jwk, &item);
	int ok = !jwks_item_error(item);

	jwks_free(set);

	return ok;
}

/* A "crv" that is not a JWK EC curve fails to load on every backend: the
 * brainpool curves (OpenSSL used to load them), OpenSSL's own names for the
 * NIST curves, and an OKP curve under kty "EC" (GnuTLS used to load it). */
START_TEST(test_ec_crv_unsupported)
{
	static const struct { const char *json, *msg; } bad[] = {
		{ EC_JWK("brainpoolP256r1",
			"\"x\":\"AZCRLdjp1mVWs_55WOHw0HxBhZoK394YPLz9ImQ2Hs8\","
			"\"y\":\"ol0-D-8-WNWSQsOnGUbbWX6j4w3_AG9aPdnCXGKbBoA\""),
		  "Unsupported EC curve [brainpoolP256r1]" },
		{ EC_JWK("brainpoolP384r1",
			"\"x\":\"gqQnrvujgulY_Y6CGtxhbabfiZfZ5w6TFqlVuooSx-WbH9zVeOR1a8S1pfuROFMm\","
			"\"y\":\"F4RAdnTUCuzryIZy_3rjjLUV8JOesIMnXNBF0Mjrkq1GKjLOhz0TlKX39nsmDsnC\""),
		  "Unsupported EC curve [brainpoolP384r1]" },
		{ EC_JWK("prime256v1", P256_XY),
		  "Unsupported EC curve [prime256v1]" },
		{ EC_JWK("secp384r1", P384_XY),
		  "Unsupported EC curve [secp384r1]" },
		{ EC_JWK("Ed25519", "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\","
				    "\"y\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\""),
		  "Unsupported EC curve [Ed25519]" },
	};
	const jwk_item_t *item;
	jwk_set_t *set;
	size_t i;

	SET_OPS();

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		set = ec_load(bad[i].json, &item);
		ck_assert_int_ne(jwks_item_error(item), 0);
		ck_assert_str_eq(jwks_item_error_msg(item), bad[i].msg);
		jwks_free(set);
	}
}
END_TEST

/* @rfc{8812,3.2} An EC JWK whose "alg" is an ECDSA algorithm on another curve
 * does not load. One whose "alg" is not ES* (here a JWE "ECDH-ES") does. */
START_TEST(test_ec_alg_crv_mismatch_load)
{
	static const struct { const char *crv, *xy, *alg; } bad[] = {
		{ "secp256k1",	K1_XY,		"ES256"  },
		{ "P-256",	P256_XY,	"ES256K" },
		{ "P-256",	P256_XY,	"ES384"  },
		{ "P-384",	P384_XY,	"ES256"  },
		{ "P-384",	P384_XY,	"ES512"  },
		{ "P-521",	P521_XY,	"ES384"  },
	};
	const jwk_item_t *item;
	char json[512], msg[128];
	jwk_set_t *set;
	size_t i;
	int loads;

	SET_OPS();

	for (i = 0; i < ARRAY_SIZE(bad); i++) {
		/* The same key without the "alg": does this backend load the
		 * curve? If not, the key is rejected for that already. */
		snprintf(json, sizeof(json),
			 "{\"kty\":\"EC\",\"crv\":\"%s\",%s}", bad[i].crv,
			 bad[i].xy);
		loads = ec_curve_loads(json);

		snprintf(json, sizeof(json),
			 "{\"kty\":\"EC\",\"crv\":\"%s\",\"alg\":\"%s\",%s}",
			 bad[i].crv, bad[i].alg, bad[i].xy);
		set = ec_load(json, &item);
		ck_assert_int_ne(jwks_item_error(item), 0);
		if (loads) {
			snprintf(msg, sizeof(msg),
				 "JWK alg %s does not match crv %s",
				 bad[i].alg, bad[i].crv);
			ck_assert_str_eq(jwks_item_error_msg(item), msg);
		}
		jwks_free(set);
	}

	/* Not an ECDSA alg: the curve is not the alg's business. */
	set = ec_load(EC_JWK("P-256", "\"alg\":\"ECDH-ES\"," P256_XY), &item);
	ck_assert_int_eq(jwks_item_error(item), 0);
	jwks_free(set);

	/* The matching pair loads. */
	set = ec_load(EC_JWK("P-384", "\"alg\":\"ES384\"," P384_XY), &item);
	ck_assert_int_eq(jwks_item_error(item), 0);
	ck_assert_int_eq(jwks_item_alg(item), JWT_ALG_ES384);
	jwks_free(set);
}
END_TEST

/* Sign with a key on the wrong curve for the alg: refused at generate time. */
static void ec_sign_check(const char *jwk, jwt_alg_t alg, const char *msg)
{
	jwt_builder_auto_t *b = NULL;
	char_auto *tok = NULL;
	const jwk_item_t *item;
	jwk_set_t *set;

	set = ec_load(jwk, &item);
	if (jwks_item_error(item)) {
		/* A curve this backend cannot load: rejected already. */
		jwks_free(set);
		return;
	}

	b = jwt_builder_new();
	ck_assert_ptr_nonnull(b);
	ck_assert_int_eq(jwt_builder_setkey(b, alg, item), 0);
	tok = jwt_builder_generate(b);

	if (msg == NULL) {
		ck_assert_ptr_nonnull(tok);
	} else {
		ck_assert_ptr_null(tok);
		ck_assert_str_eq(jwt_builder_error_msg(b), msg);
	}

	jwks_free(set);
}

START_TEST(test_ec_sign_wrong_curve)
{
	SET_OPS();

	/* Every backend loads P-256. */
	ck_assert_int_eq(ec_curve_loads(EC_JWK("P-256", P256_XY)), 1);

	ec_sign_check(EC_JWK("secp256k1", K1_XY "," K1_D), JWT_ALG_ES256,
		      "Key curve secp256k1 does not match alg ES256");
	ec_sign_check(EC_JWK("P-256", P256_XY "," P256_D), JWT_ALG_ES256K,
		      "Key curve P-256 does not match alg ES256K");

	/* The right curve still signs. */
	ec_sign_check(EC_JWK("P-256", P256_XY "," P256_D), JWT_ALG_ES256, NULL);
	ec_sign_check(EC_JWK("secp256k1", K1_XY "," K1_D), JWT_ALG_ES256K, NULL);
}
END_TEST

/* Verify a token whose (valid) signature is by a key on the wrong curve for
 * its alg, with the key set on the checker and from a keyring. */
static void ec_verify_check(const char *jwk, jwt_alg_t alg, const char *token,
			    const char *msg)
{
	jwt_checker_auto_t *c = NULL, *r = NULL;
	char ring[512];
	const jwk_item_t *item;
	jwk_set_t *set, *keyring;

	set = ec_load(jwk, &item);
	if (jwks_item_error(item)) {
		jwks_free(set);
		return;
	}

	c = jwt_checker_new();
	ck_assert_ptr_nonnull(c);
	ck_assert_int_eq(jwt_checker_setkey(c, alg, item), 0);
	ck_assert_int_ne(jwt_checker_verify(c, token), 0);
	ck_assert_str_eq(jwt_checker_error_msg(c), msg);

	/* A keyring scan reaches the same check, and no key verifies. */
	snprintf(ring, sizeof(ring), "{\"keys\":[%s]}", jwk);
	keyring = jwks_create(ring);
	ck_assert_ptr_nonnull(keyring);
	ck_assert_int_eq(jwks_error_any(keyring), 0);

	r = jwt_checker_new();
	ck_assert_ptr_nonnull(r);
	ck_assert_int_eq(jwt_checker_setkeyring(r, keyring,
						JWT_VERIFY_POLICY_ANY), 0);
	ck_assert_int_ne(jwt_checker_verify(r, token), 0);
	ck_assert_ptr_nonnull(strstr(jwt_checker_error_msg(r), msg));

	jwks_free(keyring);
	jwks_free(set);
}

START_TEST(test_ec_verify_wrong_curve)
{
	SET_OPS();

	ec_verify_check(EC_JWK("secp256k1", K1_XY), JWT_ALG_ES256,
			TOK_K1_ES256,
			"Key curve secp256k1 does not match alg ES256");
	ec_verify_check(EC_JWK("P-256", P256_XY), JWT_ALG_ES256K,
			TOK_P256_ES256K,
			"Key curve P-256 does not match alg ES256K");
}
END_TEST

/* A PEM key on a curve that is not a JWK curve is never exported as one (the
 * OpenSSL exporter used to label a brainpool key "P-256"/"P-384"), nor turned
 * into an HMAC key made of its PEM text by a backend that parses it. A backend
 * that cannot parse the PEM at all treats it as any other non-key input.
 *
 * Without the HMAC fallback the error says which of the two it is: "Unsupported
 * key type or curve" means the backend parsed the key, and then the fallback
 * must not apply either. Each backend parses at least one of these keys
 * (OpenSSL all of them, MbedTLS the brainpool ones, GnuTLS the P-224 one), so
 * every backend is held to that. */
#define MSG_UNSUPPORTED	"Unsupported key type or curve"
#define MSG_NOT_A_KEY	"Could not parse key as PEM, DER, or HMAC"

START_TEST(test_ec_pem_unsupported_curve)
{
	static const char *const pems[] = {
		"ec_key_brainpoolP256r1.pem",
		"ec_key_brainpoolP256r1_pub.pem",
		"ec_key_brainpoolP384r1_pub.pem",
		"ec_key_secp224r1.pem",
		"ec_key_secp224r1_pub.pem",
	};
	char path[1024];
	int parsed = 0;
	size_t i;

	SET_OPS();

	for (i = 0; i < ARRAY_SIZE(pems); i++) {
		jwk_set_t *set;
		const jwk_item_t *item;
		int unsupported;

		snprintf(path, sizeof(path), KEYDIR "/pem-unsupported/%s",
			 pems[i]);

		/* No HMAC fallback: always an error, and no key. */
		set = jwks_create_fromkey_file(path, JWK_KEY_NONE);
		ck_assert_ptr_nonnull(set);
		ck_assert_int_ne(jwks_error(set), 0);
		ck_assert_uint_eq(jwks_item_count(set), 0);
		unsupported = !strcmp(jwks_error_msg(set), MSG_UNSUPPORTED);
		if (!unsupported)
			ck_assert_str_eq(jwks_error_msg(set), MSG_NOT_A_KEY);
		parsed += unsupported;
		jwks_free(set);

		/* With it: the same error for a key the backend parsed, and
		 * the "oct" fallback only for one it did not. Never EC. */
		set = jwks_create_fromkey_file(path, JWK_KEY_TRY_HMAC);
		ck_assert_ptr_nonnull(set);
		item = jwks_item_get(set, 0);
		if (unsupported) {
			ck_assert_int_ne(jwks_error(set), 0);
			ck_assert_str_eq(jwks_error_msg(set), MSG_UNSUPPORTED);
			ck_assert_ptr_null(item);
		} else {
			ck_assert_int_eq(jwks_error(set), 0);
			ck_assert_ptr_nonnull(item);
			ck_assert_int_eq(jwks_item_kty(item),
					 JWK_KEY_TYPE_OCT);
		}
		jwks_free(set);
	}

	ck_assert_msg(parsed > 0, "%s parsed none of the keys",
		      jwt_test_ops[_i].name);
}
END_TEST

static Suite *libjwt_suite(const char *title)
{
	Suite *s;
	TCase *tc_core;
	int i = ARRAY_SIZE(jwt_test_ops);

	s = suite_create(title);

	tc_core = tcase_create("jwt_jwks_ec");

	/* EC specific error path tests */
	tcase_add_loop_test(tc_core, test_jwks_ec_pub_missing, 0, i);
	tcase_add_loop_test(tc_core, test_jwks_ec_pub_bad64, 0, i);
	tcase_add_loop_test(tc_core, test_jwks_ec_pub_bad_type, 0, i);
	tcase_add_loop_test(tc_core, test_jwks_ec_pub_bad_points, 0, i);
	tcase_add_loop_test(tc_core, test_jwks_ec_pub_bad_component_decode, 0, i);
	tcase_add_loop_test(tc_core, test_jwks_ec_pub_oversized, 0, i);

	/* ES* alg <-> curve binding (#407) */
	tcase_add_loop_test(tc_core, test_ec_crv_unsupported, 0, i);
	tcase_add_loop_test(tc_core, test_ec_alg_crv_mismatch_load, 0, i);
	tcase_add_loop_test(tc_core, test_ec_sign_wrong_curve, 0, i);
	tcase_add_loop_test(tc_core, test_ec_verify_wrong_curve, 0, i);
	tcase_add_loop_test(tc_core, test_ec_pem_unsupported_curve, 0, i);

	tcase_set_timeout(tc_core, 30);

	suite_add_tcase(s, tc_core);

	return s;
}

int main(void)
{
	JWT_TEST_MAIN("LibJWT JWKS Error Path Testing EC");
}
