/* Public domain, no copyright. Use at your own risk. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#include "jwt_tests.h"

START_TEST(rsa_pub_missing)
{
	const char *json = "{\"kty\":\"RSA\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Missing required RSA component: n or e";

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


START_TEST(rsa_pub_bad_type)
{
	const char *json = "{\"kty\":\"RSA\",\"n\":\"YmFkdmFsdWUK\",\"e\":1}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Error decoding pub components";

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

START_TEST(rsa_pub_bad64)
{
	const char *json = "{\"kty\":\"RSA\",\"n\":\"\",\"e\":\"asaadaaaaaa\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Error decoding pub components";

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

/* JWK member values MUST be base64url (RFC 7517 3 / draft-jones-json-web-key
 * 5). An "n"/"e" using the standard-base64 alphabet (here a '/') is not valid
 * base64url and must be rejected, not decoded leniently. */
START_TEST(rsa_pub_binary64)
{
	const char *json = "{\"kty\":\"RSA\",\"n\":"
		"\"2fyxRFHaYP2a4pbdTK/s9x4YWV7qAWwJMXMkbRmy51w\","
		"\"e\":\"2fyxRFHaYP2a4pbdTK/s9x4YWV7qAWwJMXMkbRmy51w\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;

	SET_OPS();

	jwk_set = jwks_create(json);

	ck_assert_ptr_nonnull(jwk_set);

	item = jwks_item_get(jwk_set, 0);
	ck_assert_ptr_nonnull(item);
	/* The non-base64url "n"/"e" fail to decode, so the item is in error. */
	ck_assert_int_ne(jwks_item_error(item), 0);

	jwks_free(jwk_set);
}
END_TEST

START_TEST(rsa_priv_missing)
{
	const char *json = "{\"kty\":\"RSA\",\"n\":\"YmFkdmFsdWUK\","
		"\"e\":\"YmFkdmFsdWUK\",\"d\":\"YmFkdmFsdWUK\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Some priv key components exist, but some are missing";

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

START_TEST(rsa_priv_bad64)
{
	const char *json = "{\"kty\":\"RSA\",\"n\":\"YmFkdmFsdWUK\","
		"\"e\":\"YmFkdmFsdWUK\",\"d\":"
		"\"2fyxRFHaYP2a4pbdTK/s9x4YWV7qAWwJMXMkbRmy51w\","
		"\"p\":\"\",\"q\":\"=\",\"dp\":\"\",\"dq\":\"\",\"qi\":\"\"}";
	jwk_set_t *jwk_set = NULL;
	const jwk_item_t *item;
	const char exp[] = "Error decoding priv components";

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

START_TEST(rsa_short)
{
	const char token[] = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI"
		"xMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlh"
		"dCI6MTUxNjIzOTAyMn0.NHVaYe26MbtOYhSKkoKYdFVomg4i8ZJd8_-RU8VNb"
		"ftc4TSMb4bXP3l3YlNWACwyXPGffz5aXHc6lty1Y2t4SWRqGteragsVdZufDn"
		"5BlnJl9pdR_kdVFUsra2rWKEofkZeIC4yWytE58sMIihvo9H1ScmmVwBcQP6X"
		"ETqYd0aSHp1gOa9RdUPDvoXQ5oqygTqVtxaDr6wUFKrKItgBMzWIdNZ6y7O9E"
		"0DhEPTbE9rfBo6KTFsHAZnMg4k68CDp2woYIaXbmYTWcvbzIuHO7_37GT79Xd"
		"Iwkm95QJ7hYC9RiwrV7mesbY4PAahERJawntho0my942XheVLmGwLMBkQ";
	jwt_builder_auto_t *builder = NULL;
	jwt_checker_auto_t *checker = NULL;
	char *out = NULL;
	int ret;

	SET_OPS();

	builder = jwt_builder_new();
	ck_assert_ptr_nonnull(builder);
	ck_assert_int_eq(jwt_builder_error(builder), 0);

	read_json("rsa_key_1024.json");
	ret = jwt_builder_setkey(builder, JWT_ALG_RS256, g_item);
	ck_assert_int_eq(ret, 0);

	out = jwt_builder_generate(builder);
	ck_assert_ptr_null(out);
	ck_assert_str_eq(jwt_builder_error_msg(builder),
			"Key too short for RSA algs: 1024 bits");

	ret = jwt_builder_setkey(builder, JWT_ALG_RS256, g_item);
	ck_assert_int_eq(ret, 0);

	checker = jwt_checker_new();
	ck_assert_ptr_nonnull(checker);
	ck_assert_int_eq(jwt_checker_error(checker), 0);

	ret = jwt_checker_setkey(checker, JWT_ALG_RS256, g_item);
        ck_assert_int_eq(ret, 0);

	ret = jwt_checker_verify(checker, token);
	ck_assert_int_ne(ret, 0);
	ck_assert_str_eq(jwt_checker_error_msg(checker),
			 "Key too short for RSA algs: 1024 bits");

	free_key();
}
END_TEST

START_TEST(rsa_ec_short)
{
	jwt_builder_auto_t *builder = NULL;
	int ret;

	SET_OPS();

	builder = jwt_builder_new();
	ck_assert_ptr_nonnull(builder);
	ck_assert_int_eq(jwt_builder_error(builder), 0);

	/* Algorithm confusion: an RSA JWK must not be settable for EC or
	 * EdDSA algorithms (GHSA-q843-6q5f-w55g). setkey rejects up front
	 * regardless of which incompatible alg is requested. */
	read_json("rsa_key_1024.json");

	ret = jwt_builder_setkey(builder, JWT_ALG_ES256, g_item);
	ck_assert_int_ne(ret, 0);
	ck_assert_str_eq(jwt_builder_error_msg(builder),
			"Key type does not match algorithm");
	jwt_builder_error_clear(builder);

	ret = jwt_builder_setkey(builder, JWT_ALG_EDDSA, g_item);
	ck_assert_int_ne(ret, 0);
	ck_assert_str_eq(jwt_builder_error_msg(builder),
			"Key type does not match algorithm");
	jwt_builder_error_clear(builder);

	ret = jwt_builder_setkey(builder, JWT_ALG_ES384, g_item);
	ck_assert_int_ne(ret, 0);
	ck_assert_str_eq(jwt_builder_error_msg(builder),
			"Key type does not match algorithm");
	jwt_builder_error_clear(builder);

	ret = jwt_builder_setkey(builder, JWT_ALG_ES512, g_item);
	ck_assert_int_ne(ret, 0);
	ck_assert_str_eq(jwt_builder_error_msg(builder),
			"Key type does not match algorithm");

	free_key();
}
END_TEST

/*
 * RSASSA-PSS salt length (RFC 7518 3.5: the salt is the same size as the
 * hash). Every backend must accept a signature whose salt length equals the
 * hash length and reject any other salt length, even though such a
 * signature is otherwise valid RSASSA-PSS over the same input with the same
 * key.
 *
 * The tokens below were signed outside libjwt with the OpenSSL CLI, e.g.:
 *
 *   openssl dgst -sha256 -sign rsa_pss_key_2048.pem \
 *	-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:N \
 *	-sigopt rsa_mgf1_md:sha256
 *
 * over the header {"alg":"PSxxx","typ":"JWT"} and the payload
 * {"iat":1475980545,"sub":"pss-saltlen"}. The pss* tokens use the key in
 * rsa_pss_key_2048*.json; the notpss* tokens use the 4096-bit plain RSA
 * key with no "alg" in rsa_pss_key_2048_notpss*.json. Each salt length was
 * confirmed with "openssl pkeyutl -verify" (passes only at exactly N).
 */
/* PS256, salt length 0 */
static const char pss256_salt0[] =
	"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.JFoXQhyxCfVVU9fKFGt2mhqLXW4ScnU"
	"1VcWZ66Hahn_GxXEh3Qeq8BnwTd-nJgMQGPzUofiiXDkNMd3UstLhfIenUmc"
	"HhlHFiKizFDYCTFu_DdOAMeZKHe3-m_1lS1_mlRMXKVHOw4mUFX1WKs2xrY8"
	"mH9t7FPkjC-qFi5nzbpd-qeSM_9EpWC6TK2TqQMCuwAkDDwlPFzFiRzekWBc"
	"mnRXSKUxsxz5n97hAQF7UdQxCKS_dNvod_HR1ZJKMbJchMYISBPVmD6Mi8ij"
	"nm6sxjmU_hka61LLneTRIQtH7kPrUYNmhAvuG0eUGTSbB0l7wgMfKzv1Dqvx"
	"duGFWiugzeQ";

/* PS256, salt length 32 (= SHA-256 output) */
static const char pss256_salt32[] =
	"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.Q6h_ZB9N8qLFY_q5gfsu-BNuiJbruca"
	"PpJ5jRVxq7nMwETyZ18-0z1TE9bgU4IJzBcr5GadBhHTF7y_KoPg8BYeWWVt"
	"YofqCnWv-K1pHEJQjQakw1Y7NfSxWqMVtXYVaQU4wF3BYOy5L-c1-j0zm6XA"
	"qelEK_R7RPbq4JASxZFFt8LMsZimAOAPECj5RusNTFggcMAeHT0xPsdhjCDD"
	"aW636VFzQE7xCqHcVqeSBeAA6SNYpd9z3Sr6aMkorMBJdISglTgaSL3bm5Ju"
	"T1m4f90LNo7jRc8CufFsGRv7CYloMilg4j93Nxx128cwS5Tb14Z7dYRxzvB5"
	"1HCAMqWzj0w";

/* PS256, salt length 222 (maximum for 2048-bit) */
static const char pss256_saltmax[] =
	"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.EkHVGgCmGoh4gcRd3-G8RDkyfLFZKub"
	"gah0CxdZ-dyxDWXSylAlSFllPHbL19f25mLVs8cX2Asy3pEBGGE3AyjW9GVX"
	"AwzJ5klE-_cJ46KfHw26n853l9eMHn800DeC9M6Drmq_pLaYCRQRysjALrYi"
	"uUd8gS1TcANIirmVWE7D5FrgDD7DxUhprSZWfRXB1KZs7GKxF0xR0BDb0aBE"
	"qZOnNRimlzepwfyU8gvmSNxMhZ3MgZtAd_pigz1lwqKgDIuJ1GD8Ix065myV"
	"b6wGwnVc8EWfZV_ByLyZFzl4h9ONUEDXd9k7sHA9NZTafvHC78B7yUxjI6_u"
	"vE7lSAqtL_Q";

/* PS384, salt length 0 */
static const char pss384_salt0[] =
	"eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.RJOFNO-5WYj239S6QJgetXHhn2qmu_p"
	"CSJa3SfzRx0C1SNVdbiQK-3GKJrOAedd4jsE534jlWUl4JM0ZYdWO1OVXFQL"
	"UM5ZG2qEtcIAH1orHw_8YGiQ4oEme9__x6R5WCOZi9v7OWLIvlrUnTCXqWcz"
	"eylA6LgF5N4MwvvXyl0TieAzgyiheEnQxCMCqjf4U8GQI_wKxOKmDdvMvHiL"
	"N_HznKQ4xwdTQ5ReHOkf860azQRqZ8PlEVQfHeJC0wBQauOpkiA4CKS5KvbI"
	"ZdU5AAlOuWqx_vOtz43hPE9mrxn0kCVj2YuhnEk7EWIqGsV63jkiBinsgzVK"
	"DPIgA9Fe7Ww";

/* PS384, salt length 48 (= SHA-384 output) */
static const char pss384_salt48[] =
	"eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.Lo321pfAN2CKngs0Jvsx94zAqQz-R-x"
	"E6LuKLWaP6n1XTHUVJCuyAM9ZDAmLTCG7bnOU-PHSPGoy4Bk2qcFqoeEiOJR"
	"coXMQfRfJdAd5i5koA0g8szNEjDs78II4-jqZuKQtf9a6D0nXsNrGiE9iFWF"
	"oV8wlsqVCXoeeP07AhX66hqTyY3CnVWst7csi2ElbZLL_XdbbcphY7NOYs1s"
	"DcxzY2OrPj9jRc_ktW4Xp4yvHYpgsL0ELNiN-R-eWHIzXqyOttiEfiHi9QpI"
	"NYmvxJHM_lE4ti3wzqp9QIcHzZFYg8LF1t74SR92rs7_MMSfd64lIW-3mEcg"
	"hC2NGE_Y17A";

/* PS384, salt length 206 (maximum for 2048-bit) */
static const char pss384_saltmax[] =
	"eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.BUA2ViIBl4JRYlx5N8JP99GYv6J1Zxy"
	"RNPEW4J0aiAvru_boPda0CihNNCWZ2OyPzVIL8VUCmjALz8lQ8Z1NBcfOaMr"
	"zMDJvLyuquvCTyGvhgtG7SKyeXea9z-qCkqhk4PGwVWywzEkMH2nZ3ZABDKX"
	"Ft188LOge-laWVg1ujROU0wU5NS1EpQyulJ_RQ7uDXATg4NGFRr_JLnwmwpO"
	"rd1eO_quYpib6ltu8Jm2vLIKYTrpI_mO2N_sosGxitzNiAvQZDy1mklT6MW4"
	"KO8tjl-weQwmCwDtAtP42gePUVzAeDhs4ggwRGsOTo1SZfKHc4Ke9wHVs-RM"
	"zABW3QANcbQ";

/* PS512, salt length 0 */
static const char pss512_salt0[] =
	"eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.cdVCpw0bi2nP5p8vYC_qeMllGXCe6AX"
	"IoEbA8Q_wL_aDT0pHSXZleOP-SV1Q7sgzlKvTwep89TUc_0oTzneCQ3EPit1"
	"52lHNcKj9anlPAfsm5eo8O7QWE20yAz7i_CZOzeTgUbavxbPhEopfkkhoEve"
	"KWA6uZqDwgaVt3y93CLjA_dbnGLLhUxMxJ4F3uR86z1oiN21W90pX0kdwfmp"
	"EH9MUqGm3JhIpGQoXfOOG8qKo6ZMsANUuNDDvBKKiXlEgDMNDUCV9KNRFxYy"
	"pFXFyQGEPc7WGMkqLo-oT6kGdiKa-JXOhel6votRdtcNMv_9vbsuwgtTjfH7"
	"WM2bdVlFxqQ";

/* PS512, salt length 64 (= SHA-512 output) */
static const char pss512_salt64[] =
	"eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.iVJW2Ep8g256twEoxN6jhDxB30YyoH-"
	"XpWNKaRlIAl9sXO9YEd-uQ_9Owmsxv_FE5qr4ALicDHJBPuderzkiqt21su0"
	"F1KtPLuBtRx0uVSY0Kx0pPejlhWGSROeKS6oTbsg5lzp-FxV8JK8tqYvjT_3"
	"gREBtoH2ZCBK0SxdbkOinSLpEcStkmCvBQQRLiFjQkZusjXLl_VvlGEqHi5V"
	"S1xeGmwTBDCvRRh5rgTthC4J4geIgisRGn8XLZ3D95K98_29XNSKEoPwWHW1"
	"VZ-XkT4GzzESu_XrYkXo1OVMVhggR8WpYAb0Er71pHgGbUfesWENlH7u4A8v"
	"YUfw91jIP_g";

/* PS512, salt length 190 (maximum for 2048-bit) */
static const char pss512_saltmax[] =
	"eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.QQH6kFNyJbkMhzxXMKZsNi0yS1-aX0c"
	"E88PEXR8LGilNSLFTE77bVR7jF7zNC-NWUPyd7pw79SXf8mDveMFuuQTBIGQ"
	"kqr4UNW0oM1DOPkr33C6FES97yU4UdbjbgAERGSN3-CQjSrlkWgREHdBiYns"
	"V0L3zMz9NSAGak6duUR-lTSMo5l9ZvM3RHQzjApdSjKhOUFBTDWf_c6tDJHB"
	"b3nQVVGrmwYJrQIoi1FyV6KxyynC3nySDWnlrlLR86yX9PM2XkGWG-J5517i"
	"apspO9QGOSXewSr6he3Z1KmoTQWLtRTO31Bv_eDU94OxWv7-F7kj7gc0lMNG"
	"lQ8kjtws4Hw";

/* PS256 with the plain RSA (4096-bit) key, salt length 0 */
static const char notpss256_salt0[] =
	"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.Oq9phcEQn2KbChlNK0l-F-OMHDsWzXK"
	"M-f-ZWp2P-AxxRwAmrMFTMSOY6DGoy2mExzY35C3bzyVHgTQUz09dy-D7OXf"
	"wQCa8cuVP89y1tO6Ofra-myzO6PQ2zgIbhbj0sAV4NAHsTmuJ65i3p0qgjip"
	"Iqr3I-S0_XBxWmkMi6X5B3RyzW8BBoAPN8QFGBWP_p9W8f6b5nucsOJWYdJI"
	"2-glS3EO_lagMcFs5kMwPRX_A0ALlMSM8BcB0QFwhTZjDq5MY3H_8VIvSBr_"
	"YvH3TTBV0Ok9F1Je1bpXiS-D8KELo601-7cFTgO1Hg00ZzPhlY4w7jLdWc98"
	"hA7A1mJUwPoTK4GowtmrekvLIIsLdff_3zrqIiKq0HVz8jpfO_hR2UWgZTAn"
	"OxBJPySpDagxYEDrBytvFUaezGugGCnP1GO5Urrpt38M8rrrqzO8YI0NcarN"
	"H6FdXsxYs7FwDOCWPd0Ir9gMglFxQWqSbH_Do95G-oGH3Ucutlz9pgmY2luM"
	"SdTlE1SECksAtb5Ie1hKYfi_eui5n0sNVdqCdCwKWXefeZ7qE0uI0w2juoOU"
	"lbixR8c7IsempRclIslTORVyWvk9Z3osZ3Ts8Cb0dINZ7U4Fr_NreBLjpAsK"
	"sDAUqDF_bFdqvtg2aWd9XLNoPGbkHen3hkIEIRQ8OWw2odJGbGw8";

/* PS256 with the plain RSA (4096-bit) key, salt length 32 */
static const char notpss256_salt32[] =
	"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.L7LeC2YxaPoRPqWGtdppcNT_hhINFA5"
	"wI2dgZ5Qm18aa1jj33SRmM4eCKVW4MrLnpziSaB84sRr_xQKA6LZVWJO4hNo"
	"geoKGxdXVIXUjn9FF2cdHE4RuKowAGvs2AMiVRoe3zQh9pzsKIuptrS6oE9p"
	"XWzWE6ADyh5T9-jwL0BBU1IfaRPNRdHjyjYPp1I6kyhCvz3Ewz23a1CwrmTf"
	"3o-p0NFcv4BfRxBL1PDcyOWIRMW5Dmtp0Cwi9MIXDryfZpPFuMAPgfycGOLY"
	"k2Eb20rBy9YDSDMOC6pfdPh90JgVtY-cjuHoCUWbCjXatobCldhm68GpswXy"
	"Pys5iyxeKVEZiS_zR56L25CD4MLiPVVQekvtSrj90OrcPVa2ojJir84X81eb"
	"d1c0guGFBbE3WJCEkV7Z9o2dJH7iY48F8dS-TrGExw8r72P_IOJqJNaWMvHe"
	"xBuqp96TPxvcl2OLuOWwR8xTQKKbSjMdVSYAh6nACVxE-wkAy1WIpGGKQhO-"
	"CnCuQtkppehOEknYVRpZiiHNH5S6JS7RoGERqhR3PGkhbpkiI4hFWfEEmSH7"
	"zljlTjUYPDQggIhiqx1A-_ekjr08XqNZru30_6XzTFkWl5nGVjD0sMiChSCh"
	"ToaomW_d84pcoA416zFbEcDNDtuytPHXhYcIDJjtH1O2qDqbB3ZM";

/* PS256 with the plain RSA (4096-bit) key, salt length 478 (maximum) */
static const char notpss256_saltmax[] =
	"eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE0NzU5ODA1NDU"
	"sInN1YiI6InBzcy1zYWx0bGVuIn0.qXzISL4Q2YbUyQ1SLftPOTNH6jEACxl"
	"Sjy1Syd6kdVscTvMF4442TwpCkZ1_QUEV-MpR5g88U5xrlOUfxFcE7ZYFZ4k"
	"1tBg7Qt-8-JiXX3PXAtY22sHcQpULBjAtQOtQ8y9NlYWUIwTipCVxq3_AZyW"
	"oG50or7vW_WxBP9mn-5r_bTu5O_ncAleC7ISlz78vODRcCnb0e3vgfEOc8Kx"
	"s7KU4rCyoExGIRO-0wGiyPzZ6oTTGFm6r9ko_c5XeFdaRa1qbtWLGIeZFMGH"
	"xcOspDznvD-tb8vmvaaJ55Y-l49DNqP82rMwvfuiRpCOQ8sr4EQVBaXsljs_"
	"gIuj3bSe4sNFLzOGPheyAoMo8kmiSDehEf9hFVYtlivAylDjA9yALjwf2cds"
	"tl_ykcvzm4JCkQsVuXBD-UdsBk2Nf9fS9XhteuUbR4UyXxSl3lCzpexb6o9-"
	"DnbYyep00YfGA_vd1qBDoaYsN3rw9wtbiqVBSftET9lfJvmafSNUWALCsIOK"
	"-ajcXxYqsMrEw8AZM0u1S47YMfa4OZ06z1lNKW8bj5PeRMYghF7pi_4Vpqqc"
	"zZVQYxFwUmu_Ma_GcUqcQujmJsMp2R2zuH8JgSIY1vem1qyNgXp3G3vLJvM4"
	"BExk3Ll1Pe82IkjGOzfhppyFfo6bfHjtvQLSSlfk8CfPyhJ45Yk4";

struct pss_saltlen_case {
	jwt_alg_t alg;
	const char *key_file;
	const char *token;
	int expect_ok;
};

static const struct pss_saltlen_case pss_saltlen_cases[] = {
	{ JWT_ALG_PS256, "rsa_pss_key_2048_pub.json", pss256_salt0, 0 },
	{ JWT_ALG_PS256, "rsa_pss_key_2048_pub.json", pss256_salt32, 1 },
	{ JWT_ALG_PS256, "rsa_pss_key_2048_pub.json", pss256_saltmax, 0 },
	{ JWT_ALG_PS384, "rsa_pss_key_2048_384_pub.json", pss384_salt0, 0 },
	{ JWT_ALG_PS384, "rsa_pss_key_2048_384_pub.json", pss384_salt48, 1 },
	{ JWT_ALG_PS384, "rsa_pss_key_2048_384_pub.json", pss384_saltmax, 0 },
	{ JWT_ALG_PS512, "rsa_pss_key_2048_512_pub.json", pss512_salt0, 0 },
	{ JWT_ALG_PS512, "rsa_pss_key_2048_512_pub.json", pss512_salt64, 1 },
	{ JWT_ALG_PS512, "rsa_pss_key_2048_512_pub.json", pss512_saltmax, 0 },
	/* Plain RSA key with no "alg", pinned to PS256 by the checker */
	{ JWT_ALG_PS256, "rsa_pss_key_2048_notpss_pub.json", notpss256_salt0, 0 },
	{ JWT_ALG_PS256, "rsa_pss_key_2048_notpss_pub.json", notpss256_salt32, 1 },
	{ JWT_ALG_PS256, "rsa_pss_key_2048_notpss_pub.json", notpss256_saltmax, 0 },
};

static void pss_saltlen_check(int expect_ok)
{
	size_t n;

	for (n = 0; n < ARRAY_SIZE(pss_saltlen_cases); n++) {
		const struct pss_saltlen_case *c = &pss_saltlen_cases[n];
		jwt_checker_auto_t *checker = NULL;
		int ret;

		if (c->expect_ok != expect_ok)
			continue;

		read_json(c->key_file);

		checker = jwt_checker_new();
		ck_assert_ptr_nonnull(checker);

		ret = jwt_checker_setkey(checker, c->alg, g_item);
		ck_assert_int_eq(ret, 0);

		ret = jwt_checker_verify(checker, c->token);
		if (expect_ok) {
			ck_assert_msg(ret == 0, "case %zu (%s): %s", n,
				      jwt_alg_str(c->alg),
				      jwt_checker_error_msg(checker));
		} else {
			ck_assert_msg(ret != 0,
				      "case %zu (%s): off-length salt accepted",
				      n, jwt_alg_str(c->alg));
			/* Backends prefix the message, e.g. "JWT[OpenSSL]: " */
			ck_assert_ptr_nonnull(strstr(jwt_checker_error_msg(checker),
					     "Failed to verify signature"));
		}

		free_key();
	}
}

START_TEST(rsa_pss_saltlen_digest)
{
	SET_OPS();

	/* Control: salt length == hash length verifies on every backend,
	 * which proves the fixtures and keys are good. */
	pss_saltlen_check(1);
}
END_TEST

START_TEST(rsa_pss_saltlen_off)
{
	SET_OPS();

	/* Salt length 0 and the maximum must be rejected everywhere. */
	pss_saltlen_check(0);
}
END_TEST

static Suite *libjwt_suite(const char *title)
{
	Suite *s;
	TCase *tc_core;
	int i = ARRAY_SIZE(jwt_test_ops);

	s = suite_create(title);

	tc_core = tcase_create("jwt_jwks_rsa");

	/* RSA specific error path tests */
	tcase_add_loop_test(tc_core, rsa_pub_missing, 0, i);
	tcase_add_loop_test(tc_core, rsa_pub_bad64, 0, i);
	tcase_add_loop_test(tc_core, rsa_pub_bad_type, 0, i);
	tcase_add_loop_test(tc_core, rsa_pub_binary64, 0, i);
	tcase_add_loop_test(tc_core, rsa_priv_missing, 0, i);
	tcase_add_loop_test(tc_core, rsa_priv_bad64, 0, i);
	tcase_add_loop_test(tc_core, rsa_short, 0, i);
	tcase_add_loop_test(tc_core, rsa_ec_short, 0, i);
	tcase_add_loop_test(tc_core, rsa_pss_saltlen_digest, 0, i);
	tcase_add_loop_test(tc_core, rsa_pss_saltlen_off, 0, i);

	tcase_set_timeout(tc_core, 30);

	suite_add_tcase(s, tc_core);

	return s;
}

int main(void)
{
	JWT_TEST_MAIN("LibJWT JWKS Error Path Testing RSA");
}
