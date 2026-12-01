/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 *
 * Modified by the Syscoin project: cleanse transient key-derived buffers,
 * perform byte-size arithmetic in size_t, and expose narrow private adapters
 * for the separately specified scheduled-WOTS child profile. Its verification
 * adapter can supply parallel chain endpoints to the common compression step.
 */

/* === FIPS 205 Stateless Hash-Based Digital Signature Standard */

#include "slh_dsa.h"
#include "slh_adrs.h"
#include "slh_wots_internal.h" /* SYSCOIN: private scheduled-WOTS adapters */
#include "slh_var.h"
#include "slh_sys.h"
#include "../secure.h"

/* === Internal */

/* helper functions to compute "len = len1 + len2" */

static SLH_INLINE uint32_t get_len1(const slh_param_t *prm)
{
  return ((8 * prm->n + (prm->lg_w - 1)) / prm->lg_w);
}

/* === Computes len2 (Equation 5.3). */
/* Algorithm 1: gen_len2(n, lg_w) */

static SLH_INLINE uint32_t gen_len2(const slh_param_t *prm)
{
  uint32_t len2, cap, maxs;

  /* "When lg_w = 4 and 9 <= n <= 136, the value of len2 will be 3." */
  if (prm->lg_w == 4 && prm->n >= 9 && prm->n <= 136)
  {
    return 3;
  }

  maxs = get_len1(prm) * ((1 << prm->lg_w) - 1);
  len2 = 1;
  cap = 1 << prm->lg_w;
  while (cap < maxs)
  {
    len2++;
    cap <<= prm->lg_w;
  }
  return len2;
}

static SLH_INLINE uint32_t get_len(const slh_param_t *prm)
{
  return get_len1(prm) + gen_len2(prm);
}

/* Return signature size in bytes for parameter set *prm. */
size_t slh_sig_sz(const slh_param_t *prm)
{
  return (1 + (size_t) prm->k * (1 + prm->a) + prm->h +
          (size_t) prm->d * get_len(prm)) * prm->n;
}

/* === Compute the base 2**b representation of X. */
/* Algorithm 4: base_2b(X, b, out_len) */

static SLH_INLINE size_t base_2b(uint32_t *v, const uint8_t *x, uint32_t b,
                             size_t v_len)
{
  size_t i, j;
  uint32_t l, t, m;

  j = 0;
  l = 0;
  t = 0;
  m = (1 << b) - 1;
  for (i = 0; i < v_len; i++)
  {
    while (l < b)
    {
      t = (t << 8) + ((uint32_t) x[j++]);
      l += 8;
    }
    l -= b;
    v[i] = (t >> l) & m;
  }
  return j;
}

/* === Chaining function used in WOTS+ */
/* Algorithm 5: chain(X, i, s, PK.seed, ADRS) */
/* (see prm->chain) */

/* === Generate a WOTS+ public key. */
/* Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) */
/* (see xmms_node) */

/* === Generate a WOTS+ signature on an n-byte message. */
/* Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS) */

/* (wots_csum is a shared helper function for algorithms 7 and 8) */
static void wots_csum(uint32_t *vm, const uint8_t *m, const slh_param_t *prm)
{
  uint32_t csum, i, t;
  uint32_t len1, len2;
  uint8_t buf[4];

  len1 = get_len1(prm);
  len2 = gen_len2(prm);

  base_2b(vm, m, prm->lg_w, len1);

  csum = 0;
  t = (1 << prm->lg_w) - 1;
  for (i = 0; i < len1; i++)
  {
    csum += t - vm[i];
  }
  csum <<= (8 - ((len2 * prm->lg_w) & 7)) & 7;

  t = (len2 * prm->lg_w + 7) / 8;
  memset(buf, 0, sizeof(buf));
  slh_tobyte(buf, csum, t);

  base_2b(&vm[len1], buf, prm->lg_w, len2);
}

static size_t wots_sign(slh_var_t *var, uint8_t *sig, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, len;
  uint32_t vm[SLH_MAX_LEN];
  size_t n = prm->n;

  len = get_len(prm);
  wots_csum(vm, m, prm);

  for (i = 0; i < len; i++)
  {
    adrs_set_chain_address(var, i);
    prm->wots_chain(var, sig, vm[i]);
    sig += n;
  }
  return n * len;
}

/* === Compute a WOTS+ public key from a message and its signature. */
/* Algorithm 8: wots_PKFromSig(sig, M, PK.seed, ADRS) */

/* SYSCOIN: Shared endpoint compression for scalar and parallel recovery. */
static void wots_compress_endpoints(slh_var_t *var, uint8_t *pk,
                                    const uint8_t *endpoints, size_t size)
{
  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
  var->prm->h_t(var, pk, endpoints, size);
}

static void wots_pk_from_sig(slh_var_t *var, uint8_t *pk, const uint8_t *sig,
                             const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t i, t, len;
  uint32_t vm[SLH_MAX_LEN];
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
  size_t tmp_sz;

  wots_csum(vm, m, prm);

  len = get_len(prm);
  t = (1 << prm->lg_w) - 1;
  tmp_sz = 0;
  for (i = 0; i < len; i++)
  {
    adrs_set_chain_address(var, i);
    prm->chain(var, tmp + tmp_sz, sig + tmp_sz, vm[i], t - vm[i]);
    tmp_sz += n;
  }

  /* SYSCOIN: Use the same endpoint compression as the scheduled-WOTS verifier. */
  wots_compress_endpoints(var, pk, tmp, tmp_sz);
  syscoin_slhdsa_secure_zero(tmp, sizeof(tmp));
  syscoin_slhdsa_secure_zero(vm, sizeof(vm));
}

/* === Compute the root of a Merkle subtree of WOTS+ public keys. */
/* Algorithm 9: xmss_node(SK.seed, i, z, PK.seed, ADRS) */

static void xmss_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k, w1;
  int p;
  uint8_t *h0, h[SLH_MAX_HP][SLH_MAX_N];
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
  uint8_t *sk;
  size_t n = prm->n;
  size_t len = get_len(prm);

  p = -1;
  i <<= z;
  w1 = (1 << prm->lg_w) - 1;
  for (j = 0; j < (1u << z); j++)
  {
    adrs_set_key_pair_address(var, i);

    /* === Generate a WOTS+ public key. */
    /* Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) */
    sk = tmp;
    for (k = 0; k < len; k++)
    {
      adrs_set_chain_address(var, k);
      prm->wots_chain(var, sk, w1);
      sk += n;
    }
    adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
    h0 = p >= 0 ? h[p] : node;
    p++;
    prm->h_t(var, h0, tmp, len * n);

    /* this xmss_node() implementation is non-recursive */
    for (k = 0; (j >> k) & 1; k++)
    {
      adrs_set_type_and_clear(var, ADRS_TREE);
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p >= 1 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++; /* advance index */
  }
  syscoin_slhdsa_secure_zero(h, sizeof(h));
  syscoin_slhdsa_secure_zero(tmp, sizeof(tmp));
}

/* === Generate an XMSS signature. */
/* Algorithm 10: xmss_sign(M, SK.seed, idx, PK.seed, ADRS) */

static size_t xmss_sign(slh_var_t *var, uint8_t *sx, const uint8_t *m,
                        uint32_t idx)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k;
  uint8_t *auth;
  size_t sx_sz = 0;
  size_t n = prm->n;

  sx_sz = get_len(prm) * n;
  auth = sx + sx_sz;

  for (j = 0; j < prm->hp; j++)
  {
    k = (idx >> j) ^ 1;
    xmss_node(var, auth, k, j);
    auth += n;
  }
  sx_sz += prm->hp * n;

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);
  wots_sign(var, sx, m);

  return sx_sz;
}

/* === Compute an XMSS public key from an XMSS signature. */
/* Algorithm 11: xmss_PKFromSig(idx, SIGXMSS, M, PK.seed, ADRS) */

static void xmss_pk_from_sig(slh_var_t *var, uint8_t *root, uint32_t idx,
                             const uint8_t *sig, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t k;
  const uint8_t *auth;

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);

  wots_pk_from_sig(var, root, sig, m);
  adrs_set_type_and_clear(var, ADRS_TREE);

  auth = sig + (get_len(prm) * n);

  for (k = 0; k < prm->hp; k++)
  {
    adrs_set_tree_height(var, k + 1);
    adrs_set_tree_index(var, idx >> (k + 1));

    if (((idx >> k) & 1) == 0)
    {
      prm->h_h(var, root, root, auth);
    }
    else
    {
      prm->h_h(var, root, auth, root);
    }
    auth += n;
  }
}

/* === Generate a hypertree signature. */
/* Algorithm 12: ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf ) */

static size_t ht_sign(slh_var_t *var, uint8_t *sh, uint8_t *m, uint64_t i_tree,
                      uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  uint32_t j;
  size_t sx_sz;

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  sx_sz = xmss_sign(var, sh, m, i_leaf);

  for (j = 1; j < prm->d; j++)
  {
    xmss_pk_from_sig(var, m, i_leaf, sh, m);
    sh += sx_sz;

    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    xmss_sign(var, sh, m, i_leaf);
  }

  return sx_sz * prm->d;
}

/* === Verify a hypertree signature. */
/* Algorithm 13: ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root) */

static int ht_verify(slh_var_t *var, const uint8_t *m, const uint8_t *sig_ht,
                     uint64_t i_tree, uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  uint32_t j;
  uint8_t node[SLH_MAX_N] = {0};
  size_t st_sz;

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);

  xmss_pk_from_sig(var, node, i_leaf, sig_ht, m);

  st_sz = ((size_t) prm->hp + get_len(prm)) * prm->n;

  for (j = 1; j < prm->d; j++)
  {
    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    sig_ht += st_sz;
    xmss_pk_from_sig(var, node, i_leaf, sig_ht, node);
  }

  j = memcmp(node, var->pk_root, prm->n) == 0;
  syscoin_slhdsa_secure_zero(node, sizeof(node));
  return (int)j;
}

/* === Generate a FORS private-key value. */
/* Algorithm 14: fors_SKgen(SK.seed, PK.seed, ADRS, idx) */

/* ( see prm->fors_hash() ) */

/* === Computes the root of a Merkle subtree of FORS public values. */
/* Algorithm 15: fors_node(SK.seed, i, z, PK.seed, ADRS) */

static void fors_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint8_t h[SLH_MAX_A][SLH_MAX_N], *h0;
  uint32_t j, k;
  int p;

  p = -1;
  i <<= z;
  for (j = 0; j < (1u << z); j++)
  {
    /* fors_SKgen() + hash */
    adrs_set_tree_index(var, i);
    h0 = p >= 0 ? h[p] : node;
    p++;
    prm->fors_hash(var, h0, 1);

    /* this fors_node() implementation is non-recursive */
    for (k = 0; (j >> k) & 1; k++)
    {
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p > 0 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++; /* advance index */
  }
  syscoin_slhdsa_secure_zero(h, sizeof(h));
}

/* === Generates a FORS signature. */
/* Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS) */

static size_t fors_sign(slh_var_t *var, uint8_t *sf, const uint8_t *md)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, j, s;
  uint32_t vi[SLH_MAX_K];
  size_t n = prm->n;

  base_2b(vi, md, prm->a, prm->k);

  for (i = 0; i < prm->k; i++)
  {
    /* fors_SKgen() */
    adrs_set_tree_index(var, (i << prm->a) + vi[i]);
    prm->fors_hash(var, sf, 0);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      s = (vi[i] >> j) ^ 1;
      fors_node(var, sf, (i << (prm->a - j)) + s, j);
      sf += n;
    }
  }
  return n * prm->k * (1 + prm->a);
}

/* === Compute a FORS public key from a FORS signature. */
/* Algorithm 17: fors_pkFromSig(SIGFORS , md, PK.seed, ADRS) */

static void fors_pk_from_sig(slh_var_t *var, uint8_t *pk, const uint8_t *sf,
                             const uint8_t *md)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, j, idx;
  uint32_t vi[SLH_MAX_K];
  uint8_t root[SLH_MAX_K * SLH_MAX_N];
  uint8_t *node;
  size_t n = prm->n;

  base_2b(vi, md, prm->a, prm->k);

  node = root;
  for (i = 0; i < prm->k; i++)
  {
    adrs_set_tree_height(var, 0);

    idx = (i << prm->a) + vi[i];
    adrs_set_tree_index(var, idx);

    prm->h_f(var, node, sf);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      adrs_set_tree_height(var, j + 1);
      adrs_set_tree_index(var, idx >> (j + 1));

      if (((vi[i] >> j) & 1) == 0)
      {
        prm->h_h(var, node, node, sf);
      }
      else
      {
        prm->h_h(var, node, sf, node);
      }
      sf += n;
    }
    node += n;
  }

  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_ROOTS);
  prm->h_t(var, pk, root, prm->k * n);
  syscoin_slhdsa_secure_zero(root, sizeof(root));
  syscoin_slhdsa_secure_zero(vi, sizeof(vi));
}

/* === Public API */

/* Return public (verification) key size in bytes for parameter set *prm. */
size_t slh_pk_sz(const slh_param_t *prm) { return 2 * prm->n; }

/* Return private (signing) key size in bytes for parameter set *prm. */
size_t slh_sk_sz(const slh_param_t *prm) { return 4 * prm->n; }

/* === Generates an SLH-DSA key pair. */
/* Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed) */

int slh_keygen_internal(uint8_t *sk, uint8_t *pk, const uint8_t *sk_seed,
                        const uint8_t *sk_prf, const uint8_t *pk_seed,
                        const slh_param_t *prm)
{
  slh_var_t var;
  size_t n = prm->n;

  memcpy(sk, sk_seed, n);           /* SK_seed */
  memcpy(sk + n, sk_prf, n);        /* SK.prf */
  memcpy(sk + 2 * n, pk_seed, n);   /* PK.seed */
  memset(sk + 3 * n, 0x00, n);      /* PK.root not generated yet */
  prm->mk_var(&var, NULL, sk, prm); /* fill in partial */

  adrs_zero(&var);
  adrs_set_layer_address(&var, prm->d - 1);
  memcpy(pk, pk_seed, n);              /* PK.seed in pk */
  xmss_node(&var, pk + n, 0, prm->hp); /* PK.root in pk (compute) */
  memcpy(sk + 3 * n, pk + n, n);       /* PK.root in sk */

  syscoin_slhdsa_secure_zero(&var, sizeof(var));
  return 0;
}

/* === sigGen === */

/* (Shared helper function for algorithms 18 and 19.) */

static void split_digest(uint64_t *i_tree, uint32_t *i_leaf,
                         const uint8_t *digest, const slh_param_t *prm)
{
  size_t md_sz = (prm->k * prm->a + 7) / 8;
  const uint8_t *pi_tree = digest + md_sz;
  size_t i_tree_sz = (prm->h - prm->hp + 7) / 8;
  size_t i_leaf_sz = (prm->hp + 7) / 8;
  const uint8_t *pi_leaf = pi_tree + i_tree_sz;

  *i_tree = slh_toint(pi_tree, i_tree_sz);
  *i_leaf = slh_toint(pi_leaf, i_leaf_sz);
  if ((prm->h - prm->hp) != 64)
  {
    *i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - UINT64_C(1);
  }
  *i_leaf &= (1 << prm->hp) - 1;
}

/* Core signing function that just takes in "digest" and an already */
/* initialized secret key context. *sig points to signature after */
/* randomizer.  Returns the length of |SIG_FORS + SIG_HT| written at *sig. */

static size_t slh_sign_digest(slh_var_t *var, uint8_t *sig,
                              const uint8_t *digest)
{
  const uint8_t *md = digest;
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;
  uint8_t pk_fors[SLH_MAX_N] = {0};
  size_t sig_sz;

  split_digest(&i_tree, &i_leaf, digest, var->prm);

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);

  /* SIG_FORS */
  sig_sz = fors_sign(var, sig, md);
  fors_pk_from_sig(var, pk_fors, sig, md);

  /* SIG_HT */
  sig += sig_sz;
  sig_sz += ht_sign(var, sig, pk_fors, i_tree, i_leaf);

  syscoin_slhdsa_secure_zero(pk_fors, sizeof(pk_fors));
  return sig_sz;
}

/* Algorithm 22: slh_sign(M, ctx, SK) */

size_t slh_sign(uint8_t *sig, const uint8_t *m, size_t m_sz, const uint8_t *ctx,
                size_t ctx_sz, const uint8_t *sk, const uint8_t *addrnd,
                const slh_param_t *prm)
{
  slh_var_t var;
  const uint8_t *opt_rand;
  uint8_t digest[SLH_MAX_M] = {0};
  size_t sig_sz;

  if (ctx_sz > 255)
  {
    return 0;
  }

  /* set up secret key etc */
  prm->mk_var(&var, NULL, sk, prm);

  if (addrnd != NULL)
  {
    opt_rand = addrnd; /* randomnesss; non-determinsitic */
  }
  else
  {
    opt_rand = var.pk_seed; /* deterministic variant */
  }

  /* randomized hashing; R (first part of signarure) */
  sig_sz = prm->n;
  prm->prf_msg(&var, sig, opt_rand, m, m_sz, ctx, ctx_sz);
  prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

  /* create FORS and HT signature parts */
  sig_sz += slh_sign_digest(&var, sig + sig_sz, digest);

  syscoin_slhdsa_secure_zero(digest, sizeof(digest));
  syscoin_slhdsa_secure_zero(&var, sizeof(var));
  return sig_sz;
}

/* === sigVer === */

/* most of Algorithm 20: slh_verify_internal(M, SIG, PK) */

static int slh_verify_digest(slh_var_t *var, const uint8_t *digest,
                             const uint8_t *sig, size_t sig_sz,
                             const slh_param_t *prm)
{
  uint8_t pk_fors[SLH_MAX_N] = { 0 };
  const uint8_t *sig_fors;
  const uint8_t *sig_ht;
  const uint8_t *md = digest;
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;

  sig_fors = sig + prm->n;
  sig_ht = sig + ((1 + prm->k * (1 + prm->a)) * prm->n);

  /* check signature length */
  if (sig_sz != slh_sig_sz(prm))
  {
    return 0; /* false */
  }

  split_digest(&i_tree, &i_leaf, digest, prm);

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);

  fors_pk_from_sig(var, pk_fors, sig_fors, md);

  {
    int result = ht_verify(var, pk_fors, sig_ht, i_tree, i_leaf);
    syscoin_slhdsa_secure_zero(pk_fors, sizeof(pk_fors));
    return result;
  }
}

/* === Verifies a pure SLH-DSA signature. */
/* Algorithm 24: slh_verify(M, SIG, ctx, PK) */

int slh_verify(const uint8_t *m, size_t m_sz, const uint8_t *sig, size_t sig_sz,
               const uint8_t *ctx, size_t ctx_sz, const uint8_t *pk,
               const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];

  if (ctx_sz > 255)
  {
    return 0; /* false */
  }

  if (sig_sz != slh_sig_sz(prm))
  {
    return 0; /* false */
  }

  /* create the "pure" hash (with context) */
  prm->mk_var(&var, pk, NULL, prm);
  prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

  {
    int result = slh_verify_digest(&var, digest, sig, sig_sz, prm);
    syscoin_slhdsa_secure_zero(digest, sizeof(digest));
    syscoin_slhdsa_secure_zero(&var, sizeof(var));
    return result;
  }
}

/*
 * SYSCOIN: Narrow adapters that reuse the pinned SHAKE-128s WOTS+ primitives
 * for the separately versioned scheduled-WOTS construction. Keep these in this
 * translation unit so the upstream-derived helpers remain static and the
 * public SLH-DSA API and parameter surface do not expand.
 */

static int scheduled_wots_parameters_match(void)
{
  const slh_param_t *prm = &slh_dsa_shake_128s;

  return prm->n == SYSCOIN_SLH_WOTS_N && prm->lg_w == 4 &&
         get_len(prm) == SYSCOIN_SLH_WOTS_LEN;
}

static void scheduled_wots_mk_secret_var(
  slh_var_t *var, const uint8_t sk_seed[SYSCOIN_SLH_WOTS_N],
  const uint8_t pk_seed[SYSCOIN_SLH_WOTS_N])
{
  uint8_t sk[4 * SYSCOIN_SLH_WOTS_N] = {0};

  memcpy(sk, sk_seed, SYSCOIN_SLH_WOTS_N);
  memcpy(sk + 2 * SYSCOIN_SLH_WOTS_N, pk_seed, SYSCOIN_SLH_WOTS_N);
  slh_dsa_shake_128s.mk_var(var, NULL, sk, &slh_dsa_shake_128s);
  syscoin_slhdsa_secure_zero(sk, sizeof(sk));
}

static void scheduled_wots_mk_public_var(
  slh_var_t *var, const uint8_t pk_seed[SYSCOIN_SLH_WOTS_N])
{
  uint8_t pk[2 * SYSCOIN_SLH_WOTS_N] = {0};

  memcpy(pk, pk_seed, SYSCOIN_SLH_WOTS_N);
  slh_dsa_shake_128s.mk_var(var, pk, NULL, &slh_dsa_shake_128s);
  syscoin_slhdsa_secure_zero(pk, sizeof(pk));
}

int syscoin_slhdsa_vendor_wots_128s_pkgen(
  uint8_t out[SYSCOIN_SLH_WOTS_N],
  const uint8_t sk_seed[SYSCOIN_SLH_WOTS_N],
  const uint8_t pk_seed[SYSCOIN_SLH_WOTS_N], uint32_t keypair)
{
  slh_var_t var;

  if (out == NULL || sk_seed == NULL || pk_seed == NULL ||
      keypair >= SYSCOIN_SLH_WOTS_TREE_LEAVES ||
      !scheduled_wots_parameters_match())
  {
    if (out != NULL)
    {
      memset(out, 0, SYSCOIN_SLH_WOTS_N);
    }
    return 0;
  }

  scheduled_wots_mk_secret_var(&var, sk_seed, pk_seed);
  adrs_zero(&var);
  adrs_set_layer_address(&var, 0);
  adrs_set_tree_address(&var, 0);
  xmss_node(&var, out, keypair, 0);
  syscoin_slhdsa_secure_zero(&var, sizeof(var));
  return 1;
}

int syscoin_slhdsa_vendor_wots_128s_sign(
  uint8_t out[SYSCOIN_SLH_WOTS_SIGNATURE_SIZE],
  const uint8_t digest[SYSCOIN_SLH_WOTS_N],
  const uint8_t sk_seed[SYSCOIN_SLH_WOTS_N],
  const uint8_t pk_seed[SYSCOIN_SLH_WOTS_N], uint32_t keypair)
{
  slh_var_t var;
  size_t written;

  if (out == NULL || digest == NULL || sk_seed == NULL || pk_seed == NULL ||
      keypair >= SYSCOIN_SLH_WOTS_TREE_LEAVES ||
      !scheduled_wots_parameters_match())
  {
    if (out != NULL)
    {
      memset(out, 0, SYSCOIN_SLH_WOTS_SIGNATURE_SIZE);
    }
    return 0;
  }

  scheduled_wots_mk_secret_var(&var, sk_seed, pk_seed);
  adrs_zero(&var);
  adrs_set_layer_address(&var, 0);
  adrs_set_tree_address(&var, 0);
  adrs_set_type_and_clear_not_kp(&var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(&var, keypair);
  written = wots_sign(&var, out, digest);
  syscoin_slhdsa_secure_zero(&var, sizeof(var));
  if (written != SYSCOIN_SLH_WOTS_SIGNATURE_SIZE)
  {
    memset(out, 0, SYSCOIN_SLH_WOTS_SIGNATURE_SIZE);
    return 0;
  }
  return 1;
}

int syscoin_slhdsa_vendor_wots_128s_pk_from_sig(
  uint8_t out[SYSCOIN_SLH_WOTS_N],
  const uint8_t signature[SYSCOIN_SLH_WOTS_SIGNATURE_SIZE],
  const uint8_t digest[SYSCOIN_SLH_WOTS_N],
  const uint8_t pk_seed[SYSCOIN_SLH_WOTS_N], uint32_t keypair,
  syscoin_wots_complete_chains complete_chains)
{
  slh_var_t var;

  if (out == NULL || signature == NULL || digest == NULL || pk_seed == NULL ||
      keypair >= SYSCOIN_SLH_WOTS_TREE_LEAVES ||
      !scheduled_wots_parameters_match())
  {
    if (out != NULL)
    {
      memset(out, 0, SYSCOIN_SLH_WOTS_N);
    }
    return 0;
  }

  scheduled_wots_mk_public_var(&var, pk_seed);
  adrs_zero(&var);
  adrs_set_layer_address(&var, 0);
  adrs_set_tree_address(&var, 0);
  adrs_set_type_and_clear_not_kp(&var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(&var, keypair);
  if (complete_chains != NULL)
  {
    uint32_t digits[SYSCOIN_SLH_WOTS_LEN];
    uint8_t endpoints[SYSCOIN_SLH_WOTS_SIGNATURE_SIZE];

    wots_csum(digits, digest, var.prm);
    complete_chains(endpoints, signature, digits, pk_seed, keypair);
    wots_compress_endpoints(&var, out, endpoints, sizeof(endpoints));
  }
  else
  {
    wots_pk_from_sig(&var, out, signature, digest);
  }
  syscoin_slhdsa_secure_zero(&var, sizeof(var));
  return 1;
}

int syscoin_slhdsa_vendor_wots_128s_tree_hash(
  uint8_t out[SYSCOIN_SLH_WOTS_N],
  const uint8_t pk_seed[SYSCOIN_SLH_WOTS_N], uint32_t height,
  uint32_t index, const uint8_t left[SYSCOIN_SLH_WOTS_N],
  const uint8_t right[SYSCOIN_SLH_WOTS_N])
{
  slh_var_t var;
  uint32_t level_nodes;

  if (height > 0 && height <= SYSCOIN_SLH_WOTS_TREE_HEIGHT)
  {
    level_nodes = UINT32_C(1) <<
                  (SYSCOIN_SLH_WOTS_TREE_HEIGHT - height);
  }
  else
  {
    level_nodes = 0;
  }
  if (out == NULL || pk_seed == NULL || left == NULL || right == NULL ||
      level_nodes == 0 || index >= level_nodes ||
      !scheduled_wots_parameters_match())
  {
    if (out != NULL)
    {
      memset(out, 0, SYSCOIN_SLH_WOTS_N);
    }
    return 0;
  }

  scheduled_wots_mk_public_var(&var, pk_seed);
  adrs_zero(&var);
  adrs_set_layer_address(&var, 0);
  adrs_set_tree_address(&var, 0);
  adrs_set_type_and_clear(&var, ADRS_TREE);
  adrs_set_tree_height(&var, height);
  adrs_set_tree_index(&var, index);
  slh_dsa_shake_128s.h_h(&var, out, left, right);
  syscoin_slhdsa_secure_zero(&var, sizeof(var));
  return 1;
}
