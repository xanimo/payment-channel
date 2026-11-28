/*

 The MIT License (MIT)

 Copyright (c) 2026 bluezr

 Permission is hereby granted, free of charge, to any person obtaining
 a copy of this software and associated documentation files (the "Software"),
 to deal in the Software without restriction, including without limitation
 the rights to use, copy, modify, merge, publish, distribute, sublicense,
 and/or sell copies of the Software, and to permit persons to whom the
 Software is furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included
 in all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
 OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 OTHER DEALINGS IN THE SOFTWARE.

*/

#include "channel.h"
#include "hex.h"
#include "refund.h"

/* koinu crypto, the tx/psbt/ec/base58 primitives this file signs and assembles
   with. Its crypto/hex.h is deliberately not included: pc uses its own hex.h
   (pc_hex_to_bin/pc_bin_to_hex), whose filename would otherwise clash. */
#include "tx.h"
#include "psbt.h"
#include "ec.h"
#include "address.h"
#include "base58.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *pc_strerror(pc_result r)
{
    switch (r) {
    case PC_OK:          return "ok";
    case PC_ERR_ARG:     return "bad argument";
    case PC_ERR_KEY:     return "key would not decode";
    case PC_ERR_SCRIPT:  return "redeem script would not build";
    /* These travel on the wire as reject reasons, so they are held to the
       envelope's alphabet, no commas or punctuation, and to the size of the
       field they are copied into: under P2PKHLEN characters, or send_reject()
       truncates them mid-word and Alice gets a damaged reason rather than none.
       test_channel.c asserts both against the string here, not against a copy
       of it. */
    case PC_ERR_PSBT:    return "psbt would not parse or sign";
    case PC_ERR_STATE:   return "not in a state that allows this";
    case PC_ERR_AMOUNT:  return "does not pay what it claims to";
    case PC_ERR_CAPACITY: return "spends more than the channel holds";
    case PC_ERR_DUST:    return "an output is under the dust limit";
    case PC_ERR_FEE:     return "leaves too little fee to be mined";
    case PC_ERR_FEE_HIGH: return "fee is higher than a node accepts";
    case PC_ERR_FINAL:   return "not final and cannot be mined yet";
    case PC_ERR_VERSION: return "version is not a standard one";
    case PC_ERR_NONSTANDARD: return "an output script is not standard";
    case PC_ERR_TX:      return "not the signed transaction";
    case PC_ERR_CLOSED:  return "this channel was closed";
    case PC_ERR_FUNDING_SIZE: return "funding is too large to pay on";
    case PC_ERR_LAST:    break;   /* a count, never returned */
    }
    return "unknown";
}

/* ── helpers ─────────────────────────────────────────────────── */

const kw_chainparams *pc_chainparams(pc_chain chain)
{
    switch (chain) {
    case PC_CHAIN_TEST:    return &KW_DOGE_TESTNET;
    case PC_CHAIN_REGTEST: return &KW_DOGE_REGTEST;
    case PC_CHAIN_MAIN:    break;
    }
    return &KW_DOGE_MAINNET;
}

static int hexcat(char *dst, size_t cap, size_t *len, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(dst + *len, cap - *len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *len) return 0;
    *len += (size_t)n;
    return 1;
}

/* koinu to the decimal DOGE string the transaction overlay expects */
void pc_koinu_to_doge(uint64_t koinu, char *out, size_t cap)
{
    snprintf(out, cap, "%" PRIu64 ".%08" PRIu64,
             (uint64_t)(koinu / 100000000ULL), (uint64_t)(koinu % 100000000ULL));
}

/* The inverse, without floating point: a double cannot hold koinu exactly past
   about 90 million DOGE, and rounding an amount is not an option. */
pc_result pc_doge_to_koinu(const char *doge, uint64_t *koinu_out)
{
    if (!doge || !koinu_out) return PC_ERR_ARG;
    uint64_t whole = 0, frac = 0;
    int digits = 0, seen = 0;
    const char *p = doge;

    for (; *p && *p != '.'; p++) {
        if (*p < '0' || *p > '9') return PC_ERR_ARG;
        if (whole > (UINT64_MAX - (uint64_t)(*p - '0')) / 10) return PC_ERR_ARG;
        whole = whole * 10 + (uint64_t)(*p - '0');
        seen = 1;
    }
    if (*p == '.') {
        for (p++; *p; p++) {
            if (*p < '0' || *p > '9') return PC_ERR_ARG;
            if (digits == 8) return PC_ERR_ARG;      /* finer than koinu */
            frac = frac * 10 + (uint64_t)(*p - '0');
            digits++;
            seen = 1;
        }
    }
    if (!seen) return PC_ERR_ARG;
    while (digits++ < 8) frac *= 10;
    if (whole > UINT64_MAX / 100000000ULL) return PC_ERR_ARG;
    uint64_t v = whole * 100000000ULL;
    if (v > UINT64_MAX - frac) return PC_ERR_ARG;
    *koinu_out = v + frac;
    /* nothing above MAX_MONEY is an amount. bounding it here is also what
       keeps every running total downstream inside a uint64. */
    if (*koinu_out > PC_MAX_MONEY_KOINU) return PC_ERR_AMOUNT;
    return PC_OK;
}

static int hex_to_bytes(const char *hex, unsigned char **out, size_t *outlen)
{
    size_t hl = strlen(hex);
    if (hl == 0 || (hl % 2) || !pc_is_hex(hex, hl)) return 0;
    unsigned char *b = (unsigned char *)malloc(hl / 2 + 1);
    if (!b) return 0;
    if (!pc_hex_to_bin(hex, b, hl / 2)) { free(b); return 0; }
    *out = b; *outlen = hl / 2;
    return 1;
}

/* ── channel setup ───────────────────────────────────────────── */

pc_result pc_channel_init(pc_channel *ch,
                          const char *alice_pubkey_hex,
                          const char *bob_pubkey_hex,
                          uint32_t locktime,
                          pc_chain chain)
{
    if (!ch || !alice_pubkey_hex || !bob_pubkey_hex) return PC_ERR_ARG;
    if (strlen(alice_pubkey_hex) != 66 || strlen(bob_pubkey_hex) != 66)
        return PC_ERR_ARG;   /* compressed pubkeys only */
    if (locktime == 0) return PC_ERR_ARG;

    /* Sixty-six hex characters is not a public key. Bob reaches here with a key
       he parsed out of a redeem script Alice wrote, and pc_redeem_parse() checks
       the shape of that script rather than what is in its pushes, so this is
       where an off-curve blob has to stop. Alice already checks the key Bob
       announces; without this the check only runs in one direction. */
    for (int i = 0; i < 2; i++) {
        const char *hex = i ? bob_pubkey_hex : alice_pubkey_hex;
        uint8_t raw[33], pk[33];
        if (!pc_hex_to_bin(hex, raw, 33)) return PC_ERR_KEY;
        if (!kw_ec_pubkey_parse(raw, 33, pk)) return PC_ERR_KEY;   /* on the curve */
    }

    /* A channel is between two parties. One key in both slots builds a script
       whose 2-of-2 is one signer twice, which no payment on this channel can
       ever satisfy from both sides, so accepting it only buys Bob a session
       that cannot pay him. */
    if (strcmp(alice_pubkey_hex, bob_pubkey_hex) == 0) return PC_ERR_ARG;

    memset(ch, 0, sizeof(*ch));
    snprintf(ch->alice_pubkey_hex, sizeof(ch->alice_pubkey_hex), "%s", alice_pubkey_hex);
    snprintf(ch->bob_pubkey_hex,   sizeof(ch->bob_pubkey_hex),   "%s", bob_pubkey_hex);
    ch->locktime = locktime;
    ch->chain    = chain;

    /* The locktime is pushed as a minimally encoded little-endian number.
       Heights below 500000000 are block heights per BIP65; three bytes cover
       every height this chain will see for a long time, and a fourth would be
       read as a negative number without a trailing zero byte. */
    if (locktime >= 500000000u) return PC_ERR_ARG;   /* timestamps not supported */
    unsigned char lt[4];
    size_t ltlen = 0;
    uint32_t v = locktime;
    while (v) { lt[ltlen++] = (unsigned char)(v & 0xFF); v >>= 8; }
    if (ltlen == 0) return PC_ERR_ARG;
    if (lt[ltlen - 1] & 0x80) lt[ltlen++] = 0x00;    /* keep it positive */

    size_t p = 0;
    char *s = ch->redeem_script_hex;
    size_t cap = sizeof(ch->redeem_script_hex);

    if (!hexcat(s, cap, &p, "63")) return PC_ERR_SCRIPT;            /* OP_IF   */
    if (!hexcat(s, cap, &p, "%02x", (unsigned)ltlen)) return PC_ERR_SCRIPT;
    for (size_t i = 0; i < ltlen; i++)
        if (!hexcat(s, cap, &p, "%02x", lt[i])) return PC_ERR_SCRIPT;
    if (!hexcat(s, cap, &p, "b1")) return PC_ERR_SCRIPT;            /* CLTV    */
    if (!hexcat(s, cap, &p, "75")) return PC_ERR_SCRIPT;            /* OP_DROP */
    if (!hexcat(s, cap, &p, "21%s", ch->alice_pubkey_hex)) return PC_ERR_SCRIPT;
    if (!hexcat(s, cap, &p, "ac")) return PC_ERR_SCRIPT;            /* CHECKSIG */
    if (!hexcat(s, cap, &p, "67")) return PC_ERR_SCRIPT;            /* OP_ELSE */
    if (!hexcat(s, cap, &p, "52")) return PC_ERR_SCRIPT;            /* OP_2    */
    if (!hexcat(s, cap, &p, "21%s", ch->alice_pubkey_hex)) return PC_ERR_SCRIPT;
    if (!hexcat(s, cap, &p, "21%s", ch->bob_pubkey_hex))   return PC_ERR_SCRIPT;
    if (!hexcat(s, cap, &p, "52ae")) return PC_ERR_SCRIPT;          /* OP_2 CHECKMULTISIG */
    if (!hexcat(s, cap, &p, "68")) return PC_ERR_SCRIPT;            /* OP_ENDIF*/

    /* the P2SH address is the base58check of the chain's script prefix over
       hash160(redeem), which kw_address_p2sh does from the script bytes */
    unsigned char *rb = NULL;
    size_t rblen = 0;
    if (!hex_to_bytes(ch->redeem_script_hex, &rb, &rblen)) return PC_ERR_SCRIPT;
    size_t an = kw_address_p2sh(rb, rblen, pc_chainparams(ch->chain)->p2sh,
                                ch->p2sh_address, sizeof(ch->p2sh_address));
    free(rb);
    if (an == 0) return PC_ERR_SCRIPT;

    return PC_OK;
}

pc_result pc_channel_set_funding(pc_channel *ch, const char *txid_hex,
                                 int vout, uint64_t capacity_koinu)
{
    if (!ch || !txid_hex || vout < 0 || capacity_koinu == 0) return PC_ERR_ARG;
    /* a capacity above what money exists is not a channel, and leaving it
       unbounded is what would let the per-output bound stop bounding */
    if (capacity_koinu > PC_MAX_MONEY_KOINU) return PC_ERR_AMOUNT;
    if (strlen(txid_hex) != 64) return PC_ERR_ARG;
    if (!ch->p2sh_address[0]) return PC_ERR_STATE;

    snprintf(ch->funding_txid, sizeof(ch->funding_txid), "%s", txid_hex);
    ch->funding_vout      = vout;
    ch->capacity_koinu    = capacity_koinu;
    ch->paid_to_bob_koinu = 0;
    return PC_OK;
}

/* ── Opening ─────────────────────────────────────────────────── */

pc_result pc_redeem_parse(const char *redeem_hex, char alice_pubkey_hex[PUBKEYHEXLEN],
                          char bob_pubkey_hex[PUBKEYHEXLEN], uint32_t *locktime_out)
{
    if (!redeem_hex || !alice_pubkey_hex || !bob_pubkey_hex) return PC_ERR_ARG;

    unsigned char *b = NULL;
    size_t n = 0;
    if (!hex_to_bytes(redeem_hex, &b, &n)) return PC_ERR_ARG;

    pc_result rc = PC_ERR_SCRIPT;
    size_t i = 0;
    #define TAKE(x) do { if (i >= n || b[i] != (x)) goto out; i++; } while (0)

    TAKE(0x63);                                       /* OP_IF */
    if (i >= n) goto out;
    size_t ltlen = b[i++];
    if (ltlen < 1 || ltlen > 4 || i + ltlen > n) goto out;
    uint32_t locktime = 0;
    for (size_t k = 0; k < ltlen; k++) locktime |= (uint32_t)b[i + k] << (8 * k);
    i += ltlen;
    TAKE(0xb1);                                       /* CHECKLOCKTIMEVERIFY */
    TAKE(0x75);                                       /* OP_DROP */
    TAKE(0x21);
    if (i + 33 > n) goto out;
    size_t alice_at = i; i += 33;
    TAKE(0xac);                                       /* CHECKSIG */
    TAKE(0x67);                                       /* OP_ELSE */
    TAKE(0x52);                                       /* OP_2 */
    TAKE(0x21);
    if (i + 33 > n) goto out;
    size_t alice2_at = i; i += 33;
    TAKE(0x21);
    if (i + 33 > n) goto out;
    size_t bob_at = i; i += 33;
    TAKE(0x52);                                       /* OP_2 */
    TAKE(0xae);                                       /* CHECKMULTISIG */
    TAKE(0x68);                                       /* OP_ENDIF */
    if (i != n) goto out;                             /* trailing bytes */
    #undef TAKE

    /* the refund branch and the multisig must name the same Alice */
    if (memcmp(b + alice_at, b + alice2_at, 33) != 0) goto out;
    if (locktime == 0 || locktime >= 500000000u) goto out;

    pc_bin_to_hex(b + alice_at, 33, alice_pubkey_hex);
    pc_bin_to_hex(b + bob_at,   33, bob_pubkey_hex);
    if (locktime_out) *locktime_out = locktime;
    rc = PC_OK;
out:
    free(b);
    return rc;
}

pc_result pc_channel_open_create(const pc_channel *ch, const char *funding_tx_hex,
                                 char **psbt_hex_out)
{
    if (!ch || !funding_tx_hex || !psbt_hex_out) return PC_ERR_ARG;
    *psbt_hex_out = NULL;

    char txid[65] = {0};
    int vout = 0;
    uint64_t value = 0;
    /* Asked on both sides of the opening. Bob refuses it anyway, but Alice
       finding out before she connects is a clearer failure than a reject. */
    pc_result r = pc_tx_funding_signable(funding_tx_hex);
    if (r != PC_OK) return r;
    r = pc_tx_find_channel_output(ch, funding_tx_hex, txid, &vout, &value);
    if (r != PC_OK) return r;

    /* The unsigned spend is one input (the funding outpoint) and no outputs yet;
       kw_tx builds it directly rather than through a serialized round trip. */
    kw_tx *spend = kw_tx_new();
    kw_psbt *p = kw_psbt_new();
    unsigned char *fbytes = NULL, *rbytes = NULL, *raw = NULL;
    pc_result rc = PC_ERR_PSBT;

    if (!spend || !p) goto out;
    if (!kw_tx_add_input(spend, txid, (uint32_t)vout)) goto out;
    if (!kw_psbt_create(p, spend)) goto out;

    /* the input's non-witness utxo is the whole funding transaction, and the
       redeem script it spends */
    size_t flen = 0;
    if (!hex_to_bytes(funding_tx_hex, &fbytes, &flen)) goto out;
    if (!kw_psbt_set_utxo(p, 0, fbytes, flen)) goto out;

    size_t rlen = 0;
    if (!hex_to_bytes(ch->redeem_script_hex, &rbytes, &rlen)) goto out;
    if (!kw_psbt_set_redeem(p, 0, rbytes, rlen)) goto out;

    raw = (unsigned char *)malloc(PC_MAX_PSBT_HEX / 2);
    if (!raw) goto out;
    size_t n = kw_psbt_serialize(p, raw, PC_MAX_PSBT_HEX / 2);
    if (n == 0) goto out;
    char *hex = (char *)malloc(n * 2 + 1);
    if (!hex) goto out;
    pc_bin_to_hex(raw, n, hex);
    *psbt_hex_out = hex;
    rc = PC_OK;
out:
    free(fbytes); free(rbytes); free(raw);
    kw_psbt_free(p);
    kw_tx_free(spend);
    return rc;
}

pc_result pc_channel_open_accept(pc_channel *ch, const char *psbt_hex,
                                 const char *funding_tx_hex,
                                 uint32_t chain_height, uint32_t min_slack,
                                 uint64_t *capacity_out)
{
    if (!ch || !psbt_hex || !funding_tx_hex) return PC_ERR_ARG;
    if (!ch->redeem_script_hex[0]) return PC_ERR_STATE;

    /* A channel that expires while Bob holds a payment is one Alice can refund
       out from under him, so refuse one that does not outlast the work. */
    if ((uint64_t)ch->locktime <= (uint64_t)chain_height + min_slack)
        return PC_ERR_STATE;

    /* Which output funds the channel is derived, not asserted. */
    char txid[65] = {0};
    int vout = 0;
    uint64_t value = 0;
    pc_result r = pc_tx_funding_signable(funding_tx_hex);
    if (r != PC_OK) return r;
    r = pc_tx_find_channel_output(ch, funding_tx_hex, txid, &vout, &value);
    if (r != PC_OK) return r;
    if (value == 0) return PC_ERR_AMOUNT;

    unsigned char *pbytes = NULL;
    size_t pblen = 0;
    if (!hex_to_bytes(psbt_hex, &pbytes, &pblen)) return PC_ERR_PSBT;

    kw_psbt *p = kw_psbt_new();
    pc_result rc = PC_ERR_PSBT;
    if (!p) goto out;
    if (!kw_psbt_parse(pbytes, pblen, p)) goto out;

    const kw_tx *utx = kw_psbt_unsigned_tx(p);
    if (!utx || kw_tx_nin(utx) != 1 || kw_tx_nout(utx) != 0) goto out;  /* nothing promised yet */
    if (kw_psbt_nsigs(p, 0) != 0) goto out;

    /* The input has to name the outpoint derived above. Nothing downstream
       reads it, since every later check runs against ch->funding_txid, so a
       peer naming some other outpoint here was inert. A field that looks
       authoritative and is quietly discarded is one the next reader wires up,
       and then the derivation stops being what decides. Compare it instead:
       the psbt carries the prevout in internal order, ch->funding_txid is in
       display order, so one of them has to be reversed. */
    {
        unsigned char want[32], got[32], prev[32];
        uint32_t pvout = 0;
        if (!pc_hex_to_bin(txid, want, sizeof(want))) goto out;
        for (int k = 0; k < 32; k++) got[k] = want[31 - k];
        if (!kw_tx_input_prevout(utx, 0, prev, &pvout)) goto out;
        if (memcmp(prev, got, 32) != 0) goto out;
        if (pvout != (uint32_t)vout) goto out;
    }

    /* The redeem script commits Bob's key and the locktime, so matching it
       against the one he computed is what makes the rest of this his channel. */
    const uint8_t *rscript = NULL; size_t rscriptlen = 0;
    if (!kw_psbt_redeem(p, 0, &rscript, &rscriptlen)) goto out;
    if (rscriptlen == 0 || rscriptlen * 2 + 1 > PC_MAX_SCRIPT_HEX) goto out;
    char rhex[PC_MAX_SCRIPT_HEX];
    pc_bin_to_hex(rscript, rscriptlen, rhex);
    if (strcmp(rhex, ch->redeem_script_hex) != 0) goto out;

    r = pc_channel_set_funding(ch, txid, vout, value);
    if (r != PC_OK) { rc = r; goto out; }
    if (capacity_out) *capacity_out = value;
    rc = PC_OK;
out:
    kw_psbt_free(p);
    free(pbytes);
    return rc;
}

/* ── Alice ───────────────────────────────────────────────────── */

pc_result pc_payment_create(const pc_channel *ch,
                            const char *funding_tx_hex,
                            const char *alice_wif,
                            const char *alice_addr,
                            const char *bob_addr,
                            uint64_t to_bob_koinu,
                            uint64_t fee_koinu,
                            char **psbt_hex_out)
{
    if (!ch || !funding_tx_hex || !alice_wif || !alice_addr || !bob_addr ||
        !psbt_hex_out) return PC_ERR_ARG;
    if (!ch->funding_txid[0]) return PC_ERR_STATE;
    /* subtract rather than add: to_bob + fee wraps and passes on a hostile
       amount, and the envelope is where such an amount arrives from */
    if (to_bob_koinu == 0 || fee_koinu > ch->capacity_koinu ||
        to_bob_koinu > ch->capacity_koinu - fee_koinu)
        return PC_ERR_AMOUNT;

    *psbt_hex_out = NULL;
    unsigned char *fbytes = NULL, *rbytes = NULL, *raw = NULL;
    pc_result rc = PC_ERR_PSBT;
    kw_psbt *p = kw_psbt_new();
    kw_tx *spend = NULL;

    /* Bob's payout and Alice's change addresses, to their hash160s. */
    uint8_t bpay[64], apay[64];
    size_t bl = 0, al = 0;
    if (!kw_base58check_decode(bob_addr, bpay, sizeof(bpay), &bl) || bl != 21 ||
        !kw_base58check_decode(alice_addr, apay, sizeof(apay), &al) || al != 21) {
        rc = PC_ERR_ARG; goto out;
    }
    /* Both have to be P2PKH on this network, the same check pc_refund_create
       makes and for the same reason: a P2SH or wrong-network address decodes to
       21 bytes just as well, and wrapping a script hash in a P2PKH output makes
       something nothing can spend.
     *
     * Bob's comes off the socket, which is the hostile one, and his own
     * pc_tx_verify_payment would refuse the result since no output pays
     * hash160(bob_pubkey), so Alice loses a round trip rather than money. That
     * is the other party's process deciding, and she signs before it does.
     * Alice's own is the operator's and lands on her change, where there is no
     * counterparty to reject anything at all. */
    const uint8_t want_p2pkh = pc_chainparams(ch->chain)->p2pkh;
    if (bpay[0] != want_p2pkh || apay[0] != want_p2pkh) { rc = PC_ERR_ARG; goto out; }

    /* one input, Bob's payment, the remainder back to Alice. Bob is output 0 so
       pc_tx_verify_payment finds the payout where it expects; change is dropped
       when it is nothing, the caller having already folded a dust remainder into
       the fee. */
    spend = kw_tx_new();
    if (!spend) goto out;
    if (!kw_tx_add_input(spend, ch->funding_txid, (uint32_t)ch->funding_vout)) goto out;
    if (!kw_tx_add_output_p2pkh(spend, to_bob_koinu, bpay + 1)) goto out;
    uint64_t change = ch->capacity_koinu - to_bob_koinu - fee_koinu;
    if (change > 0 && !kw_tx_add_output_p2pkh(spend, change, apay + 1)) goto out;

    if (!kw_psbt_create(p, spend)) goto out;

    /* updater: the funding transaction and the redeem script it pays to */
    size_t flen = 0;
    if (!hex_to_bytes(funding_tx_hex, &fbytes, &flen)) goto out;
    if (!kw_psbt_set_utxo(p, 0, fbytes, flen)) goto out;
    size_t rlen = 0;
    if (!hex_to_bytes(ch->redeem_script_hex, &rbytes, &rlen)) goto out;
    if (!kw_psbt_set_redeem(p, 0, rbytes, rlen)) goto out;

    /* signer: Alice only. Bob countersigns when he accepts. */
    uint8_t sk[32];
    int comp = 0;
    uint8_t ver = 0;
    if (!kw_wif_decode(alice_wif, sk, &comp, &ver)) { rc = PC_ERR_KEY; goto out; }
    int ok = kw_psbt_sign(p, 0, sk, KW_SIGHASH_ALL) == 1;
    { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }
    if (!ok) goto out;

    raw = (unsigned char *)malloc(PC_MAX_PSBT_HEX / 2);
    if (!raw) goto out;
    size_t n = kw_psbt_serialize(p, raw, PC_MAX_PSBT_HEX / 2);
    if (n == 0) goto out;
    char *hex = (char *)malloc(n * 2 + 1);
    if (!hex) goto out;
    pc_bin_to_hex(raw, n, hex);
    *psbt_hex_out = hex;
    rc = PC_OK;
out:
    free(fbytes); free(rbytes); free(raw);
    kw_psbt_free(p);
    kw_tx_free(spend);
    return rc;
}

/* ── Bob ─────────────────────────────────────────────────────── */

pc_result pc_payment_accept(pc_channel *ch, const char *psbt_hex,
                            uint64_t claimed_to_bob_koinu)
{
    if (!ch || !psbt_hex) return PC_ERR_ARG;
    if (!ch->funding_txid[0]) return PC_ERR_STATE;

    /* A unidirectional channel only ever moves value toward Bob. A payment
       that does not beat the last one is either a replay or an attempt to
       walk the balance back, and either way Bob keeps the one he has. */
    if (claimed_to_bob_koinu <= ch->paid_to_bob_koinu) return PC_ERR_AMOUNT;
    if (claimed_to_bob_koinu > ch->capacity_koinu)     return PC_ERR_AMOUNT;

    unsigned char *pbytes = NULL;
    size_t pblen = 0;
    if (!hex_to_bytes(psbt_hex, &pbytes, &pblen)) return PC_ERR_PSBT;

    kw_psbt *p = kw_psbt_new();
    pc_result rc = PC_ERR_PSBT;
    if (!kw_psbt_parse(pbytes, pblen, p)) goto out;

    const kw_tx *utx = kw_psbt_unsigned_tx(p);
    if (!utx || kw_tx_nin(utx) != 1) goto out;

    /* it must carry Alice's signature already */
    if (kw_psbt_nsigs(p, 0) < 1) goto out;

    /* and it must be spending this channel's redeem script */
    const uint8_t *rs = NULL; size_t rslen = 0;
    if (!kw_psbt_redeem(p, 0, &rs, &rslen)) goto out;
    if (rslen == 0 || rslen * 2 + 1 > PC_MAX_SCRIPT_HEX) goto out;
    char rhex[PC_MAX_SCRIPT_HEX];
    pc_bin_to_hex(rs, rslen, rhex);
    if (strcmp(rhex, ch->redeem_script_hex) != 0) goto out;

    ch->paid_to_bob_koinu = claimed_to_bob_koinu;
    rc = PC_OK;
out:
    kw_psbt_free(p);
    free(pbytes);
    return rc;
}

/* Turn a PSBT already carrying both partial sigs into the broadcastable
   transaction. This half needs no key: it reads the two signatures, assembles
   the cooperative-close scriptSig by hand, and extracts. Splitting it out is
   what lets a network Bob that holds no key finish a transaction an external
   signer produced (pc_payment_assemble), the same code the in-process
   countersign runs. The caller owns (psbt). */
static pc_result assemble_two_sig(const pc_channel *ch, kw_psbt *p,
                                  char **raw_tx_hex_out)
{
    unsigned char *rbytes = NULL, *raw = NULL;
    pc_result rc = PC_ERR_PSBT;
    kw_tx *tx = NULL;

    /* Two signatures, Alice's and Bob's. No built-in finalizer can build the
       scriptSig for this redeem script because OP_IF does not classify, so
       assemble it here:
           OP_0 <sig A> <sig B> OP_0 <redeem script>
       The leading OP_0 is CHECKMULTISIG's off-by-one pop. The trailing OP_0 is
       the branch selector: false takes OP_ELSE, the cooperative 2-of-2. */
    if (kw_psbt_nsigs(p, 0) != 2) goto out;

    /* CHECKMULTISIG requires the signatures in the order the pubkeys appear in
       the redeem script, which is Alice then Bob. Each kw_psbt_sig carries the
       33-byte pubkey and the DER signature with its hashtype byte. */
    uint8_t sigbuf[2][80], pk[2][33];
    const uint8_t *sigs[2];
    size_t siglen[2];
    char pkhex[2][PUBKEYHEXLEN];
    for (size_t i = 0; i < 2; i++) {
        siglen[i] = sizeof(sigbuf[i]);
        if (!kw_psbt_get_sig(p, 0, i, pk[i], sigbuf[i], &siglen[i])) goto out;
        sigs[i] = sigbuf[i];
        pc_bin_to_hex(pk[i], 33, pkhex[i]);
    }
    int alice_idx = (strcmp(pkhex[0], ch->alice_pubkey_hex) == 0) ? 0 : 1;
    int bob_idx   = alice_idx ^ 1;
    if (strcmp(pkhex[alice_idx], ch->alice_pubkey_hex) != 0 ||
        strcmp(pkhex[bob_idx],   ch->bob_pubkey_hex)   != 0)
        goto out;

    size_t rlen = 0;
    if (!hex_to_bytes(ch->redeem_script_hex, &rbytes, &rlen)) goto out;

    unsigned char ss[1024];
    /* bound the whole assembly before writing any of it, rather than after the
       signatures are already in */
    /* 255, not 520: the push below is a single-byte PUSHDATA1 operand, so a
       longer script would truncate mod 256. pc_channel_init builds ~116 bytes,
       so this only refuses what could never be ours, matching pc_refund_create. */
    if (siglen[alice_idx] == 0 || siglen[alice_idx] > 75 ||
        siglen[bob_idx]   == 0 || siglen[bob_idx]   > 75 ||
        rlen == 0 || rlen > 255) goto out;
    size_t pushn = (rlen < 76) ? 1 : 2;
    if (4 + siglen[alice_idx] + siglen[bob_idx] + pushn + rlen > sizeof(ss))
        goto out;

    size_t n = 0;
    ss[n++] = 0x00;                                  /* OP_0, the extra pop   */
    ss[n++] = (unsigned char)siglen[alice_idx];
    memcpy(ss + n, sigs[alice_idx], siglen[alice_idx]); n += siglen[alice_idx];
    ss[n++] = (unsigned char)siglen[bob_idx];
    memcpy(ss + n, sigs[bob_idx], siglen[bob_idx]);   n += siglen[bob_idx];
    ss[n++] = 0x00;                                  /* branch selector: ELSE */
    if (rlen < 76) {
        ss[n++] = (unsigned char)rlen;
    } else {
        ss[n++] = 0x4c;                              /* OP_PUSHDATA1          */
        ss[n++] = (unsigned char)rlen;
    }
    memcpy(ss + n, rbytes, rlen); n += rlen;

    if (!kw_psbt_finalize(p, 0, ss, n)) goto out;

    tx = kw_tx_new();
    if (!tx) goto out;
    if (!kw_psbt_extract(p, tx)) goto out;
    raw = (unsigned char *)malloc(PC_MAX_PSBT_HEX / 2);
    if (!raw) goto out;
    size_t tn = kw_tx_serialize(tx, raw, PC_MAX_PSBT_HEX / 2);
    if (tn == 0) goto out;
    char *hex = (char *)malloc(tn * 2 + 1);
    if (!hex) goto out;
    pc_bin_to_hex(raw, tn, hex);
    *raw_tx_hex_out = hex;
    rc = PC_OK;
out:
    free(rbytes); free(raw);
    kw_tx_free(tx);
    return rc;
}

/* Parse a psbt hex and add a signature for input 0 with (wif), over the input's
   redeem script. The key is decoded and wiped here so no caller holds it. On
   (p) comes from kw_psbt_new() and the caller frees it with kw_psbt_free;
   PC_OK means it now carries one more signature. */
static pc_result parse_and_sign(const char *psbt_hex, const char *wif, kw_psbt *p)
{
    unsigned char *pbytes = NULL;
    size_t pblen = 0;
    if (!hex_to_bytes(psbt_hex, &pbytes, &pblen)) return PC_ERR_PSBT;

    pc_result rc = PC_ERR_PSBT;
    if (!kw_psbt_parse(pbytes, pblen, p)) goto out;
    const kw_tx *utx = kw_psbt_unsigned_tx(p);
    if (!utx || kw_tx_nin(utx) != 1) goto out;

    uint8_t sk[32];
    int comp = 0;
    uint8_t ver = 0;
    if (!kw_wif_decode(wif, sk, &comp, &ver)) { rc = PC_ERR_KEY; goto out; }
    int ok = kw_psbt_sign(p, 0, sk, KW_SIGHASH_ALL) == 1;
    { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }
    rc = ok ? PC_OK : PC_ERR_PSBT;
out:
    free(pbytes);
    return rc;
}

pc_result pc_payment_countersign(const pc_channel *ch, const char *psbt_hex,
                                 const char *bob_wif, char **raw_tx_hex_out)
{
    if (!ch || !psbt_hex || !bob_wif || !raw_tx_hex_out) return PC_ERR_ARG;
    *raw_tx_hex_out = NULL;

    kw_psbt *p = kw_psbt_new();
    if (!p) return PC_ERR_PSBT;
    pc_result rc = parse_and_sign(psbt_hex, bob_wif, p);
    if (rc == PC_OK) rc = assemble_two_sig(ch, p, raw_tx_hex_out);
    kw_psbt_free(p);
    return rc;
}

/* Finish a payment from a PSBT an external signer already added Bob's signature
   to. No key: the network Bob runs this on the signer's output so it never holds
   one. The result is still checked by pc_tx_verify_payment, so a signer that
   returns the wrong thing cannot make Bob ship it. */
pc_result pc_payment_assemble(const pc_channel *ch, const char *signed_psbt_hex,
                              char **raw_tx_hex_out)
{
    if (!ch || !signed_psbt_hex || !raw_tx_hex_out) return PC_ERR_ARG;
    *raw_tx_hex_out = NULL;

    unsigned char *pbytes = NULL;
    size_t pblen = 0;
    if (!hex_to_bytes(signed_psbt_hex, &pbytes, &pblen)) return PC_ERR_PSBT;
    kw_psbt *p = kw_psbt_new();
    pc_result rc = PC_ERR_PSBT;
    if (kw_psbt_parse(pbytes, pblen, p)) {
        const kw_tx *utx = kw_psbt_unsigned_tx(p);
        if (utx && kw_tx_nin(utx) == 1) rc = assemble_two_sig(ch, p, raw_tx_hex_out);
    }
    kw_psbt_free(p);
    free(pbytes);
    return rc;
}

/* The signer's half: add Bob's signature to input 0 of a PSBT and hand it back,
   still a PSBT. This is the only step that needs the key, so it is the only step
   that runs where the key lives, which is a process the network never reaches.
   It signs whatever input 0 it is given: the key is a signing oracle, so the
   signer must be reachable only by its own Bob over a trusted link, the same
   rule an HSM lives by. The network Bob re-verifies the finished transaction. */
pc_result pc_payment_sign(const char *psbt_hex, const char *bob_wif,
                          pc_chain chain, char **signed_psbt_hex_out)
{
    if (!psbt_hex || !bob_wif || !signed_psbt_hex_out) return PC_ERR_ARG;
    *signed_psbt_hex_out = NULL;
    (void)chain;   /* the wif carries its own version; kw_wif_decode needs no chain */

    kw_psbt *p = kw_psbt_new();
    if (!p) return PC_ERR_PSBT;
    pc_result rc = parse_and_sign(psbt_hex, bob_wif, p);
    if (rc == PC_OK) {
        unsigned char *raw = (unsigned char *)malloc(PC_MAX_PSBT_HEX / 2);
        size_t n = raw ? kw_psbt_serialize(p, raw, PC_MAX_PSBT_HEX / 2) : 0;
        char *hex = n ? (char *)malloc(n * 2 + 1) : NULL;
        if (hex) { pc_bin_to_hex(raw, n, hex); *signed_psbt_hex_out = hex; }
        else rc = PC_ERR_PSBT;
        free(raw);
    }
    kw_psbt_free(p);
    return rc;
}

/* ── Alice: take the money back if Bob goes away ─────────────── */

static size_t put_u(unsigned char *o, uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; i++) o[i] = (unsigned char)((v >> (8 * i)) & 0xff);
    return n;
}

/* Serialize the refund with (ss) as the input's scriptSig, or empty when (ss)
   is NULL, which is the form the signature is taken over. */
static size_t refund_bytes(const pc_channel *ch, const unsigned char h160[20],
                           uint64_t value, const unsigned char *ss, size_t sslen,
                           unsigned char *o)
{
    size_t n = 0;
    n += put_u(o + n, 1, 4);                       /* version */
    o[n++] = 0x01;                                 /* one input */

    /* the txid is stored reversed from the way it is displayed */
    unsigned char txid[32];
    if (!pc_hex_to_bin(ch->funding_txid, txid, sizeof(txid))) return 0;
    for (int i = 0; i < 32; i++) o[n + i] = txid[31 - i];
    n += 32;
    n += put_u(o + n, (uint64_t)ch->funding_vout, 4);

    if (ss) {
        if (sslen < 0xfd) o[n++] = (unsigned char)sslen;
        else { o[n++] = 0xfd; n += put_u(o + n, sslen, 2); }
        memcpy(o + n, ss, sslen); n += sslen;
    } else {
        o[n++] = 0x00;
    }

    /* non-final, because CHECKLOCKTIMEVERIFY refuses to run against a final
       input and would let the refund be mined immediately if it did not */
    n += put_u(o + n, 0xfffffffeu, 4);

    o[n++] = 0x01;                                 /* one output */
    n += put_u(o + n, value, 8);
    o[n++] = 25;
    o[n++] = 0x76; o[n++] = 0xa9; o[n++] = 0x14;
    memcpy(o + n, h160, 20); n += 20;
    o[n++] = 0x88; o[n++] = 0xac;

    n += put_u(o + n, ch->locktime, 4);            /* what CLTV checks against */
    return n;
}

pc_result pc_refund_walk(const unsigned char *buf, size_t fn, size_t sn,
                         const unsigned char *redeem, size_t rlen,
                         const unsigned char apub[33],
                         const unsigned char hash[32])
{
    if (!buf || !redeem || !apub || !hash) return PC_ERR_ARG;

    /* Each read carries its own bound. One arithmetic guard at the top can be
       exactly right and still not survive editing: `fn < 42` covered the last
       byte read below with nothing to spare, so a version or prevout that ever
       changed size would have walked off it silently rather than failing here. */
    size_t off = 0;
    if (off + 4 > fn) return PC_ERR_SCRIPT;
    off += 4;                                      /* version */
    if (off + 1 > fn) return PC_ERR_SCRIPT;
    if (buf[off++] != 0x01) return PC_ERR_SCRIPT;  /* exactly one input */
    if (off + 36 > fn) return PC_ERR_SCRIPT;
    off += 36;                                     /* prevout */

    if (off + 1 > fn) return PC_ERR_SCRIPT;
    size_t got = buf[off++];
    if (got == 0xfd) {
        if (off + 2 > fn) return PC_ERR_SCRIPT;
        got = buf[off] | ((size_t)buf[off + 1] << 8);
        off += 2;
    } else if (got >= 0xfd) return PC_ERR_SCRIPT;
    if (got != sn || off + got > fn) return PC_ERR_SCRIPT;
    const unsigned char *s = buf + off;

    /* <alice sig> OP_1 <redeem script>, and nothing after it */
    size_t k = 0;
    if (k >= got || s[k] == 0 || s[k] > 75) return PC_ERR_SCRIPT;
    size_t slen = s[k++];
    if (k + slen > got) return PC_ERR_SCRIPT;
    const unsigned char *rsig = s + k;
    k += slen;
    if (k >= got || s[k++] != 0x51) return PC_ERR_SCRIPT;

    /* The encoding refund_bytes() would have produced, not merely one that
       decodes to the same length. MINIMALDATA is on the relay path, so a script
       pushed the long way is a script that does not spend. */
    size_t plen;
    if (k >= got) return PC_ERR_SCRIPT;
    if (s[k] < 76) plen = s[k++];
    else if (s[k] == 0x4c) {
        k++;
        if (k >= got) return PC_ERR_SCRIPT;
        plen = s[k++];
        if (plen < 76) return PC_ERR_SCRIPT;
    } else return PC_ERR_SCRIPT;
    if (k + plen != got) return PC_ERR_SCRIPT;
    if (plen != rlen || memcmp(s + k, redeem, rlen) != 0) return PC_ERR_SCRIPT;

    if (slen < 2 || rsig[slen - 1] != 0x01) return PC_ERR_KEY;   /* SIGHASH_ALL */
    /* The refund is Alice's own transaction, and it still has to be one the
       network will relay when she needs it most. */
    if (pc_sig_is_standard(rsig, slen - 1) != PC_OK) return PC_ERR_PSBT;
    if (!kw_ec_verify(apub, hash, rsig, slen - 1))
        return PC_ERR_KEY;
    return PC_OK;
}

pc_result pc_refund_create(const pc_channel *ch,
                           const char *alice_wif,
                           const char *alice_addr,
                           uint64_t fee_koinu,
                           char **raw_tx_hex_out)
{
    if (!ch || !alice_wif || !alice_addr || !raw_tx_hex_out) return PC_ERR_ARG;
    if (!ch->funding_txid[0]) return PC_ERR_STATE;
    if (fee_koinu == 0 || fee_koinu >= ch->capacity_koinu) return PC_ERR_AMOUNT;
    *raw_tx_hex_out = NULL;

    uint8_t decoded[64];
    size_t dn = 0;
    if (!kw_base58check_decode(alice_addr, decoded, sizeof(decoded), &dn) || dn != 21)
        return PC_ERR_ARG;
    /* It must be a P2PKH on this network. A P2SH or wrong-network address
       decodes to a 21-byte payload just the same, and paying the refund to one
       wraps a script hash in a P2PKH output that nothing can spend, losing the
       whole balance at the timeout with no counterparty to reject it. */
    if (decoded[0] != pc_chainparams(ch->chain)->p2pkh)
        return PC_ERR_ARG;
    unsigned char h160[20];
    memcpy(h160, decoded + 1, sizeof(h160));

    unsigned char *redeem = NULL;
    size_t rlen = 0;
    if (!hex_to_bytes(ch->redeem_script_hex, &redeem, &rlen)) return PC_ERR_SCRIPT;

    pc_result rc = PC_ERR_PSBT;
    unsigned char *buf = NULL, *ss = NULL;
    char *hex = NULL;
    uint64_t value = ch->capacity_koinu - fee_koinu;

    /* what value has to clear does not depend on anything built below, so it is
       checked before the signing rather than after it */
    if (value < PC_HARD_DUST_KOINU) { rc = PC_ERR_DUST; goto out; }

    /* The refund writes nLockTime from ch->locktime and spends a script whose
       CHECKLOCKTIMEVERIFY came from ch->redeem_script_hex. Nothing kept those
       two in step, so a caller holding a channel whose locktime had moved got a
       transaction this function called ok and no node will ever mine: CLTV
       compares the script's height against the nLockTime and fails. Alice
       builds this when Bob is already gone, so the discovery would come at the
       timeout with nothing to fall back on, which is the failure the rest of
       these checks exist to pull forward.
    
       Rebuilding the canonical script and comparing covers the keys as well:
       signing with a key the script does not name is the same defect one field
       over. */
    {
        pc_channel canon;
        if (pc_channel_init(&canon, ch->alice_pubkey_hex, ch->bob_pubkey_hex,
                            ch->locktime, ch->chain) != PC_OK) {
            rc = PC_ERR_SCRIPT; goto out;
        }
        if (strcmp(canon.redeem_script_hex, ch->redeem_script_hex) != 0) {
            rc = PC_ERR_SCRIPT; goto out;
        }
    }

    size_t cap = 256 + rlen * 2;
    buf = (unsigned char *)malloc(cap);
    if (!buf) { rc = PC_ERR_ARG; goto out; }

    /* what the signature covers: the redeem script stands in for the scriptSig */
    size_t un = refund_bytes(ch, h160, value, NULL, 0, buf);
    if (un == 0) { rc = PC_ERR_STATE; goto out; }
    hex = (char *)malloc(un * 2 + 1);
    if (!hex) { rc = PC_ERR_ARG; goto out; }
    pc_bin_to_hex(buf, un, hex);

    unsigned char hash[32];
    rc = pc_tx_sighash(hex, redeem, rlen, hash);
    if (rc != PC_OK) goto out;
    rc = PC_ERR_PSBT;

    uint8_t sk[32];
    int comp = 0;
    uint8_t ver = 0;
    if (!kw_wif_decode(alice_wif, sk, &comp, &ver)) { rc = PC_ERR_KEY; goto out; }
    unsigned char sig[80];
    size_t siglen = sizeof(sig);
    int signed_ok = kw_ec_sign(sk, hash, sig, &siglen);
    { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }
    if (!signed_ok || siglen == 0 || siglen > 74) goto out;
    sig[siglen++] = 0x01;                          /* SIGHASH_ALL */

    /* <alice sig> OP_1 <redeem script>, where OP_1 takes the IF branch */
    size_t sscap = 2 + siglen + 3 + rlen;
    ss = (unsigned char *)malloc(sscap);
    if (!ss) { rc = PC_ERR_ARG; goto out; }
    size_t sn = 0;
    if (siglen > 75) goto out;
    /* OP_PUSHDATA1 carries a one-byte length, and redeem_script_hex holds up to
       511 bytes, so the cast below is only safe because it is refused here.
       P2SH allows 520, so this is a refusal rather than a smaller buffer. */
    if (rlen == 0 || rlen > 255) { rc = PC_ERR_SCRIPT; goto out; }
    ss[sn++] = (unsigned char)siglen;
    memcpy(ss + sn, sig, siglen); sn += siglen;
    ss[sn++] = 0x51;                               /* OP_1 */
    if (rlen < 76) ss[sn++] = (unsigned char)rlen;
    else { ss[sn++] = 0x4c; ss[sn++] = (unsigned char)rlen; }
    memcpy(ss + sn, redeem, rlen); sn += rlen;

    size_t fn = refund_bytes(ch, h160, value, ss, sn, buf);
    if (fn == 0) { rc = PC_ERR_STATE; goto out; }

    /* Alice builds this when Bob is already gone, so there is nobody on the
       other end to refuse it and tell her why. Everything Bob would have
       checked about a payment gets checked here instead, which turns a
       discovery at the locktime into a discovery at call time. */
    if (fee_koinu < pc_min_fee(fn, value < PC_SOFT_DUST_KOINU ? 1 : 0)) {
        rc = PC_ERR_FEE; goto out;
    }

    /* Check the transaction that gets returned rather than the one that got
       signed.

       Re-deriving the sighash from the final bytes cannot do this.
       sighash_all() excises the input's scriptSig region and splices the redeem
       script in over it, so the digest is computed over bytes that no longer
       contain whatever was assembled above. Not because the region is blanked,
       but because it is discarded and replaced, which is the stronger
       statement: no sighash over this transaction can attest to its scriptSig.

       Two different things are being checked and they are not the same
       strength. The signature is verified against bytes read out of the
       returned transaction, which is what this exists for. The length and
       script comparisons check the serialization against memory this function
       built, which pins that refund_bytes() serialized what it was handed and
       says nothing beyond that. */
    {
        unsigned char apub[33];
        if (!pc_hex_to_bin(ch->alice_pubkey_hex, apub, sizeof(apub))) {
            rc = PC_ERR_KEY; goto out;
        }
        rc = pc_refund_walk(buf, fn, sn, redeem, rlen, apub, hash);
        if (rc != PC_OK) goto out;
    }

    /* the caller frees this with free() */
    char *outhex = (char *)malloc(fn * 2 + 1);
    if (!outhex) { rc = PC_ERR_ARG; goto out; }
    pc_bin_to_hex(buf, fn, outhex);

    /* And the complement of the walk, which stops at the end of the scriptSig
       and never reads the sequence, the outputs or the locktime. Those are
       still only what the second refund_bytes() call happened to write, and
       nothing above would notice if it wrote a different address, value or
       locktime than the call that was signed: the fee test sees a length, the
       dust test reads memory, and the signature verifies against a digest taken
       before that call happened.

       Re-deriving covers exactly that. Excising the scriptSig and splicing the
       same script code into the same position is what makes the digest blind to
       the assembly, and it is the same property that makes it sensitive to
       every other byte. So it has to come back equal to what was signed. */
    unsigned char h2[32];
    if (pc_tx_sighash(outhex, redeem, rlen, h2) != PC_OK ||
        memcmp(h2, hash, sizeof(h2)) != 0) {
        free(outhex);
        rc = PC_ERR_TX;
        goto out;
    }

    *raw_tx_hex_out = outhex;
    rc = PC_OK;
out:
    free(hex);
    free(ss);
    free(buf);
    free(redeem);
    return rc;
}
