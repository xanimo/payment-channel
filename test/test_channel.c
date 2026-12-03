/* Drives the protocol end to end without a node: build the channel, fund it
 * from a transaction we construct ourselves, have Alice pay twice, have Bob
 * accept and countersign, and check the result is a broadcastable transaction.
 *
 * No regtest here on purpose. This pins the parts that are ours: the redeem
 * script, the address it pays to, the PSBT exchange, the balance rule and the
 * hand-assembled scriptSig. contrib/regtest.sh drives the same flow against a
 * real node, which is what proves the transaction is actually accepted. */

#include "channel.h"
#include "common.h"
#include "hex.h"
#include "refund.h"
#include "state.h"

#include "ec.h"
#include "address.h"
#include "base58.h"
#include "tx.h"
#include "rng.h"

#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* koinu shims for the libdogecoin key helpers the tests were written against,
   kept under the same names and shapes so the call sites do not change. */
static int generatePrivPubKeypair(char *wif, char *addr, int is_test)
{
    uint8_t sk[32], pub[33];
    if (!kw_random_bytes(sk, sizeof(sk)) || !kw_ec_pubkey(sk, pub)) return 0;
    const kw_chainparams *cp = is_test ? &KW_DOGE_TESTNET : &KW_DOGE_MAINNET;
    int ok = kw_wif_encode(sk, 1, cp->wif, wif, PRIVKEYWIFLEN) &&
             (!addr || kw_address_p2pkh(pub, cp->p2pkh, addr, P2PKHLEN));
    { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }
    return ok;
}
static int getPubkeyFromPrivkey(const char *wif, int is_test, char *pubhex, size_t *plen)
{
    (void)is_test;
    uint8_t sk[32], pub[33];
    int comp = 0;
    uint8_t ver = 0;
    int ok = kw_wif_decode(wif, sk, &comp, &ver) && kw_ec_pubkey(sk, pub);
    { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }
    if (!ok) return 0;
    pc_bin_to_hex(pub, 33, pubhex);
    if (plen) *plen = 66;
    return 1;
}

static int failures = 0;
static int checks   = 0;

#define CHECK(cond, ...) do {                                   \
    checks++;                                                   \
    if (!(cond)) {                                              \
        failures++;                                             \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);    \
        fprintf(stderr, __VA_ARGS__);                           \
        fprintf(stderr, "\n");                                  \
    }                                                           \
} while (0)

/* the library's decoder is static, and the test only needs this once */
static int hex_bytes(const char *hex, unsigned char **out, size_t *outlen)
{
    size_t n = strlen(hex);
    if (n == 0 || (n % 2)) return 0;
    unsigned char *b = (unsigned char *)malloc(n / 2 + 1);
    if (!b) return 0;
    if (!pc_hex_to_bin(hex, b, n / 2)) { free(b); return 0; }
    *out = b; *outlen = n / 2;
    return 1;
}

/* Builds a two-output payment with arbitrary values and signs it properly with
   both keys, which is what Alice can do for any numbers she likes. The library
   will not build one of these, so the adversary has to be written by hand. */
static size_t put_u64le(unsigned char *o, uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; i++) o[i] = (unsigned char)((v >> (8 * i)) & 0xff);
    return n;
}

static size_t adversary_bytes(const pc_channel *ch, const unsigned char *bob160,
                              const unsigned char *alice160,
                              uint64_t v_bob, uint64_t v_chg,
                              const unsigned char *ss, size_t sslen,
                              unsigned char *o)
{
    size_t n = 0;
    n += put_u64le(o + n, 1, 4);
    o[n++] = 0x01;
    unsigned char txid[32];
    pc_hex_to_bin(ch->funding_txid, txid, 32);
    for (int i = 0; i < 32; i++) o[n + i] = txid[31 - i];
    n += 32;
    n += put_u64le(o + n, (uint64_t)ch->funding_vout, 4);
    if (ss) {
        if (sslen < 0xfd) o[n++] = (unsigned char)sslen;
        else { o[n++] = 0xfd; n += put_u64le(o + n, sslen, 2); }
        memcpy(o + n, ss, sslen); n += sslen;
    } else o[n++] = 0x00;
    n += put_u64le(o + n, 0xffffffffu, 4);
    o[n++] = 0x02;
    const unsigned char *h[2] = { bob160, alice160 };
    uint64_t v[2] = { v_bob, v_chg };
    for (int k = 0; k < 2; k++) {
        n += put_u64le(o + n, v[k], 8);
        o[n++] = 25;
        o[n++] = 0x76; o[n++] = 0xa9; o[n++] = 0x14;
        memcpy(o + n, h[k], 20); n += 20;
        o[n++] = 0x88; o[n++] = 0xac;
    }
    n += put_u64le(o + n, 0, 4);
    return n;
}

static char *build_adversary(const pc_channel *ch, const char *alice_wif,
                             const char *bob_wif, const char *bob_addr,
                             const char *alice_addr,
                             uint64_t v_bob, uint64_t v_chg)
{
    unsigned char bh[64], ah[64];
    size_t bhn = 0, ahn = 0;
    if (!kw_base58check_decode(bob_addr, bh, sizeof(bh), &bhn) || bhn != 21) return NULL;
    if (!kw_base58check_decode(alice_addr, ah, sizeof(ah), &ahn) || ahn != 21) return NULL;

    unsigned char redeem[520];
    size_t rlen = strlen(ch->redeem_script_hex) / 2;
    if (rlen > sizeof(redeem) || !pc_hex_to_bin(ch->redeem_script_hex, redeem, rlen))
        return NULL;

    unsigned char buf[2048];
    size_t un = adversary_bytes(ch, bh + 1, ah + 1, v_bob, v_chg, NULL, 0, buf);
    char *uhex = (char *)malloc(un * 2 + 1);
    if (!uhex) return NULL;
    pc_bin_to_hex(buf, un, uhex);

    unsigned char hash[32];
    if (pc_tx_sighash(uhex, redeem, rlen, hash) != PC_OK) { free(uhex); return NULL; }
    free(uhex);

    unsigned char sig[2][80];
    size_t sl[2] = { sizeof(sig[0]), sizeof(sig[1]) };
    const char *wifs[2] = { alice_wif, bob_wif };
    for (int k = 0; k < 2; k++) {
        uint8_t sk[32];
        int comp = 0;
        uint8_t ver = 0;
        if (!kw_wif_decode(wifs[k], sk, &comp, &ver)) return NULL;
        int ok = kw_ec_sign(sk, hash, sig[k], &sl[k]);
        { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }
        if (!ok) return NULL;
        sig[k][sl[k]++] = 0x01;
    }

    unsigned char ss[1024];
    size_t sn = 0;
    ss[sn++] = 0x00;
    for (int k = 0; k < 2; k++) {
        ss[sn++] = (unsigned char)sl[k];
        memcpy(ss + sn, sig[k], sl[k]); sn += sl[k];
    }
    ss[sn++] = 0x00;
    if (rlen < 76) ss[sn++] = (unsigned char)rlen;
    else { ss[sn++] = 0x4c; ss[sn++] = (unsigned char)rlen; }
    memcpy(ss + sn, redeem, rlen); sn += rlen;

    size_t fn = adversary_bytes(ch, bh + 1, ah + 1, v_bob, v_chg, ss, sn, buf);
    char *hex = (char *)malloc(fn * 2 + 1);
    if (!hex) return NULL;
    pc_bin_to_hex(buf, fn, hex);
    return hex;
}

#define CHECK_OK(rc, what) do {                                 \
    pc_result _r = (rc);                                        \
    checks++;                                                   \
    if (_r != PC_OK) {                                          \
        failures++;                                             \
        fprintf(stderr, "FAIL %s:%d: %s: %s\n",                 \
                __FILE__, __LINE__, what, pc_strerror(_r));     \
    }                                                           \
} while (0)

/* A funding transaction paying the channel's P2SH address, built with kw_tx.
 * Never signed or broadcast; nothing verifies its input in this test. */
static char *make_funding_tx(const char *p2sh_addr, const char *change_addr,
                             const char *doge_amount, const char *total,
                             char *txid_out)
{
    uint64_t amt = 0, tot = 0;
    if (pc_doge_to_koinu(doge_amount, &amt) != PC_OK ||
        pc_doge_to_koinu(total, &tot) != PC_OK) return NULL;
    if (tot < amt + 100000000ULL) return NULL;           /* fee of 1.0 */
    uint64_t change = tot - amt - 100000000ULL;

    uint8_t praw[64], craw[64];
    size_t pn = 0, cn = 0;
    if (!kw_base58check_decode(p2sh_addr, praw, sizeof(praw), &pn) || pn != 21 ||
        !kw_base58check_decode(change_addr, craw, sizeof(craw), &cn) || cn != 21)
        return NULL;
    uint8_t spk[23];
    spk[0] = 0xa9; spk[1] = 0x14; memcpy(spk + 2, praw + 1, 20); spk[22] = 0x87;

    kw_tx *tx = kw_tx_new();
    if (!tx) return 1;
    if (!kw_tx_add_input(tx,
        "b4455e7b7b7acb51fb6feba7a2702c42a5100f61f61abafa31851ed6ae076074", 0) ||
        !kw_tx_add_output(tx, amt, spk, sizeof(spk)) ||
        (change > 0 && !kw_tx_add_output_p2pkh(tx, change, craw + 1)))
        return NULL;

    uint8_t raw[8192];
    size_t n = kw_tx_serialize(tx, raw, sizeof(raw));
    if (n == 0) return NULL;
    char *hex = (char *)malloc(n * 2 + 1);
    if (!hex) return NULL;
    pc_bin_to_hex(raw, n, hex);

    uint8_t txid[32], rev[32];
    if (!kw_tx_txid(tx, txid)) { free(hex); return NULL; }
    for (int i = 0; i < 32; i++) rev[i] = txid[31 - i];
    pc_bin_to_hex(rev, 32, txid_out);
    return hex;
}

int main(void)
{
    kw_ec_start();

    /* ── two parties ─────────────────────────────────────────── */
    char alice_wif[PRIVKEYWIFLEN], alice_addr[P2PKHLEN];
    char bob_wif[PRIVKEYWIFLEN],   bob_addr[P2PKHLEN];
    /* The shipped converter cannot be asked whether it worked: it runs inLen/2
       iterations without consulting the NUL, leaves a non-hex nibble as the zero
       it was pre-set to, and assigns the out-count inLen/2 at the end whatever
       happened. These pin the replacement actually refusing. */
    {
        unsigned char o[4];
        CHECK(pc_hex_to_bin("deadbeef", o, 4) && o[0] == 0xde && o[3] == 0xef,
              "hex: a good string converts");
        CHECK(!pc_hex_to_bin("deadbe", o, 4), "hex: short is refused");
        CHECK(!pc_hex_to_bin("deadbeef00", o, 4), "hex: long is refused");
        CHECK(!pc_hex_to_bin("deadbeeg", o, 4), "hex: a non-hex digit is refused");
        CHECK(!pc_hex_to_bin("", o, 4), "hex: empty is refused");

        /* A short string stops at the NUL rather than half-converting.
           libdogecoin's utils_hex_to_bin reported inLen / 2 whatever the string
           held, and carrying our own is why that never had to be worked around. */
        char nulled[9];
        memcpy(nulled, "deadbeef", 9);
        nulled[4] = '\0';
        CHECK(!pc_hex_to_bin(nulled, o, 4),
              "hex: a short hex string is refused, not half-converted");
    }

    /* pc_sig_is_standard: BIP66 encoding and low-S, both in the standard flag
       set. A high-S signature verifies fine and no default node will relay it,
       and anyone can make one from a valid signature without a key by replacing
       S with (n - S), which is what this does. The sharp assertion is the last
       one: the twin still verifies, so verification alone was never going to
       catch it. */
    {
        static const unsigned char N[32] = {       /* the group order */
            0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
            0xba,0xae,0xdc,0xe6,0xaf,0x48,0xa0,0x3b,0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x41
        };
        char w[PRIVKEYWIFLEN], a[P2PKHLEN];
        CHECK(generatePrivPubKeypair(w, a, false), "sig: a key to sign with");
        uint8_t sk[32], pub[33];
        int comp = 0; uint8_t vb = 0;
        CHECK(kw_wif_decode(w, sk, &comp, &vb) && kw_ec_pubkey(sk, pub),
              "sig: key decodes");

        unsigned char msg[32];
        for (int i = 0; i < 32; i++) msg[i] = (unsigned char)(i * 7 + 1);
        unsigned char der[80];
        size_t dlen = sizeof(der);
        CHECK(kw_ec_sign(sk, msg, der, &dlen), "sig: a signature is produced");
        { volatile uint8_t *z = sk; for (int i = 0; i < 32; i++) z[i] = 0; }

        CHECK(pc_sig_is_standard(der, dlen) == PC_OK,
              "sig: koinu's own signature is standard");

        /* S := n - S, re-encoded minimally. koinu signs low-S, so this is high. */
        size_t r_len = der[3], poss = 4 + r_len, lens = der[poss + 1];
        unsigned char s32[32] = {0};
        size_t cp = lens > 32 ? 32 : lens, skip = lens > 32 ? lens - 32 : 0;
        memcpy(s32 + (32 - cp), der + poss + 2 + skip, cp);
        unsigned char hs[32];
        int borrow = 0;
        for (int i = 31; i >= 0; i--) {
            int d = (int)N[i] - (int)s32[i] - borrow;
            borrow = d < 0; if (d < 0) d += 256;
            hs[i] = (unsigned char)d;
        }
        size_t lead = 0;
        while (lead < 31 && hs[lead] == 0) lead++;
        int pad = (hs[lead] & 0x80) ? 1 : 0;
        unsigned char hi[80];
        size_t o = 0;
        hi[o++] = 0x30;
        hi[o++] = (unsigned char)(2 + r_len + 2 + (32 - lead) + pad);
        hi[o++] = 0x02; hi[o++] = (unsigned char)r_len;
        memcpy(hi + o, der + 4, r_len); o += r_len;
        hi[o++] = 0x02; hi[o++] = (unsigned char)((32 - lead) + pad);
        if (pad) hi[o++] = 0x00;
        memcpy(hi + o, hs + lead, 32 - lead); o += 32 - lead;

        CHECK(pc_sig_is_standard(hi, o) == PC_ERR_PSBT,
              "sig: its high-S twin is refused");
        /* koinu refuses it too, which is the belt-and-braces this documents:
           both layers say no, and pc does not rely on the dependency to. */
        CHECK(!kw_ec_verify(pub, msg, hi, o),
              "sig: koinu refuses the twin as well");
        CHECK(kw_ec_verify(pub, msg, der, dlen),
              "sig: and accepts the original, so the twin is the only change");

        /* The boundary. n/2 is the largest S that is still low, so it has to
           be accepted and one above it refused: the comparison is > and not
           >=, and nothing else in the suite would notice if that flipped. */
        {
            static const unsigned char HALF_N[32] = {
                0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
                0x5d,0x57,0x6e,0x73,0x57,0xa4,0x50,0x1d,0xdf,0xe9,0x2f,0x46,0x68,0x1b,0x20,0xa0
            };
            /* n/2 starts 0x7f, so the top bit is clear and a leading zero
               would be the unnecessary padding the rule above refuses. 32
               bytes, no pad. */
            unsigned char at[80], ov[80], plus[32];
            size_t ao = 0, oo = 0;
            at[ao++] = 0x30; at[ao++] = 0; at[ao++] = 0x02; at[ao++] = 0x01;
            at[ao++] = 0x01; at[ao++] = 0x02; at[ao++] = 32;
            memcpy(at + ao, HALF_N, 32); ao += 32;
            at[1] = (unsigned char)(ao - 2);
            CHECK(pc_sig_is_standard(at, ao) == PC_OK,
                  "sig: S exactly at n/2 is still low");

            memcpy(plus, HALF_N, 32); plus[31]++;
            ov[oo++] = 0x30; ov[oo++] = 0; ov[oo++] = 0x02; ov[oo++] = 0x01;
            ov[oo++] = 0x01; ov[oo++] = 0x02; ov[oo++] = 32;
            memcpy(ov + oo, plus, 32); oo += 32;
            ov[1] = (unsigned char)(oo - 2);
            CHECK(pc_sig_is_standard(ov, oo) == PC_ERR_PSBT,
                  "sig: and one koinu above it is not");
        }

        /* A 33-byte S is only legal as a zero pad. Positive and
           non-redundant still admits a leading 0x01..0x7f, which is a number
           above 2^256 and not a scalar at all; dropping that byte as though it
           were a pad compares the low 32 and calls it low. */
        {
            unsigned char w[80];
            size_t o = 0;
            w[o++] = 0x30; w[o++] = 0; w[o++] = 0x02; w[o++] = 0x01; w[o++] = 0x01;
            w[o++] = 0x02; w[o++] = 33; w[o++] = 0x01;      /* not a pad */
            for (int i = 0; i < 32; i++) w[o++] = 0x11;     /* a small low 32 */
            w[1] = (unsigned char)(o - 2);
            CHECK(pc_sig_is_standard(w, o) == PC_ERR_PSBT,
                  "sig: a 33-byte S with a nonzero lead is refused");

            /* And no 33-byte S is ever accepted, which is worth stating
               because it is not obvious. A 0x00 lead is only non-redundant
               when the next byte has its top bit set, and any 32-byte value
               starting at 0x80 or above exceeds half-n, which starts 0x7f. So
               the two rules meet: padded is redundant, or unpadded is high. */
            w[7] = 0x00; w[8] = 0x11;
            CHECK(pc_sig_is_standard(w, o) == PC_ERR_PSBT,
                  "sig: a 0x00 lead before a small byte is redundant");
            w[8] = 0x80;
            CHECK(pc_sig_is_standard(w, o) == PC_ERR_PSBT,
                  "sig: and before a large one it is high-S");
        }

        /* R gets the same bound, for the plainer reason: this answers whether
           a node would relay the signature, and one with a 40-byte R is not
           something a node will take. It had no bound while S did. */
        {
            unsigned char w[96];
            size_t o = 0;
            w[o++] = 0x30; w[o++] = 0; w[o++] = 0x02; w[o++] = 40;
            for (int i = 0; i < 40; i++) w[o++] = 0x11;
            w[o++] = 0x02; w[o++] = 0x01; w[o++] = 0x01;
            w[1] = (unsigned char)(o - 2);
            CHECK(pc_sig_is_standard(w, o) == PC_ERR_PSBT,
                  "sig: a 40-byte R is refused");

            o = 0;
            w[o++] = 0x30; w[o++] = 0; w[o++] = 0x02; w[o++] = 33; w[o++] = 0x01;
            for (int i = 0; i < 32; i++) w[o++] = 0x11;
            w[o++] = 0x02; w[o++] = 0x01; w[o++] = 0x01;
            w[1] = (unsigned char)(o - 2);
            CHECK(pc_sig_is_standard(w, o) == PC_ERR_PSBT,
                  "sig: and a 33-byte R with a nonzero lead");
        }

        /* malformed encodings, each one thing wrong */
        unsigned char b[80];
        memcpy(b, der, dlen); b[0] = 0x31;
        CHECK(pc_sig_is_standard(b, dlen) == PC_ERR_PSBT, "sig: bad sequence tag");
        memcpy(b, der, dlen); b[1] = (unsigned char)(dlen - 3);
        CHECK(pc_sig_is_standard(b, dlen) == PC_ERR_PSBT, "sig: length disagrees");
        memcpy(b, der, dlen); b[2] = 0x03;
        CHECK(pc_sig_is_standard(b, dlen) == PC_ERR_PSBT, "sig: bad integer tag");
        memcpy(b, der, dlen); b[3] = 0;
        CHECK(pc_sig_is_standard(b, dlen) == PC_ERR_PSBT, "sig: zero-length R");
        CHECK(pc_sig_is_standard(der, 7) == PC_ERR_PSBT, "sig: too short");
    }

    /* A payout address has to be P2PKH on this network. A P2SH or wrong-network
       address decodes to 21 bytes just as well, and wrapping a script hash in a
       P2PKH output makes something nothing can spend. pc_refund_create has
       always checked this; pc_payment_create did not, and its Bob address comes
       off the socket. */
    {
        char w[PRIVKEYWIFLEN], a[P2PKHLEN], w2[PRIVKEYWIFLEN], a2[P2PKHLEN];
        CHECK(generatePrivPubKeypair(w, a, false), "addr: a key for the check");
        CHECK(generatePrivPubKeypair(w2, a2, false), "addr: and a second");
        char apub2[PUBKEYHEXLEN], bpub2[PUBKEYHEXLEN];
        size_t nn = sizeof(apub2);
        getPubkeyFromPrivkey(w, false, apub2, &nn);
        nn = sizeof(bpub2);
        getPubkeyFromPrivkey(w2, false, bpub2, &nn);

        pc_channel c2;
        CHECK_OK(pc_channel_init(&c2, apub2, bpub2, 300000, PC_CHAIN_MAIN),
                 "addr: channel for the check");

        /* the same 20 bytes under the P2SH version instead of P2PKH */
        unsigned char dec[64];
        size_t dl = 0;
        CHECK(kw_base58check_decode(a2, dec, sizeof(dec), &dl) && dl == 21,
              "addr: the honest address decodes");
        unsigned char s2[21];
        memcpy(s2, dec, 21);
        s2[0] = KW_DOGE_MAINNET.p2sh;
        char p2sh_addr[64];
        CHECK(kw_base58check_encode(s2, 21, p2sh_addr, sizeof(p2sh_addr)) > 0,
              "addr: a p2sh spelling of the same hash");

        CHECK(pc_channel_set_funding(&c2,
                "b4455e7b7b7acb51fb6feba7a2702c42a5100f61f61abafa31851ed6ae076074",
                0, 10000000000ULL) == PC_OK, "addr: funding for the check");

        char *psbt = NULL;
        CHECK(pc_payment_create(&c2, "00", w, a, p2sh_addr,
                                2000000000ULL, 100000000ULL, &psbt) == PC_ERR_ARG,
              "addr: a p2sh payout address is refused");
        free(psbt); psbt = NULL;
        CHECK(pc_payment_create(&c2, "00", w, p2sh_addr, a2,
                                2000000000ULL, 100000000ULL, &psbt) == PC_ERR_ARG,
              "addr: and so is a p2sh change address");
        free(psbt);
    }

    /* pc_split_argv builds the argv for --confirm-cmd and friends. It is not a
       shell, but it has to honour quoting, because a backend needs its own
       arguments and so cannot be a bare path, and without quoting a path with
       a space in it could not be given at all. */
    {
        char b[256];
        char *av[8];

        strcpy(b, "kw outpoint --node host:22556");
        CHECK(pc_split_argv(b, av, 8) == 4 && !strcmp(av[0], "kw")
              && !strcmp(av[3], "host:22556"), "argv: a plain command splits");

        strcpy(b, "'/opt/my tools/kw' outpoint");
        CHECK(pc_split_argv(b, av, 8) == 2
              && !strcmp(av[0], "/opt/my tools/kw")
              && !strcmp(av[1], "outpoint"), "argv: single quotes hold a space");

        strcpy(b, "\"/opt/my tools/kw\" outpoint");
        CHECK(pc_split_argv(b, av, 8) == 2
              && !strcmp(av[0], "/opt/my tools/kw"), "argv: double quotes too");

        strcpy(b, "/opt/my\\ tools/kw outpoint");
        CHECK(pc_split_argv(b, av, 8) == 2
              && !strcmp(av[0], "/opt/my tools/kw"), "argv: a backslash escapes");

        /* the quote is a delimiter, not part of the word */
        strcpy(b, "a'b c'd e");
        CHECK(pc_split_argv(b, av, 8) == 2 && !strcmp(av[0], "ab cd")
              && !strcmp(av[1], "e"), "argv: quotes join within a word");

        strcpy(b, "   spaced   out   ");
        CHECK(pc_split_argv(b, av, 8) == 2 && !strcmp(av[0], "spaced")
              && !strcmp(av[1], "out"), "argv: surrounding space is skipped");

        strcpy(b, "");
        CHECK(pc_split_argv(b, av, 8) == 0, "argv: an empty command is no tokens");

        strcpy(b, "kw 'unterminated");
        CHECK(pc_split_argv(b, av, 8) == -1, "argv: an open quote is refused");

        strcpy(b, "kw \"unterminated");
        CHECK(pc_split_argv(b, av, 8) == -1, "argv: an open double quote too");

        strcpy(b, "kw trailing\\");
        CHECK(pc_split_argv(b, av, 8) == -1, "argv: a trailing backslash is refused");

        /* the bound is what stops argv overrunning the caller's array */
        strcpy(b, "a b c d e");
        CHECK(pc_split_argv(b, av, 4) == -1, "argv: more tokens than max is refused");
        strcpy(b, "a b c d");
        CHECK(pc_split_argv(b, av, 4) == 4, "argv: exactly max is allowed");
    }

    /* The minimal-push rule in pc_refund_walk(). The canonical script is 116
       bytes and always pushes via OP_PUSHDATA1, and pc_refund_create() now
       refuses any script that is not this channel's, so nothing reaching that
       function can take the direct-push branch. It is checked here against the
       walk itself, which is the level fuzz_refund drives.

       The script comparison runs before the signature does, so these separate
       the two without needing a valid signature: a wrongly encoded push is
       PC_ERR_SCRIPT, a correctly encoded one gets past it and dies on the key. */
    {
        unsigned char redeem[8];
        memset(redeem, 0x51, sizeof(redeem));       /* 8 bytes, under 76 */
        unsigned char apub[33], hash[32];
        memset(apub, 0x02, sizeof(apub));
        memset(hash, 0x11, sizeof(hash));

        /* version, one input, 36 byte prevout, then the scriptSig */
        unsigned char tx[128];
        size_t n = 0;
        memset(tx, 0, sizeof(tx));
        tx[n++] = 0x01; n += 3;                      /* version */
        tx[n++] = 0x01;                              /* one input */
        n += 36;                                     /* prevout */
        size_t sslen_at = n++;                       /* scriptSig length */
        size_t ss_at = n;
        /* A 9-byte push: the shortest well-formed low-S DER signature there is,
           30 06 02 01 01 02 01 01, plus the SIGHASH_ALL byte. It has to be
           encoding-valid or pc_sig_is_standard refuses it and this stops
           testing the script check, which is the only thing it is for. */
        tx[n++] = 0x09;
        {
            static const unsigned char sig9[9] = {
                0x30,0x06,0x02,0x01,0x01,0x02,0x01,0x01,0x01
            };
            memcpy(tx + n, sig9, sizeof(sig9)); n += sizeof(sig9);
        }
        tx[n++] = 0x51;                              /* OP_1 */
        size_t push_at = n;
        tx[n++] = 0x08;                              /* minimal push of 8 bytes */
        memcpy(tx + n, redeem, sizeof(redeem)); n += sizeof(redeem);
        size_t sn = n - ss_at;
        tx[sslen_at] = (unsigned char)sn;

        pc_result minimal = pc_refund_walk(tx, n, sn, redeem, sizeof(redeem),
                                           apub, hash);
        CHECK(minimal == PC_ERR_KEY,
              "walk: a minimal push gets past the script check, %s",
              pc_strerror(minimal));

        /* the same length pushed the long way, which MINIMALDATA refuses */
        unsigned char tx2[128];
        memcpy(tx2, tx, sizeof(tx2));
        size_t n2 = push_at;
        tx2[n2++] = 0x4c;                            /* OP_PUSHDATA1 */
        tx2[n2++] = 0x08;
        memcpy(tx2 + n2, redeem, sizeof(redeem)); n2 += sizeof(redeem);
        size_t sn2 = n2 - ss_at;
        tx2[sslen_at] = (unsigned char)sn2;

        pc_result nonmin = pc_refund_walk(tx2, n2, sn2, redeem, sizeof(redeem),
                                          apub, hash);
        CHECK(nonmin == PC_ERR_SCRIPT,
              "walk: OP_PUSHDATA1 for a short script is refused, %s",
              pc_strerror(nonmin));
    }

    /* The state layer's refusals. Every one of these was written from reasoning
       and none had ever been executed: the only path with coverage was the lock,
       and that coverage was arranged so it passed either way. */
    {
        char dir[] = "/tmp/pc-state-XXXXXX";
        CHECK(mkdtemp(dir) != NULL, "state: a directory to work in");

        char kw[PRIVKEYWIFLEN], ka[P2PKHLEN], kw2[PRIVKEYWIFLEN], ka2[P2PKHLEN];
        char pa[PUBKEYHEXLEN], pb[PUBKEYHEXLEN];
        size_t pn = sizeof(pa);
        CHECK(generatePrivPubKeypair(kw, ka, false), "state: key a");
        CHECK(generatePrivPubKeypair(kw2, ka2, false), "state: key b");
        CHECK(getPubkeyFromPrivkey(kw, false, pa, &pn), "state: pubkey a");
        pn = sizeof(pb);
        CHECK(getPubkeyFromPrivkey(kw2, false, pb, &pn), "state: pubkey b");

        const char *TXID =
            "b4455e7b7b7acb51fb6feba7a2702c42a5100f61f61abafa31851ed6ae076074";
        pc_channel c;
        CHECK_OK(pc_channel_init(&c, pa, pb, 300000, PC_CHAIN_MAIN), "state: channel");
        CHECK_OK(pc_channel_set_funding(&c, TXID, 0, 10000000000ULL), "state: funding");

        pc_state st;
        pc_state_disable(&st);
        CHECK_OK(pc_state_open(&st, dir, &c), "state: a fresh outpoint opens");
        CHECK(c.paid_to_bob_koinu == 0, "state: and starts at nothing paid");

        c.paid_to_bob_koinu = 500000000ULL;
        CHECK_OK(pc_state_save(&st, &c, "deadbeef"), "state: a payment records");

        /* The regression. flock follows an inode, and a save renames a new one
           over the data path, so locking that file left the holder guarding an
           unlinked inode from the first payment onward. A second opener is
           still refused after a save only because the lock is its own file. */
        {
            pc_channel other = c;
            pc_state st2;
            pc_state_disable(&st2);
            pc_result r2 = pc_state_open(&st2, dir, &other);
            CHECK(r2 == PC_ERR_STATE,
                  "state: still locked against a second session after a save, %s",
                  pc_strerror(r2));
            pc_state_close(&st2);
        }

        pc_state_close(&st);

        /* it reloads what it wrote */
        pc_channel back = c;
        back.paid_to_bob_koinu = 0;
        CHECK_OK(pc_state_open(&st, dir, &back), "state: reopens after release");
        CHECK(back.paid_to_bob_koinu == 500000000ULL,
              "state: and the ratchet came back");
        pc_state_close(&st);

        /* one outpoint under a second set of channel parameters is not a
           reconnection, whatever the ratchet says */
        {
            pc_channel wrong;
            CHECK_OK(pc_channel_init(&wrong, pa, pb, 300001, PC_CHAIN_MAIN),
                     "state: a channel with a different locktime");
            CHECK_OK(pc_channel_set_funding(&wrong, TXID, 0, 10000000000ULL),
                     "state: on the same outpoint");
            pc_state stw;
            pc_state_disable(&stw);
            pc_result rw = pc_state_open(&stw, dir, &wrong);
            CHECK(rw == PC_ERR_SCRIPT,
                  "state: a different channel on one outpoint is refused, %s",
                  pc_strerror(rw));
            pc_state_close(&stw);
        }

        /* a retired outpoint does not reopen */
        CHECK_OK(pc_state_open(&st, dir, &back), "state: reopen to retire");
        CHECK_OK(pc_state_retire(&st, &back, "deadbeef"), "state: retires");
        pc_state_close(&st);
        {
            pc_channel again = c;
            pc_result rc2 = pc_state_open(&st, dir, &again);
            CHECK(rc2 == PC_ERR_CLOSED,
                  "state: a closed outpoint stays closed, %s", pc_strerror(rc2));
            pc_state_close(&st);
        }

        /* a file that is not one of ours is refused rather than treated as a
           channel nobody has paid yet, since that reading starts at zero */
        {
            char path[600];
            snprintf(path, sizeof(path), "%s/%s-0.channel", dir, TXID);
            FILE *f = fopen(path, "w");
            CHECK(f != NULL, "state: rewrite the file");
            if (f) { fputs("magic something-else\npaid 1\n", f); fclose(f); }
            pc_channel again = c;
            pc_result rc3 = pc_state_open(&st, dir, &again);
            CHECK(rc3 == PC_ERR_ARG, "state: a foreign file is refused, %s",
                  pc_strerror(rc3));
            pc_state_close(&st);
            unlink(path);
        }

        /* snprintf truncation of the derived names. The guard was < 0, which
           truncation never returns, so at the top of path's range .tmp and
           .lock collapse onto path itself: unlink drops the ratchet and flock
           guards an unlinked inode. Build a directory that puts path at 511, so
           the outpoint path fits but the derived names do not, and check the
           refusal. Needs ~436 chars, so nobody reaches it by accident. */
        {
            char deep[600];
            size_t dl = (size_t)snprintf(deep, sizeof(deep), "%s", dir);
            while (dl < 436) {
                size_t comp = 436 - dl - 1;      /* reserve the separator */
                if (comp > 200) comp = 200;      /* under NAME_MAX */
                deep[dl++] = '/';
                memset(deep + dl, 'a', comp);
                dl += comp;
                deep[dl] = '\0';
                if (mkdir(deep, 0700) != 0) break;
            }
            pc_channel dc;
            CHECK_OK(pc_channel_init(&dc, pa, pb, 300000, PC_CHAIN_MAIN),
                     "state: deep-dir channel");
            CHECK_OK(pc_channel_set_funding(&dc, TXID, 0, 10000000000ULL),
                     "state: deep-dir funding");
            pc_state ds;
            pc_state_disable(&ds);
            CHECK(pc_state_open(&ds, deep, &dc) == PC_ERR_ARG,
                  "state: a dir that overflows the derived names is refused");
        }
    }

    CHECK(generatePrivPubKeypair(alice_wif, alice_addr, false), "alice keygen");
    CHECK(generatePrivPubKeypair(bob_wif,   bob_addr,   false), "bob keygen");

    char alice_pub[PUBKEYHEXLEN], bob_pub[PUBKEYHEXLEN];
    size_t na = sizeof(alice_pub), nb = sizeof(bob_pub);
    CHECK(getPubkeyFromPrivkey(alice_wif, false, alice_pub, &na), "alice pubkey");
    CHECK(getPubkeyFromPrivkey(bob_wif,   false, bob_pub,   &nb), "bob pubkey");

    /* ── the channel ─────────────────────────────────────────── */
    pc_channel ch;
    CHECK_OK(pc_channel_init(&ch, alice_pub, bob_pub, 300000, 0), "channel_init");
    printf("  redeem script : %.48s...\n", ch.redeem_script_hex);
    printf("  P2SH address  : %s\n", ch.p2sh_address);
    CHECK(ch.p2sh_address[0] == 'A' || ch.p2sh_address[0] == '9',
          "mainnet P2SH prefix, got %c", ch.p2sh_address[0]);

    /* the script must round-trip to the same address independently */
    char again[P2SHLEN];
    {
        unsigned char rb[520];
        size_t rl = strlen(ch.redeem_script_hex) / 2;
        CHECK(rl <= sizeof(rb) && pc_hex_to_bin(ch.redeem_script_hex, rb, rl) &&
              kw_address_p2sh(rb, rl, KW_DOGE_MAINNET.p2sh, again, sizeof(again)),
              "address from script");
    }
    CHECK(strcmp(again, ch.p2sh_address) == 0, "address is deterministic");

    /* a different locktime must give a different channel */
    pc_channel other;
    CHECK_OK(pc_channel_init(&other, alice_pub, bob_pub, 300001, 0), "other init");
    CHECK(strcmp(other.p2sh_address, ch.p2sh_address) != 0,
          "locktime is committed to by the address");

    /* rejections */
    CHECK(pc_channel_init(&ch, alice_pub, bob_pub, 0, 0) == PC_ERR_ARG, "zero locktime");
    CHECK(pc_channel_init(&ch, "deadbeef", bob_pub, 300000, 0) == PC_ERR_ARG, "short pubkey");
    CHECK(pc_channel_init(&ch, alice_pub, bob_pub, 500000001u, 0) == PC_ERR_ARG,
          "timestamp locktimes are refused");
    CHECK_OK(pc_channel_init(&ch, alice_pub, bob_pub, 300000, 0), "re-init");

    /* ── fund it ─────────────────────────────────────────────── */
    char funding_txid[65] = {0};
    char *funding_hex = make_funding_tx(ch.p2sh_address, alice_addr,
                                        "100.0", "150.0", funding_txid);
    CHECK(funding_hex != NULL, "funding tx built");
    if (!funding_hex) goto done;
    printf("  funding txid  : %s\n", funding_txid);

    CHECK(pc_payment_create(&ch, funding_hex, alice_wif, alice_addr, bob_addr,
                            100000000, 100000000, NULL) == PC_ERR_ARG,
          "null out is refused");
    CHECK_OK(pc_channel_set_funding(&ch, funding_txid, 0, 10000000000ULL),
             "set_funding");

    /* ── first payment: 10 DOGE to Bob ───────────────────────── */
    char *psbt1 = NULL;
    CHECK_OK(pc_payment_create(&ch, funding_hex, alice_wif, alice_addr, bob_addr,
                               1000000000ULL, 100000000ULL, &psbt1),
             "payment 1 create");
    CHECK(psbt1 != NULL, "payment 1 produced a psbt");
    if (psbt1) printf("  payment 1     : %.40s...\n", psbt1);

    if (psbt1) {
        CHECK_OK(pc_payment_accept(&ch, psbt1, 1000000000ULL), "payment 1 accept");
        CHECK(ch.paid_to_bob_koinu == 1000000000ULL, "balance advanced");

        /* a replay of the same amount must be refused */
        CHECK(pc_payment_accept(&ch, psbt1, 1000000000ULL) == PC_ERR_AMOUNT,
              "replay refused");
        /* and so must a smaller one */
        CHECK(pc_payment_accept(&ch, psbt1, 500000000ULL) == PC_ERR_AMOUNT,
              "backwards payment refused");
    }

    /* ── second payment: 20 DOGE, and close on it ────────────── */
    char *psbt2 = NULL;
    CHECK_OK(pc_payment_create(&ch, funding_hex, alice_wif, alice_addr, bob_addr,
                               2000000000ULL, 100000000ULL, &psbt2),
             "payment 2 create");
    if (psbt2) {
        CHECK_OK(pc_payment_accept(&ch, psbt2, 2000000000ULL), "payment 2 accept");
        CHECK(ch.paid_to_bob_koinu == 2000000000ULL, "balance advanced again");

        char *raw = NULL;
        CHECK_OK(pc_payment_countersign(&ch, psbt2, bob_wif, &raw), "countersign");
        CHECK(raw != NULL, "countersign produced a transaction");
        if (raw) {
            size_t rl = strlen(raw);
            printf("  closing tx    : %.40s... (%zu hex chars)\n", raw, rl);
            CHECK(rl > 0 && rl % 2 == 0, "closing tx is whole bytes");
            /* the redeem script must appear in the scriptSig we assembled */
            CHECK(strstr(raw, ch.redeem_script_hex) != NULL,
                  "redeem script is present in the final scriptSig");

            /* what Bob checks before he calls it money */
            CHECK_OK(pc_tx_verify_payment(&ch, raw, 2000000000ULL),
                     "closing tx pays what was claimed");
            CHECK(pc_tx_verify_payment(&ch, raw, 2000000001ULL) == PC_ERR_AMOUNT,
                  "claiming one koinu more is refused");
            {   /* the same transaction read as a channel with a different payee */
                char carol_wif[PRIVKEYWIFLEN], carol_addr[P2PKHLEN];
                char carol_pub[PUBKEYHEXLEN];
                size_t cn = sizeof(carol_pub);
                generatePrivPubKeypair(carol_wif, carol_addr, false);
                getPubkeyFromPrivkey(carol_wif, false, carol_pub, &cn);
                pc_channel other_payee = ch;
                snprintf(other_payee.bob_pubkey_hex,
                         sizeof(other_payee.bob_pubkey_hex), "%s", carol_pub);
                CHECK(pc_tx_verify_payment(&other_payee, raw, 1) == PC_ERR_AMOUNT,
                      "a payment to another key counts for nothing");
            }
            {   /* the same transaction against a different funding outpoint */
                pc_channel wrong = ch;
                wrong.funding_vout = 7;
                CHECK(pc_tx_verify_payment(&wrong, raw, 1) != PC_OK,
                      "wrong outpoint is refused");
                wrong = ch;
                memset(wrong.funding_txid, '0', 64);
                CHECK(pc_tx_verify_payment(&wrong, raw, 1) != PC_OK,
                      "wrong funding txid is refused");
            }
            CHECK(pc_tx_verify_payment(&ch, "00", 1) != PC_OK,
                  "garbage is refused");
            {   /* trailing bytes must not be ignored */
                size_t n = strlen(raw);
                char *extra = malloc(n + 3);
                memcpy(extra, raw, n);
                memcpy(extra + n, "00", 3);
                CHECK(pc_tx_verify_payment(&ch, extra, 1) != PC_OK,
                      "trailing bytes are refused");
                free(extra);
            }

            /* Being addressed correctly is not the same as being spendable.
               Everything above checks who is paid and how much; these check
               that what Bob holds would survive a node. */
            {
                /* The layout being dissected, asserted first so a change here
                   fails loudly rather than skipping the checks below. Offsets
                   are in hex characters from the start of the transaction:

                       0   version          4 bytes
                       8   input count      1
                       10  prevout txid     32
                       74  prevout vout     4
                       82  scriptSig len    varint, 0xfd + 2 for our length
                       88  OP_0             the CHECKMULTISIG dummy
                       90  push length      1
                       92  alice's sig      DER, starts 0x30

                   a serialization change shifts all of them together, so read
                   the first failure here rather than the five that follow. */
                CHECK(rl > 200, "transaction long enough to dissect");
                CHECK(memcmp(raw + 82, "fd", 2) == 0, "scriptSig has a 2-byte varint");
                CHECK(memcmp(raw + 88, "00", 2) == 0, "scriptSig opens with OP_0");
                CHECK(memcmp(raw + 92, "30", 2) == 0, "alice's signature is DER");

                char lo[3] = { raw[84], raw[85], 0 };
                char hi[3] = { raw[86], raw[87], 0 };
                size_t sslen = (size_t)strtoul(hi, NULL, 16) * 256 +
                               (size_t)strtoul(lo, NULL, 16);
                size_t seq_off = 88 + sslen * 2;
                CHECK(memcmp(raw + seq_off, "ffffffff", 8) == 0,
                      "the input is final as built");

                /* any DER-shaped blob keyed to alice would otherwise pass */
                char *bad = strdup(raw);
                bad[101] = (bad[101] == 'a') ? 'b' : 'a';
                CHECK(pc_tx_verify_payment(&ch, bad, 2000000000ULL) != PC_OK,
                      "a corrupted alice signature is refused");
                free(bad);

                /* nothing in the ELSE branch executes CLTV, so the script does
                   not constrain either field and Bob has to */
                char *lt = strdup(raw);
                memcpy(lt + rl - 8, "40420f00", 8);
                CHECK(pc_tx_verify_payment(&ch, lt, 2000000000ULL) == PC_ERR_FINAL,
                      "a future locktime is refused");
                free(lt);

                char *sq = strdup(raw);
                memcpy(sq + seq_off, "feffffff", 8);
                CHECK(pc_tx_verify_payment(&ch, sq, 2000000000ULL) == PC_ERR_FINAL,
                      "a non-final sequence is refused");
                free(sq);
            }
            {   /* An honestly signed payment whose output values wrap the
                   64-bit accumulator. Nothing bounds a single output before it
                   is added, and the capacity check happens after the loop, so
                   total comes back down to something that passes while bob's
                   output claims more than the money supply. Every check runs.
                   None of them constrains it. */
                uint64_t fee_needed = pc_min_fee(400, 0);
                char *ovf = build_adversary(&ch, alice_wif, bob_wif,
                                            bob_addr, alice_addr,
                                            0xFFFFFFFFFFFFFFFFULL,
                                            ch.capacity_koinu + 1 - fee_needed);
                CHECK(ovf != NULL, "adversarial payment built");
                if (ovf) {
                    CHECK(pc_tx_verify_payment(&ch, ovf, 1000000000ULL)
                              == PC_ERR_CAPACITY,
                          "an output that wraps the total is refused");
                    free(ovf);
                }
                /* and the honest shape of the same builder still passes, so the
                   check above is about the values and not about the builder */
                char *fine = build_adversary(&ch, alice_wif, bob_wif,
                                             bob_addr, alice_addr,
                                             2000000000ULL,
                                             ch.capacity_koinu - 2000000000ULL
                                                 - 100000000ULL);
                CHECK(fine != NULL, "honest payment built the same way");
                if (fine) {
                    CHECK_OK(pc_tx_verify_payment(&ch, fine, 2000000000ULL),
                             "the same builder's honest payment is accepted");
                    free(fine);
                }
            }
            {   /* what is left over is the fee, and a miner has a floor that
                   is ten times the one a relay has. computed here from the
                   constants rather than from pc_min_fee(), so the test does not
                   check the code against itself. */
                const uint64_t OUTPUTS = 9900000000ULL;
                uint64_t bytes = (uint64_t)(rl / 2);
                uint64_t relay_floor = 100000ULL  * bytes / 1000;
                uint64_t block_floor = 1000000ULL * bytes / 1000;

                pc_channel zero = ch;
                zero.capacity_koinu = OUTPUTS;         /* what the outputs spend */
                CHECK(pc_tx_verify_payment(&zero, raw, 2000000000ULL) == PC_ERR_FEE,
                      "a zero-fee payment is refused");

                /* the one that matters: a fee that relays and never gets mined */
                pc_channel relayonly = ch;
                relayonly.capacity_koinu = OUTPUTS + relay_floor;
                CHECK(pc_tx_verify_payment(&relayonly, raw, 2000000000ULL) == PC_ERR_FEE,
                      "the relay floor alone is refused");

                pc_channel under = ch;
                under.capacity_koinu = OUTPUTS + block_floor - 1;
                CHECK(pc_tx_verify_payment(&under, raw, 2000000000ULL) == PC_ERR_FEE,
                      "one koinu under the block floor is refused");

                pc_channel atfloor = ch;
                atfloor.capacity_koinu = OUTPUTS + block_floor;
                CHECK_OK(pc_tx_verify_payment(&atfloor, raw, 2000000000ULL),
                         "the block floor exactly is accepted");
            }
            {   /* one dusty output makes the whole transaction non-standard, so
                   the newest state would be worthless and bob would have to
                   fall back to an older one. patch the change output's value,
                   which the amount checks read before any signature check. */
                char *dusty = strdup(raw);
                char lo[3] = { raw[84], raw[85], 0 };
                char hi[3] = { raw[86], raw[87], 0 };
                size_t sslen = (size_t)strtoul(hi, NULL, 16) * 256 +
                               (size_t)strtoul(lo, NULL, 16);
                size_t nout_off = 88 + sslen * 2 + 8;      /* past the sequence */
                CHECK(memcmp(dusty + nout_off, "02", 2) == 0, "two outputs as built");
                /* value(8) script(1+25) then the second value */
                size_t val1 = nout_off + 2 + 16 + 2 + 50;
                memcpy(dusty + val1, "e803000000000000", 16);   /* 1000 koinu */
                CHECK(pc_tx_verify_payment(&ch, dusty, 2000000000ULL) == PC_ERR_DUST,
                      "an output under the hard dust limit is refused");
                free(dusty);
            }
            free(raw);
        }

        /* Bob alone cannot countersign a payment Alice never signed */
        char *nope = NULL;
        pc_channel empty;
        pc_channel_init(&empty, alice_pub, bob_pub, 300000, 0);
        CHECK(pc_payment_countersign(&empty, "not hex", bob_wif, &nope) != PC_OK,
              "garbage psbt refused");
        free(psbt2);
    }
    if (psbt1) free(psbt1);

    /* ── the opening handshake ───────────────────────────────── */
    {
        /* Bob learns the channel from the script alone */
        char pa[PUBKEYHEXLEN], pb[PUBKEYHEXLEN];
        uint32_t lt = 0;
        CHECK_OK(pc_redeem_parse(ch.redeem_script_hex, pa, pb, &lt), "redeem parses");
        CHECK(strcmp(pa, alice_pub) == 0, "alice's key recovered");
        CHECK(strcmp(pb, bob_pub) == 0, "bob's key recovered");
        CHECK(lt == 300000, "locktime recovered, got %u", lt);

        CHECK(pc_redeem_parse("deadbeef", pa, pb, &lt) == PC_ERR_SCRIPT, "garbage refused");
        {   /* a trailing byte must not be ignored */
            char longer[PC_MAX_SCRIPT_HEX + 2];   /* room for the byte appended */
            snprintf(longer, sizeof(longer), "%s00", ch.redeem_script_hex);
            CHECK(pc_redeem_parse(longer, pa, pb, &lt) == PC_ERR_SCRIPT,
                  "trailing byte refused");
        }

        /* the funding output is derived, not asserted */
        char ftxid[65] = {0};
        int fvout = -1;
        uint64_t fval = 0;
        CHECK_OK(pc_tx_find_channel_output(&ch, funding_hex, ftxid, &fvout, &fval),
                 "channel output found");
        CHECK(strcmp(ftxid, funding_txid) == 0, "txid matches");
        CHECK(fvout == 0, "vout found, got %d", fvout);
        CHECK(fval == 10000000000ULL, "capacity read, got %" PRIu64, fval);

        /* a transaction that pays a different channel is not ours */
        CHECK(pc_tx_find_channel_output(&other, funding_hex, ftxid, &fvout, &fval)
                  == PC_ERR_AMOUNT, "another channel gets nothing");

        /* Trailing bytes. The walker stopped after the outputs and never
           required the parse to consume the transaction, so this used to be
           accepted and recorded under the txid of the padded serialization
           rather than of the transaction. The payment reader has always
           required it. */
        {
            size_t fl = strlen(funding_hex);
            char *padded = (char *)malloc(fl + 5);
            memcpy(padded, funding_hex, fl);
            memcpy(padded + fl, "dead", 4);
            padded[fl + 4] = '\0';
            CHECK(pc_tx_find_channel_output(&ch, padded, ftxid, &fvout, &fval)
                      != PC_OK, "a funding tx with bytes appended is refused");
            free(padded);
        }

        /* the opening psbt, and bob accepting it */
        char *open_psbt = NULL;
        CHECK_OK(pc_channel_open_create(&ch, funding_hex, &open_psbt), "open built");
        CHECK(open_psbt != NULL, "open psbt produced");
        if (open_psbt) {
            pc_channel bobs;
            CHECK_OK(pc_channel_init(&bobs, alice_pub, bob_pub, 300000, 0), "bob's view");
            uint64_t cap = 0;
            CHECK_OK(pc_channel_open_accept(&bobs, open_psbt, funding_hex,
                                            1000, 100, &cap), "bob accepts");
            CHECK(cap == 10000000000ULL, "bob read the capacity");
            CHECK(strcmp(bobs.funding_txid, funding_txid) == 0, "bob found the funding");

            /* a locktime that does not outlast the work is refused */
            pc_channel tight;
            CHECK_OK(pc_channel_init(&tight, alice_pub, bob_pub, 300000, 0), "tight init");
            CHECK(pc_channel_open_accept(&tight, open_psbt, funding_hex,
                                         299950, 100, &cap) == PC_ERR_STATE,
                  "locktime too near is refused");

            /* The opening psbt's input has to name the outpoint Bob derived
               from the funding transaction. Nothing downstream reads it, since
               every later check runs against ch->funding_txid, so a peer
               naming another outpoint here changed nothing. It is checked
               because a field that looks authoritative and is discarded is the
               one a later change starts trusting. */
            {
                unsigned char *pb = NULL;
                size_t pbl = 0;
                size_t hl = strlen(open_psbt);
                pb = (unsigned char *)malloc(hl / 2 + 1);
                CHECK(pb && pc_hex_to_bin(open_psbt, pb, hl / 2), "psbt decodes");
                pbl = hl / 2;
                /* flip a byte of the prevout inside the unsigned tx: it is the
                   32 bytes after the 4 byte version and the 1 byte input count */
                size_t at = 0, found = 0;
                for (size_t k = 0; k + 37 < pbl; k++) {
                    if (pb[k] == 0x01 && pb[k + 1] == 0x00 &&
                        pb[k + 2] == 0x00 && pb[k + 3] == 0x00 && pb[k + 4] == 0x01) {
                        at = k + 5; found = 1; break;      /* version 1, nin 1 */
                    }
                }
                if (found) {
                    pb[at] ^= 0xff;
                    char *bad = (char *)malloc(pbl * 2 + 1);
                    pc_bin_to_hex(pb, pbl, bad);
                    pc_channel other;
                    CHECK_OK(pc_channel_init(&other, alice_pub, bob_pub, 300000, 0),
                             "a fresh channel to accept into");
                    CHECK(pc_channel_open_accept(&other, bad, funding_hex,
                                                 1000, 100, NULL) != PC_OK,
                          "an opening psbt naming another outpoint is refused");
                    free(bad);
                }
                free(pb);
            }
            CHECK_OK(pc_channel_init(&tight, alice_pub, bob_pub, 300000, 0), "reinit");
            CHECK(pc_channel_open_accept(&tight, open_psbt, funding_hex,
                                         299899, 100, &cap) == PC_OK,
                  "one block of slack over the line is enough");

            /* an opening for someone else's channel is refused. carol is a
               real third key rather than alice's used twice, because a channel
               between one party is now refused at construction. */
            char cwif[PRIVKEYWIFLEN], caddr[P2PKHLEN], cpub[PUBKEYHEXLEN];
            size_t cn = sizeof(cpub);
            generatePrivPubKeypair(cwif, caddr, false);
            getPubkeyFromPrivkey(cwif, false, cpub, &cn);
            pc_channel wrongbob;
            CHECK_OK(pc_channel_init(&wrongbob, alice_pub, cpub, 300000, 0), "wrong bob");
            CHECK(pc_channel_open_accept(&wrongbob, open_psbt, funding_hex,
                                         1000, 100, &cap) != PC_OK,
                  "an opening naming someone else is refused");

            free(open_psbt);
        }
    }

    /* ── the refund branch, the only way alice gets her money back ── */
    {
        char *refund = NULL;
        CHECK_OK(pc_refund_create(&ch, alice_wif, alice_addr, 100000000ULL, &refund),
                 "refund built");
        if (refund) {
            unsigned char rb[520];
            size_t rl2 = strlen(ch.redeem_script_hex) / 2;
            if (rl2 > sizeof(rb)) rl2 = 0;
            else pc_hex_to_bin(ch.redeem_script_hex, rb, rl2);

            /* it spends the funding outpoint and pays alice */
            CHECK(strstr(refund, ch.redeem_script_hex) != NULL,
                  "refund carries the redeem script");

            size_t n2 = strlen(refund);
            /* nLockTime is the channel's, or CLTV has nothing to compare */
            char ltbuf[9];
            snprintf(ltbuf, sizeof(ltbuf), "%02x%02x%02x%02x",
                     ch.locktime & 0xff, (ch.locktime >> 8) & 0xff,
                     (ch.locktime >> 16) & 0xff, (ch.locktime >> 24) & 0xff);
            CHECK(memcmp(refund + n2 - 8, ltbuf, 8) == 0,
                  "refund locktime is the channel's");

            CHECK(pc_tx_verify_payment(&ch, refund, 1) != PC_OK,
                  "a refund is not a payment to bob");

            /* Parse the scriptSig rather than searching the hex: 0x51 turns up
               in a txid or inside a signature, so strstr() would pass on almost
               any transaction of this length.
                 version(8) inputs(2) txid(64) vout(8) = 82, then the scriptSig
               length, then <sig> OP_1 <redeem>. */
            unsigned char *rawb = NULL;
            size_t rawn = 0;
            CHECK(hex_bytes(refund, &rawb, &rawn), "refund decodes");
            if (rawb) {
                size_t o = 41;                       /* 4 + 1 + 32 + 4 bytes */
                size_t sslen = rawb[o++];
                CHECK(sslen < 0xfd, "refund scriptSig is short enough for one byte");
                size_t end = o + sslen;
                size_t siglen = rawb[o++];
                const unsigned char *sig = rawb + o;
                o += siglen;
                CHECK(siglen >= 9 && o < rawn, "refund carries one signature");
                CHECK(rawb[o] == 0x51, "the selector is OP_1, the IF branch");
                o++;
                size_t plen = rawb[o] == 0x4c ? (o += 2, rawb[o - 1]) : rawb[o++];
                CHECK(plen == rl2 && memcmp(rawb + o, rb, rl2) == 0,
                      "the pushed script is this channel's");
                CHECK(o + plen == end, "the scriptSig ends where it says");

                /* the signature actually verifies, which the digest alone does
                   not say */
                unsigned char h[32];
                CHECK_OK(pc_tx_sighash(refund, rb, rl2, h), "refund sighash");
                unsigned char apub[33];
                CHECK(pc_hex_to_bin(ch.alice_pubkey_hex, apub, 33), "alice's key decodes");
                CHECK(sig[siglen - 1] == 0x01, "hashtype is SIGHASH_ALL");
                CHECK(kw_ec_verify(apub, h, sig, siglen - 1),
                      "alice's refund signature verifies");
                unsigned char h2[32];
                memcpy(h2, h, sizeof(h2));
                h2[0] ^= 0xff;
                CHECK(!kw_ec_verify(apub, h2, sig, siglen - 1),
                      "and does not verify against a different digest");

                /* it pays alice's hash160, not merely someone's */
                uint8_t ad[64];
                size_t adn = 0;
                CHECK(kw_base58check_decode(alice_addr, ad, sizeof(ad), &adn) && adn == 21,
                      "alice's address decodes");
                CHECK(memcmp(rawb + rawn - 26, ad + 1, 20) == 0,
                      "the refund output pays alice's hash160");
                free(rawb);
            }
            free(refund);
        }
        CHECK(pc_refund_create(&ch, alice_wif, alice_addr, 0, &refund) == PC_ERR_AMOUNT,
              "a zero-fee refund is refused");
        CHECK(pc_refund_create(&ch, alice_wif, alice_addr,
                               ch.capacity_koinu, &refund) == PC_ERR_AMOUNT,
              "a refund spending the whole capacity on fee is refused");
        /* a P2SH address decodes to 25 bytes too; paying the refund to one
           would wrap a script hash in an unspendable P2PKH output */
        CHECK(pc_refund_create(&ch, alice_wif, ch.p2sh_address, 100000000ULL,
                               &refund) == PC_ERR_ARG,
              "a refund to a non-P2PKH address is refused");
    }

    free(funding_hex);   /* the opening checks above still read it */

    /* ── amounts ─────────────────────────────────────────────── */
    uint64_t k = 0;
    CHECK_OK(pc_doge_to_koinu("1.0", &k), "1.0 parses");
    CHECK(k == 100000000ULL, "1.0 is 1e8 koinu, got %" PRIu64, k);
    CHECK_OK(pc_doge_to_koinu("0.00000001", &k), "one koinu parses");
    CHECK(k == 1, "smallest unit");
    CHECK_OK(pc_doge_to_koinu("100", &k), "whole numbers parse");
    CHECK(k == 10000000000ULL, "100 DOGE");
    CHECK(pc_doge_to_koinu("1.000000001", &k) == PC_ERR_ARG, "finer than koinu refused");
    CHECK(pc_doge_to_koinu("", &k) == PC_ERR_ARG, "empty refused");
    CHECK(pc_doge_to_koinu("1.2.3", &k) == PC_ERR_ARG, "two points refused");
    CHECK(pc_doge_to_koinu("-1", &k) == PC_ERR_ARG, "negative refused");
    CHECK(pc_doge_to_koinu("99999999999999999999", &k) == PC_ERR_ARG, "overflow refused");
    {   /* round trip */
        char buf[32];
        pc_koinu_to_doge(123456789ULL, buf, sizeof(buf));
        uint64_t back = 0;
        CHECK_OK(pc_doge_to_koinu(buf, &back), "round trip parses");
        CHECK(back == 123456789ULL, "round trip is exact");
    }

    /* ── what Bob will accept out of a redeem script ─────────── */
    {
        /* pc_redeem_parse() checks the shape of the script, not what is inside
           its pushes, so the constructor is where a non-key has to stop. Bob
           reaches it with whatever Alice wrote. */
        const char *offcurve =
            "02ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        pc_channel bad;
        CHECK(pc_channel_init(&bad, offcurve, bob_pub, 300000, 0) == PC_ERR_KEY,
              "an off-curve alice key is refused");
        CHECK(pc_channel_init(&bad, alice_pub, offcurve, 300000, 0) == PC_ERR_KEY,
              "an off-curve bob key is refused");
        CHECK(pc_channel_init(&bad, alice_pub, alice_pub, 300000, 0) == PC_ERR_ARG,
              "a channel between one party is refused");
        CHECK_OK(pc_channel_init(&bad, alice_pub, bob_pub, 300000, 0),
                 "and two real distinct keys still build");

        /* The locktime push is not checked for minimal encoding, so a script
           can parse to a locktime it does not canonically encode. What refuses
           it is Bob rebuilding the script and comparing, which is load-bearing
           rather than belt-and-braces: pin that the rebuild differs. */
        char padded[PC_MAX_SCRIPT_HEX];
        snprintf(padded, sizeof(padded), "6304e0930400b17521%sac675221%s21%s52ae68",
                 alice_pub, alice_pub, bob_pub);
        char pa2[PUBKEYHEXLEN], pb2[PUBKEYHEXLEN];
        uint32_t lt2 = 0;
        CHECK_OK(pc_redeem_parse(padded, pa2, pb2, &lt2),
                 "a non-minimal locktime push still parses");
        CHECK(lt2 == 300000, "and yields the same locktime, got %u", lt2);
        pc_channel rebuilt;
        CHECK_OK(pc_channel_init(&rebuilt, pa2, pb2, lt2, 0), "rebuilds");
        CHECK(strcmp(padded, rebuilt.redeem_script_hex) != 0,
              "the rebuild differs, which is what refuses it at open");
    }

    /* ── envelope ────────────────────────────────────────────── */
    pc_envelope env, back;
    memset(&env, 0, sizeof(env));
    env.type = PC_MSG_PAYMENT;
    snprintf(env.ref, sizeof(env.ref), "%s", funding_txid);
    env.to_bob_koinu = 2000000000ULL;
    snprintf(env.psbt_hex, sizeof(env.psbt_hex), "70736274ff01");
    char wire[512];
    CHECK_OK(pc_envelope_encode(&env, wire, sizeof(wire)), "envelope encode");
    printf("  envelope      : %s\n", wire);
    CHECK_OK(pc_envelope_decode(wire, &back), "envelope decode");
    CHECK(back.type == PC_MSG_PAYMENT, "type round-trips");
    CHECK(strcmp(back.ref, env.ref) == 0, "ref round-trips");
    CHECK(back.to_bob_koinu == env.to_bob_koinu, "amount round-trips");
    CHECK(strcmp(back.psbt_hex, env.psbt_hex) == 0, "psbt round-trips");

    CHECK(pc_envelope_decode("{\"type\":\"nope\",\"psbt\":\"00\"}", &back) != PC_OK,
          "unknown type refused");
    CHECK(pc_envelope_decode("{\"type\":\"payment\",\"psbt\":\"zz\"}", &back) != PC_OK,
          "non-hex psbt refused");
    CHECK(pc_envelope_decode("{\"type\":\"payment\"}", &back) != PC_OK,
          "missing psbt refused");
    CHECK(pc_envelope_decode("{\"type\":\"payment\",\"ref\":\"abc\",\"psbt\":\"00\"}",
                             &back) != PC_OK, "short ref refused");
    /* one object per line: outer braces are not enough, a second object on the
       line would otherwise have its fields scraped through the first */
    CHECK(pc_envelope_decode("{\"type\":\"ack\",\"psbt\":\"01\"} {\"tx\":\"aa\"}",
                             &back) != PC_OK, "two objects on a line refused");
    /* an uppercase txid is the same outpoint: it decodes and lands lowercase,
       so it matches a funding id Bob derived lowercase himself */
    CHECK(pc_envelope_decode(
              "{\"type\":\"payment\",\"ref\":\"" "AABBCCDDEEFF00112233445566778899"
              "AABBCCDDEEFF00112233445566778899\",\"to_bob\":1,\"psbt\":\"00\"}",
              &back) == PC_OK
          && strcmp(back.ref, "aabbccddeeff00112233445566778899"
                              "aabbccddeeff00112233445566778899") == 0,
          "uppercase ref normalised to lowercase");
    /* the announce carries Bob's pubkey in psbt and Alice pins it by string
       compare, so an uppercase key must land lowercase too */
    CHECK(pc_envelope_decode(
              "{\"type\":\"announce\",\"psbt\":\"02AABBCCDDEEFF\"}", &back) == PC_OK
          && strcmp(back.psbt_hex, "02aabbccddeeff") == 0,
          "uppercase psbt normalised to lowercase");

    /* the ack's continuation flag: it ends the payment loop, so a value that
       silently decodes wrong is a hang rather than an error */
    memset(&env, 0, sizeof(env));
    env.type = PC_MSG_ACK;
    env.more = 1;
    snprintf(env.psbt_hex, sizeof(env.psbt_hex), "01");
    CHECK_OK(pc_envelope_encode(&env, wire, sizeof(wire)), "ack encode");
    CHECK_OK(pc_envelope_decode(wire, &back), "ack decode");
    CHECK(back.more == 1, "more round-trips set");
    env.more = 0;
    CHECK_OK(pc_envelope_encode(&env, wire, sizeof(wire)), "final ack encode");
    CHECK_OK(pc_envelope_decode(wire, &back), "final ack decode");
    CHECK(back.more == 0, "more round-trips clear");
    env.more = 2;
    CHECK(pc_envelope_encode(&env, wire, sizeof(wire)) != PC_OK,
          "non-boolean more refused");
    CHECK(pc_envelope_decode("{\"type\":\"ack\",\"more\":7,\"psbt\":\"01\"}",
                             &back) != PC_OK, "out-of-range more refused");
    CHECK_OK(pc_envelope_decode("{\"type\":\"ack\",\"psbt\":\"01\"}", &back),
             "absent more accepted");
    CHECK(back.more == 0, "absent more reads as no");

    /* every reject reason has spaces in it, so a field held to base58's
       alphabet could not carry one and the peer got a dead socket instead */
    memset(&env, 0, sizeof(env));
    env.type = PC_MSG_REJECT;
    snprintf(env.addr, sizeof(env.addr), "%s", "not a channel script");
    snprintf(env.psbt_hex, sizeof(env.psbt_hex), "01");
    CHECK_OK(pc_envelope_encode(&env, wire, sizeof(wire)), "reject reason encodes");
    CHECK_OK(pc_envelope_decode(wire, &back), "reject reason decodes");
    CHECK(strcmp(back.addr, env.addr) == 0, "reject reason round-trips");

    snprintf(env.addr, sizeof(env.addr), "%s", "has\"quote");
    CHECK(pc_envelope_encode(&env, wire, sizeof(wire)) != PC_OK,
          "a quote in the reason is refused");

    CHECK(pc_envelope_decode("{\"type\":\"ack\",\"to_bob\":1,\"to_bob\":2,\"psbt\":\"01\"}",
                             &back) != PC_OK, "a repeated key is refused");
    CHECK(pc_envelope_decode("{\"type\":\"ack\",\"to_bob\":-1,\"psbt\":\"01\"}",
                             &back) != PC_OK, "a negative amount is refused");
    CHECK(pc_envelope_decode("{\"type\":\"ack\",\"to_bob\":\v-1,\"psbt\":\"01\"}",
                             &back) != PC_OK, "a negative amount behind a vertical tab is refused");
    /* version, one input with a null prevout, empty script, sequence, no outputs */
    CHECK(pc_tx_funding_signable("01000000" "01"
              "0000000000000000000000000000000000000000000000000000000000000000"
              "ffffffff" "00" "ffffffff" "00" "00000000") != PC_OK,
          "a coinbase is not a funding");
    CHECK(pc_envelope_decode("{\"type\":\"ack\",\"to_bob\":12x,\"psbt\":\"01\"}",
                             &back) != PC_OK, "a bad amount terminator is refused");

    /* the surcharge is what makes the fee and the dust checks not independent,
       and it is what alice's fixed --fee is not sized for when a late payment
       leaves her change in the band */
    /* Proportionality is pinned by the sizes that are not whole kilobytes.
       400 bytes would cost a full 1000000 under per-started-kB and 1500 would
       cost 2000000, so both of these fail under that formula. A multiple of
       1000 would agree under either and prove nothing, which is why there is
       not one here. */
    CHECK(pc_min_fee(400, 0) == 400000ULL,
          "proportional at 400 bytes, got %" PRIu64, pc_min_fee(400, 0));
    CHECK(pc_min_fee(1500, 0) == 1500000ULL,
          "proportional at 1500 bytes, where per started kB gives 2000000, got %"
          PRIu64, pc_min_fee(1500, 0));
    CHECK(pc_min_fee(400, 1) == 1040000ULL,
          "one band output adds a soft limit, got %" PRIu64, pc_min_fee(400, 1));
    CHECK(pc_min_fee(400, 2) == 2040000ULL,
          "and two add two, got %" PRIu64, pc_min_fee(400, 2));

    /* pc_min_fee's invariant is short enough to state outright, so state it
       over a range rather than at the handful of points above: monotonic in
       both arguments, and never below the block floor. */
    {
        uint64_t prev = 0;
        int size_ok = 1;
        size_t bad_at = 0;
        for (size_t b = 0; b <= 20000; b += 137) {
            uint64_t f = pc_min_fee(b, 0);
            if (f < prev || f < 1000000ULL * (uint64_t)b / 1000) {
                size_ok = 0; bad_at = b; break;
            }
            prev = f;
        }
        /* one verdict, like the dust loop below. reporting a failure and then
           an unconditional success claiming the property holds is worse than
           either on its own. */
        CHECK(size_ok, "pc_min_fee is monotonic in size and never under the "
                       "block floor, first break at %zu", bad_at);

        int dust_ok = 1;
        for (size_t d = 1; d < 8; d++)
            if (pc_min_fee(400, d) < pc_min_fee(400, d - 1)) dust_ok = 0;
        CHECK(dust_ok, "pc_min_fee is monotonic in the dust count");
        CHECK(pc_min_fee(0, 0) == 0, "an empty transaction owes nothing");
    }

    /* bob sends pc_strerror() as a reject reason, so every one of them has to
       survive the envelope. a comma in one of these is how the reject path went
       dead the first time. */
    /* PC_ERR_LAST rather than a literal: this stopped at PC_ERR_FINAL + 1,
       which was one past the last code when it was written and stopped being
       so. PC_ERR_NONSTANDARD and PC_ERR_TX were appended past it and went
       unasserted against the field they travel in. */
    for (int e = PC_OK; e < PC_ERR_LAST; e++) {
        const char *why = pc_strerror((pc_result)e);
        /* Assert on the source, not on the copy. send_reject() snprintf()s into
           this field, so testing the copy reproduces any truncation before
           looking at it and reports that the damage encodes fine. */
        CHECK(strlen(why) < sizeof(env.addr),
              "pc_strerror(%d) fits the reason field: %zu of %zu, %s",
              e, strlen(why), sizeof(env.addr) - 1, why);
        memset(&env, 0, sizeof(env));
        env.type = PC_MSG_REJECT;
        snprintf(env.addr, sizeof(env.addr), "%s", why);
        snprintf(env.psbt_hex, sizeof(env.psbt_hex), "01");
        CHECK(pc_envelope_encode(&env, wire, sizeof(wire)) == PC_OK,
              "pc_strerror(%d) survives the envelope: %s", e, why);
    }

done:
    kw_ec_stop();
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
