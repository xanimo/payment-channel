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

#ifndef PAYMENT_CHANNEL_H
#define PAYMENT_CHANNEL_H

/* koinu (libkw) provides the crypto, tx, PSBT, base58 and chain parameters this
   once took from libdogecoin, so pc carries no dependency on an unreleased fork
   of it. The header needs only the chain parameters for pc_chainparams; the .c
   files include the specific koinu headers (tx.h, psbt.h, ec.h, ...) they use,
   which avoids the filename clash between koinu's crypto/hex.h and pc's src/hex.h.
   See koinu crypto/. */
#include "chainparams.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A unidirectional channel. Alice funds a 2-of-2 P2SH and sends Bob a
 * progressively larger payment as a partially signed transaction; Bob holds
 * them and broadcasts only the last. Bob broadcasting an earlier state pays
 * himself less, so no revocation is needed and the scheme is safe on a chain
 * without SegWit, provided the funding transaction is confirmed before any
 * payment referencing it is signed. See doc/PROTOCOL.md. */

/* Which chain. Not a boolean: regtest and testnet share a p2sh prefix but not a
 * p2pkh one (0x6f against 0x71), so a two-state flag prints addresses a regtest
 * node does not recognise even though the scripts are identical. */
typedef enum { PC_CHAIN_MAIN = 0, PC_CHAIN_TEST, PC_CHAIN_REGTEST } pc_chain;

const kw_chainparams *pc_chainparams(pc_chain chain);

/* Buffer sizes that were libdogecoin's, kept under the same names so the call
   sites do not churn. A compressed pubkey is 33 bytes (66 hex + NUL); a dogecoin
   base58 address is at most 34 chars + NUL; a WIF at most 52 + NUL; a hash is 32
   bytes (64 hex + NUL). */
#ifndef PUBKEYHEXLEN
#define PUBKEYHEXLEN             67
#endif
/* A dogecoin base58check address is at most 34 chars on mainnet but 35 on
   testnet/regtest (the 0x6f/0xc4 prefixes carry into an extra character), so 40
   with the NUL leaves margin; 35 was too tight and kw_address_p2sh, which
   returns 0 when its output does not fit, failed only on the regtest path. */
#ifndef P2PKHLEN
#define P2PKHLEN                 40
#endif
#ifndef P2SHLEN
#define P2SHLEN                  40
#endif
#ifndef PRIVKEYWIFLEN
#define PRIVKEYWIFLEN            53
#endif
#ifndef DOGECOIN_HASH_HEX_LENGTH
#define DOGECOIN_HASH_HEX_LENGTH 65
#endif

/* 511 bytes of script as hex plus a NUL, so a maximal 520-byte P2SH redeem
   script does not fit. That 511 is what pc_tx_verify_payment() will read;
   pc_refund_create() refuses over 255 separately, because it pushes the script
   through a one-byte OP_PUSHDATA1 operand. Two different limits, not one. */
#define PC_MAX_SCRIPT_HEX   1024
#define PC_MAX_PSBT_HEX    16384
#define PC_ADDR_LEN        P2SHLEN

typedef enum {
    PC_OK = 0,
    PC_ERR_ARG,          /* a caller argument was missing or malformed        */
    PC_ERR_KEY,          /* a WIF key would not decode                        */
    PC_ERR_SCRIPT,       /* the redeem script would not build or hash         */
    PC_ERR_PSBT,         /* a PSBT would not parse, sign, or finalize         */
    PC_ERR_STATE,        /* the channel is not in a state that allows this    */
    PC_ERR_AMOUNT,       /* it does not pay Bob what it claims to             */
    PC_ERR_CAPACITY,     /* its outputs spend more than the channel holds     */
    PC_ERR_DUST,         /* an output is under the hard dust limit            */
    PC_ERR_FEE,          /* what is left over is below the miner's floor      */
    PC_ERR_FEE_HIGH,     /* and what is left over is above what a node takes  */
    PC_ERR_FINAL,        /* a non-zero locktime or a non-final input          */
    PC_ERR_VERSION,      /* the transaction version is outside 1..2            */
    PC_ERR_NONSTANDARD,  /* an output script is not a type a node will relay   */
    PC_ERR_TX,           /* the bytes returned are not the ones that were signed */
    PC_ERR_CLOSED,       /* this channel was closed and will not reopen        */
    PC_ERR_FUNDING_SIZE, /* too large for a payment psbt to carry it           */
    PC_ERR_LAST          /* not a code: one past the last, so a test can walk them */
} pc_result;

/* Four of these are nothing to do with the amount Bob is paid, and a merchant
 * refusing a customer over a fee a fraction of a koinu short, while saying the
 * payment does not pay what it claims, is its own kind of broken. They are
 * separate so the reject can say which. */

const char *pc_strerror(pc_result r);

/* Amounts. The transaction overlay speaks decimal DOGE strings, the protocol
 * speaks koinu, and mixing the two is how you pay a hundred times too much. */
pc_result pc_doge_to_koinu(const char *doge, uint64_t *koinu_out);
void      pc_koinu_to_doge(uint64_t koinu, char *out, size_t cap);

/* ── Channel identity and state ──────────────────────────────── */

typedef struct {
    char     alice_pubkey_hex[PUBKEYHEXLEN];
    char     bob_pubkey_hex[PUBKEYHEXLEN];
    uint32_t locktime;                      /* refund becomes spendable here  */
    char     redeem_script_hex[PC_MAX_SCRIPT_HEX];
    char     p2sh_address[PC_ADDR_LEN];

    /* set once the funding transaction is known */
    char     funding_txid[DOGECOIN_HASH_HEX_LENGTH];
    int      funding_vout;
    uint64_t capacity_koinu;

    /* The block the funding landed in, once a chain has said so. Zero until
       then. It is a cache rather than state: a height-bounded confirmation
       backend can answer in milliseconds when told where to start looking, and
       guessing a window is only necessary the first time. */
    uint32_t funding_height;

    /* highest payment seen so far; a later one must pay Bob strictly more */
    uint64_t paid_to_bob_koinu;
    pc_chain chain;
} pc_channel;

/* Build the channel's redeem script and P2SH address from both pubkeys.
 *
 *   OP_IF <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <alice> OP_CHECKSIG
 *   OP_ELSE OP_2 <alice> <bob> OP_2 OP_CHECKMULTISIG OP_ENDIF
 *
 * Each branch is self contained. The IF branch gates Alice's unilateral refund
 * on the locktime and needs one signature; the ELSE branch is a plain 2-of-2.
 * Closing the ENDIF after the multisig rather than before it is what keeps them
 * apart: with a shared tail the refund would fall through into the multisig,
 * which the IF branch pushes no m for, and Alice's scriptSig would have to
 * carry the same signature twice and an m of its own to feed it. */
pc_result pc_channel_init(pc_channel *ch,
                          const char *alice_pubkey_hex,
                          const char *bob_pubkey_hex,
                          uint32_t locktime,
                          pc_chain chain);

/* Record the confirmed funding outpoint. Refuse to accept an unconfirmed one:
 * on a chain without SegWit the txid is malleable until it is buried. */
pc_result pc_channel_set_funding(pc_channel *ch,
                                 const char *txid_hex,
                                 int vout,
                                 uint64_t capacity_koinu);

/* ── Alice: build and sign a payment ─────────────────────────── */

/* Produce a PSBT spending the funding outpoint, paying (to_bob) to Bob's
 * address and the remainder back to Alice, signed with Alice's key. The
 * result is hex, caller frees with free().
 *
 * Both addresses must be P2PKH on this channel's chain, the same requirement
 * pc_refund_create() makes. A P2SH or wrong-network address decodes to a
 * 21-byte payload just as well, and wrapping a script hash in a P2PKH output
 * makes something nothing can spend. Bob's comes off the socket and his own
 * pc_tx_verify_payment() would refuse the result, so that one costs Alice a
 * round trip; Alice's own lands on her change, where there is no counterparty
 * to reject anything. */
pc_result pc_payment_create(const pc_channel *ch,
                            const char *funding_tx_hex,
                            const char *alice_wif,
                            const char *alice_addr,
                            const char *bob_addr,
                            uint64_t to_bob_koinu,
                            uint64_t fee_koinu,
                            char **psbt_hex_out);

/* ── Bob: verify, countersign, finalize ──────────────────────── */

/* Check a payment against the channel: it must spend the funding outpoint and
 * pay Bob strictly more than the previous one. Updates paid_to_bob on
 * acceptance. */
pc_result pc_payment_accept(pc_channel *ch,
                            const char *psbt_hex,
                            uint64_t claimed_to_bob_koinu);

/* Add Bob's signature and assemble the 2-of-2 scriptSig by hand, since the
 * redeem script's OP_IF branch means no built-in finalizer can classify it:
 *
 *   OP_0 <alice sig> <bob sig> OP_0 <redeem script>
 *
 * The trailing OP_0 selects the ELSE branch. Returns the broadcastable
 * transaction as hex; caller frees with free(). */
pc_result pc_payment_countersign(const pc_channel *ch,
                                 const char *psbt_hex,
                                 const char *bob_wif,
                                 char **raw_tx_hex_out);

/* Signing isolation. pc_payment_sign is the only step that needs the key and is
 * run where the key lives; pc_payment_assemble finishes the signer's output with
 * no key at all, so a network Bob holds none. The finished transaction is still
 * checked by pc_tx_verify_payment, so a wrong or hostile signer cannot make Bob
 * ship. Both return hex freed with free(). */
pc_result pc_payment_sign(const char *psbt_hex,
                          const char *bob_wif,
                          pc_chain chain,
                          char **signed_psbt_hex_out);
pc_result pc_payment_assemble(const pc_channel *ch,
                              const char *signed_psbt_hex,
                              char **raw_tx_hex_out);

/* ── Opening: Alice proposes a funding, Bob checks it ────────── */

/* Read a channel redeem script back into its parts, so Bob can learn who he is
 * dealing with from the script itself rather than being told out of band. Any
 * script that is not exactly the shape pc_channel_init() builds is refused. */
pc_result pc_redeem_parse(const char *redeem_hex, char alice_pubkey_hex[PUBKEYHEXLEN],
                          char bob_pubkey_hex[PUBKEYHEXLEN], uint32_t *locktime_out);

/* Find the output of (raw_tx_hex) that pays this channel, and what it is worth.
 * Bob is told a funding transaction, not an outpoint: which output funds the
 * channel is a fact about the transaction, so he works it out rather than
 * trusting it. */
/* How large a funding pc will open a channel against, in bytes of the
   serialized transaction.
   Bounding the input count was wrong twice. It was koinu's limit while
   kw_psbt_sign read the whole funding with kw_tx_parse, and when v0.6.0 stopped
   doing that the count was replaced by "the field size does the refusing",
   which is also wrong: three psbts carry the funding whole and each is held in
   PC_MAX_PSBT_HEX. The opening carries it with no signatures, the payment adds
   two outputs and Alice's, and with --sign-cmd the signer hands back one
   carrying Bob's as well. So the size an opening fits is larger than the size a
   payment fits, and a funding between the two opens a channel nobody can pay
   on, which is the same defect the input bound was added to prevent.
   The overhead below is the payment psbt minus the funding it carries: the
   framing, the unsigned transaction, the 116-byte redeem script and two DER
   signatures, about 478 bytes. Measured against the signer path, which is the
   tightest: a 7702-byte funding opens and pays, 7743 opens and cannot. */
#define PC_PAYMENT_PSBT_OVERHEAD 512
#define PC_MAX_FUNDING_BYTES ((PC_MAX_PSBT_HEX / 2) - PC_PAYMENT_PSBT_OVERHEAD)
_Static_assert(PC_MAX_FUNDING_BYTES > 1024,
               "the overhead allowance has eaten the funding budget");

/* Whether pc will open a channel against this transaction. The opening asks
   it; the refund does not, because by then the funding is on chain and the
   only question left is which output is hers. */
pc_result pc_tx_funding_signable(const char *raw_tx_hex);

pc_result pc_tx_find_channel_output(const pc_channel *ch, const char *raw_tx_hex,
                                    char txid_out[65], int *vout_out,
                                    uint64_t *value_out);

/* Alice: the opening PSBT. One input spending the funding output, no outputs
 * and no signatures, carrying the redeem script and the transaction that
 * created the input. Result is hex, caller frees with free(). */
pc_result pc_channel_open_create(const pc_channel *ch, const char *funding_tx_hex,
                                 char **psbt_hex_out);

/* Bob: accept or refuse an opening. The PSBT must spend the output of
 * (funding_tx_hex) that pays this channel, carry the redeem script Bob computed
 * from his own key and locktime, and carry no signatures yet. The locktime must
 * leave at least (min_slack) blocks above (chain_height), because a channel that
 * expires while Bob is holding a payment is one Alice can refund out from under
 * him. On success the channel is funded and (capacity_out) is what it is worth.
 *
 * The funding transaction travels beside the PSBT rather than inside it, since
 * a PSBT does not carry the transaction its input spends. The input's outpoint
 * it does carry, through kw_psbt_unsigned_tx, and this compares it against the
 * outpoint derived from (funding_tx_hex) and refuses a mismatch.
 *
 * That check is defence in depth rather than load-bearing, and it is worth
 * knowing which. What binds the channel to the outpoint is the payment:
 * pc_tx_verify_payment() requires the assembled transaction to spend
 * (funding_txid, funding_vout) exactly, so an opening naming a different
 * outpoint bought Alice nothing even before this was checked. It is checked
 * because a field that looks authoritative and is read by nothing is one a
 * later change starts trusting, and then the derivation stops being what
 * decides. */
pc_result pc_channel_open_accept(pc_channel *ch, const char *psbt_hex,
                                 const char *funding_tx_hex,
                                 uint32_t chain_height, uint32_t min_slack,
                                 uint64_t *capacity_out);

/* ── Bob: verify what he is actually being paid ──────────────── */

/* Check the transaction Bob assembled before he treats it as money: exactly
 * one input, spending this channel's funding outpoint, paying exactly
 * (claimed_to_bob_koinu) to the key in the redeem script, and spending no more
 * than the capacity.
 *
 * Bob's payee is derived from the channel rather than passed in, so a payment
 * only counts when it pays the key the channel was built around. Outputs are
 * matched as scripts, not addresses: base58 encoding has nothing to do with
 * whether the money arrives.
 *
 * This parses the raw transaction here rather than calling koinu's kw_tx_parse
 * because the checks run over the same bytes the digest is computed on and need
 * the exact scriptSig byte range to splice the script code in. Under
 * libdogecoin there was no choice: dogecoin_tx was opaque and no PSBT accessor
 * reported an input's prevout or an output's value. */
pc_result pc_tx_verify_payment(const pc_channel *ch,
                               const char *raw_tx_hex,
                               uint64_t claimed_to_bob_koinu);

/* MAX_MONEY from src/amount.h: 10,000,000,000 coins. Every value that crosses
 * this API is held to it, which is what makes the per-output bound in
 * pc_tx_verify_payment() mean something: the outputs sum inside a uint64, so
 * the total cannot wrap however the capacity was arrived at. */
#define PC_MAX_MONEY_KOINU 1000000000000000000ULL

/* How many outputs pc_tx_verify_payment() reads. The bound above only stops the
 * running total wrapping while this many of it still fit in a uint64, so that
 * relation is asserted rather than described: at 1e18 the ceiling is eighteen,
 * and raising this to nineteen fails the build instead of quietly making the
 * sum unsound. */
#define PC_MAX_OUTPUTS 16
_Static_assert(PC_MAX_OUTPUTS <= UINT64_MAX / PC_MAX_MONEY_KOINU,
               "PC_MAX_OUTPUTS outputs of PC_MAX_MONEY_KOINU would wrap");

/* Dogecoin's dust limits, from src/policy/policy.h. An output under the hard
 * limit makes the whole transaction non-standard; one under the soft limit adds
 * a full soft limit to the fee the transaction has to pay. */
#define PC_HARD_DUST_KOINU  100000ULL   /* DEFAULT_HARD_DUST_LIMIT */
#define PC_SOFT_DUST_KOINU 1000000ULL   /* DEFAULT_DUST_LIMIT      */

/* DEFAULT_TRANSACTION_MAXFEE, which is RECOMMENDED_MIN_TX_FEE * 10000 in
 * validation.h. A node refuses a transaction paying more than this with
 * "absurdly-high-fee", and sendrawtransaction applies it by default: the second
 * argument, allowhighfees, is what turns it off. So a fee over this is not
 * merely unwise, it is a transaction the normal broadcast path will not take,
 * which is the same class of mistake as a fee under the miner's floor and the
 * other end of the same check.
 *
 * The cap is absolute rather than proportional because Core's is. It refuses a
 * huge fee on a small payment, which is the case worth refusing, but it has
 * nothing to say about a merely bad ratio: a 50 DOGE fee to move 1 DOGE is
 * still under it and a real node would still relay it. */
#define PC_MAX_FEE_KOINU 10000000000ULL /* DEFAULT_TRANSACTION_MAXFEE, 100 DOGE */

/* What a transaction of (txbytes) carrying (soft_dust_outputs) outputs under the
 * soft limit has to pay before a default-configured miner will include it. This
 * is the higher of the relay floor plus its dust surcharge and the block floor,
 * because clearing only the first gets a transaction that propagates and is
 * never mined. */
/* Whether a DER signature, without its trailing hashtype byte, is one a default
 * node would relay: BIP66 strict encoding and low-S. Both are in the standard
 * flag set, so a signature failing either verifies fine and is refused on the
 * wire. PC_OK or PC_ERR_PSBT. */
pc_result pc_sig_is_standard(const unsigned char *der, size_t dlen);

uint64_t pc_min_fee(size_t txbytes, size_t soft_dust_outputs);

/* The absolute fee a transaction of (txbytes) owes at (koinu_per_kb), the
 * CFeeRate::GetFee() proportional rate a node's estimatefee reports in DOGE/kB.
 * Lets a caller size a live feerate; it does not floor, so pass the result
 * through max(., pc_min_fee(...)) before spending. */
uint64_t pc_fee_for_feerate(uint64_t koinu_per_kb, size_t txbytes);

/* Roughly what a payment on this channel serializes to: one input carrying two
 * signatures and the redeem script, and two p2pkh outputs. Alice cannot know
 * the real size before Bob countersigns, so this is what she sizes her fee
 * against to catch one that could never work. */
#define PC_TYPICAL_TX_BYTES 400

/* The legacy SIGHASH_ALL digest for the single input of (raw_tx_hex), with
 * (script_code) standing in where the scriptSig sits. Computed here rather than
 * through koinu's kw_tx_sighash() so it stays a second, independent
 * implementation of the digest; see sighash_all() in src/txcheck.c for why that
 * is deliberate. */
pc_result pc_tx_sighash(const char *raw_tx_hex,
                        const unsigned char *script_code, size_t sclen,
                        unsigned char out[32]);

/* ── Alice: take the money back if Bob goes away ─────────────── */

/* Spend the funding output through the IF branch, paying everything but
 * (fee_koinu) to (alice_addr). The scriptSig is
 *
 *   <alice sig> OP_1 <redeem script>
 *
 * where OP_1 selects the refund branch. nLockTime is the channel's locktime and
 * the input is non-final, both of which CHECKLOCKTIMEVERIFY requires, so no
 * node will mine this until the locktime passes. Returns the transaction as
 * hex; caller frees with free().
 *
 * This is the only way Alice gets her money back, so it is the one branch worth
 * broadcasting on regtest before trusting it. */
pc_result pc_refund_create(const pc_channel *ch,
                           const char *alice_wif,
                           const char *alice_addr,
                           uint64_t fee_koinu,
                           char **raw_tx_hex_out);

/* ── Wire envelope ───────────────────────────────────────────── */

/* One line of JSON per message, following the flow in doc/PROTOCOL.md.
 *
 *   request   Alice asks for a channel. no payload
 *   announce  Bob returns the pubkey he will sign this channel with
 *   open      Alice's funding PSBT: the funding input, its redeem script and
 *             the transaction that created it, no outputs and no signatures.
 *             (tx) carries that funding transaction, which Bob cannot read back
 *             out of the PSBT through the published accessors. to_bob is the
 *             locktime, ref the funding txid, vout its index
 *   accept    Bob has checked the funding and will take payments on it.
 *             to_bob is the capacity he read from it
 *   reject    Bob will not. (addr) carries the reason
 *   invoice   Bob asks for a total. to_bob is the cumulative amount now owed,
 *             (addr) where he wants it
 *   payment   Alice's PSBT paying that total, signed by her
 *   ack       Bob has verified and stored it. to_bob echoes the total held,
 *             (more) says whether an invoice follows. Bob is the only one who
 *             knows the order is finished, so without it Alice waits for an
 *             invoice that never comes and both sides block in recv
 *   close     from Alice "01" and means close now; from Bob the final raw
 *             transaction
 */
typedef enum {
    PC_MSG_REQUEST,
    PC_MSG_ANNOUNCE,
    PC_MSG_OPEN,
    PC_MSG_ACCEPT,
    PC_MSG_REJECT,
    PC_MSG_INVOICE,
    PC_MSG_PAYMENT,
    PC_MSG_ACK,
    PC_MSG_CLOSE
} pc_msg_type;

typedef struct {
    pc_msg_type type;
    char        ref[65];                 /* channel reference, the funding txid */
    int         vout;                    /* which output of it funds the channel */
    int         more;                    /* on an ack, another invoice follows */
    uint64_t    to_bob_koinu;
    char        addr[P2PKHLEN];          /* an address, or a short reason */
    char        psbt_hex[PC_MAX_PSBT_HEX];
    char        tx_hex[PC_MAX_PSBT_HEX];
} pc_envelope;

/* {"type":"payment","ref":"<hex>","vout":<n>,"more":<0|1>,"to_bob":<n>,"addr":"<b58>","psbt":"<hex>","tx":"<hex>"} */
pc_result pc_envelope_encode(const pc_envelope *env, char *out, size_t cap);
pc_result pc_envelope_decode(const char *json, pc_envelope *env);

#ifdef __cplusplus
}
#endif

#endif /* PAYMENT_CHANNEL_H */
