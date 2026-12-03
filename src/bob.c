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

/* The merchant. Bob is paid, so Bob is the one who has to be careful.
 *
 * He is told nothing about the channel in advance. Alice asks, he answers with
 * the key he will sign with, and everything else he learns from the opening
 * PSBT and checks for himself: the redeem script names him, the locktime
 * outlasts the work, the funding transaction really pays the channel, and each
 * payment really pays him more than the last. Then he prices the order and
 * invoices for it.
 *
 * The one thing he cannot do from here is see the chain, so the height he
 * measures the locktime against is given to him, and confirming the funding is
 * the operator's job. */

#include "common.h"
#include "hex.h"
#include "state.h"
#include "psbt.h"   /* koinu: read the redeem script out of Alice's opening psbt */
#include "tx.h"

#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include <sys/stat.h>

#include <ctype.h>
#include <inttypes.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_ORDERS 64

/* A stalled peer must not starve the rest, so each connection is handled in its
   own process. The accept loop returns to accept() the moment it has forked,
   and a peer that holds its socket only holds its own child, reaped by the wire
   timeout. Bounded so the fork-per-connection is not itself a way to exhaust
   pids: past the cap new connections are dropped rather than served. */
#define MAX_CONNS 64

/* Default cap on live connections from any one source address, so a single
   host cannot take every slot. Distributed sources defeat it and a proxy or
   tunnel makes every peer share one address, so it is overridable with
   --max-per-ip (0 disables). It does not replace a firewall connlimit. */
#define DEFAULT_MAX_PER_IP 16

/* What the serving Bob exports. Each connection is served in its own process,
   so a plain global would count only what one child happened to see. These live
   in a shared anonymous mapping made before the first fork and are bumped with
   atomics. Only the parent ever writes the file, so a child cannot leave a
   half-written one behind. */
typedef struct {
    uint64_t connections;      /* forked to serve */
    uint64_t refused_conns;    /* over MAX_CONNS */
    uint64_t refused_per_ip;   /* over --max-per-ip */
    uint64_t opens;            /* channels opened */
    uint64_t payments;         /* accepted, verified and durable */
    uint64_t received_koinu;   /* what those payments came to */
    uint64_t closes;           /* channels the peer closed */
    uint64_t rejects;          /* every refusal sent, whatever the reason */
    uint64_t signer_errors;    /* --sign-cmd returned no signature */
    uint64_t replica_errors;   /* --replicate-cmd failed, so the payment was refused */
} pc_metrics;

/* NULL unless --metrics-file was given to a serving Bob, which is what makes
   every counter below a no-op in the default configuration. */
static pc_metrics *g_mx = NULL;

#define MX(field, n) \
    do { if (g_mx) __atomic_fetch_add(&g_mx->field, (uint64_t)(n), __ATOMIC_RELAXED); } while (0)

static uint64_t mx_get(const uint64_t *p)
{
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

/* The accept loop blocks, so on an idle Bob the gauges would sit at whatever
   the last connection left behind. A SIGALRM whose handler does nothing
   interrupts accept() on a timer and the loop refreshes and re-arms. It must be
   installed without SA_RESTART or the interrupt never arrives. */
#define PC_METRICS_SECONDS 15
static void on_metrics_tick(int sig) { (void)sig; }

/* Per-connection resource bounds, set in the child so one connection cannot
   run the box out of CPU or address space. Generous: an honest session uses
   milliseconds of CPU and a few tens of MB, so only a runaway trips these.

   Both are inherited across the fork and the exec that runs a backend, so they
   bound the confirm and signer commands too, and that bound is real on mainnet:
   a kw that loads a header store for itself wants 112 bytes a header, which is
   684MB at 6.4M and over this cap. --daemon is what keeps the resident chain in
   kwd's own process and its own unit, where it is sized by that unit rather than
   by this. The sweep has no cap at all, since limit_child is the connection
   child's and do_sweep is the main process, so the same --confirm-cmd can work
   under bob --sweep and fail under a serving bob. README says so. */
#define CHILD_CPU_SECONDS   30
#define CHILD_AS_BYTES      (512UL * 1024 * 1024)

/* Address sanitizer reserves a shadow mapping far larger than any address space
   limit worth setting, so a child that caps RLIMIT_AS under it dies on its first
   mmap with "Failed to mmap" before serving anything. That is why the forking
   server had never been run under asan at all. The cap is a production defence,
   so it is kept everywhere except the build that cannot tolerate it. */
#if defined(__SANITIZE_ADDRESS__)          /* gcc */
#  define PC_ADDRESS_LIMIT_UNAVAILABLE 1
#elif defined(__has_feature)                /* clang, and it must nest */
#  if __has_feature(address_sanitizer)
#    define PC_ADDRESS_LIMIT_UNAVAILABLE 1
#  endif
#endif

static void limit_child(void)
{
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = CHILD_CPU_SECONDS;
    setrlimit(RLIMIT_CPU, &rl);
#ifndef PC_ADDRESS_LIMIT_UNAVAILABLE
    rl.rlim_cur = rl.rlim_max = CHILD_AS_BYTES;
    setrlimit(RLIMIT_AS, &rl);
#endif
}

static void usage(void)
{
    fprintf(stderr,
      "usage: bob --wif WIF|@FILE|- [--listen [HOST:]PORT] [--testnet|--regtest]\n"
      "           [--height N | --height-file PATH] [--height-max-age SEC]\n"
      "           [--min-slack N] [--pay-slack N] [--state DIR] [--price DOGE ...]\n"
      "           [--confirm-cmd CMD | --trust-peer] [--min-depth N]\n"
      "           [--broadcast-cmd CMD]\n"
      "           [--since-window N]\n"
      "       bob --sign-cmd CMD --bob-pubkey HEX [--listen [HOST:]PORT] ...\n"
      "           (as above but with the key held in the signer, not here)\n"
      "       bob --sweep --state DIR --height-file PATH [--broadcast-cmd CMD]\n"
      "           [--sweep-margin N] [--confirm-cmd CMD] [--warn-margin N]\n"
      "           [--watch SEC] [--alert-cmd CMD]\n"
      "       bob --wif WIF|@FILE|- --pubkey\n"
      "       bob --version\n"
      "       bob --sign --wif WIF|@FILE|-   (signer: PSBT on stdin, signed out)\n"
      "\n"
      "  --wif @FILE reads the key from a file (mode 0600) and - from stdin;\n"
      "  a bare key is left in argv where ps can read it, so prefer @FILE.\n"
      "  --price is what each order costs, charged in the order given.\n"
      "  --height is the current chain height; Bob cannot see the chain and\n"
      "  refuses a channel whose locktime is not --min-slack blocks above it,\n"
      "  200 by default. see the README for why that number.\n"
      "  --pay-slack is how near the locktime a payment is still taken, half\n"
      "  of --min-slack by default and always below it.\n"
      "  --max-per-ip caps live connections per source address (0 disables).\n"
      "  --confirm-cmd is what checks the funding against a chain; without it\n"
      "  Alice need never have broadcast it. Required unless --trust-peer says\n"
      "  you have some other reason to believe her.\n"
      "  --watch runs the sweep every SEC seconds as a service, not one pass.\n"
      "  --warn-margin N reports a channel N blocks from its locktime before it\n"
      "  is due, and --alert-cmd is run (CMD \"<reason>\") when one is approaching\n"
      "  or a funding is undetermined or the height feed is stale. Each pass\n"
      "  prints a sweep-status line with the counts, the koinu at risk, and the\n"
      "  replica health; --metrics-file writes those as a scrapable snapshot.\n"
      "  --metrics-file also works while serving, where it snapshots the\n"
      "  connection, payment and error counters every %d seconds and on exit.\n"
      "  Give the sweep and the serving Bob different files: each rewrites the\n"
      "  whole one it is given, and they emit different series, so sharing a\n"
      "  path makes each set vanish and return, which a scraper reads as a\n"
      "  counter reset rather than as two programs.\n"
      "  --sign-cmd runs a signer that holds the key so this process never does;\n"
      "  it is fed the payment PSBT on stdin and returns the signed PSBT. The\n"
      "  signed transaction is still re-verified here, so the signer is used,\n"
      "  not trusted. `bob --sign` is a signer that speaks that contract.\n"
      "  --replicate-cmd is run (CMD <state-file>) after each payment and close\n"
      "  is saved and before it is acked, so a payment reaches a second place\n"
      "  before Bob answers for it; a non-zero exit fails the ack to a retry.\n",
      PC_METRICS_SECONDS);
}

/* Everything one connection knows. */
typedef struct {
    pc_channel ch;
    pc_state   st;              /* the outpoint's lock and ratchet on disk */
    char      *best;            /* newest transaction worth broadcasting */
    uint64_t   best_amount;
    uint64_t   owed;            /* cumulative total invoiced so far */
    int        order;
} session;

/* A reason longer than the field is copied in truncated, and the peer is told
   something that trails off mid-word. test_channel holds pc_strerror to the
   field's size, but reasons written here as literals had nothing checking them
   and two arrived at exactly one character over. Silent is the part that makes
   it a defect, so a truncation now says so in Bob's own log where the operator
   will see it. */
static int send_reject(int fd, const char *why)
{
    pc_envelope out;
    memset(&out, 0, sizeof(out));
    out.type = PC_MSG_REJECT;
    if (snprintf(out.addr, sizeof(out.addr), "%s", why) >= (int)sizeof(out.addr))
        fprintf(stderr, "reject reason truncated at %zu: %s\n",
                sizeof(out.addr) - 1, why);
    snprintf(out.psbt_hex, sizeof(out.psbt_hex), "01");
    fprintf(stderr, "reject: %s\n", why);
    MX(rejects, 1);
    return pc_wire_send(fd, &out);
}

/* [3][4][D] The opening. Bob learns the channel from the PSBT and refuses it
   unless every part of it is one he checked himself. */
/* The height Bob measures a locktime against, re-read for every channel.
 *
 * --height is a number from the operator that is correct once. min-slack is
 * checked against it at open, so a process running for a day is comparing a
 * locktime to a height a day old, and the margin it thinks it has erodes
 * silently until a channel whose locktime has already passed still looks like
 * it has room. Alice's refund is spendable the moment that happens.
 *
 * A file is the whole interface: anything that can see a chain writes a decimal
 * height into it, dogecoin-cli getblockcount or an spv wallet, and Bob reads it
 * without linking to any of them. Its age is what makes it trustworthy, so a
 * file nobody is updating is refused rather than believed. */
/* Clock skew allowed between whatever writes the height file and this host,
   when reading the tip time out of it. */
#define PC_HEIGHT_SKEW_SEC 300

static int read_height_file(const char *path, unsigned max_age,
                            uint32_t *out, const char **why)
{
    struct stat sb;
    if (stat(path, &sb) != 0) { *why = "height file is missing"; return 0; }

    /* The file's age is not the chain's age. The feed the README used rewrote
       this every minute whatever the node answered, so a node that had lost
       its peers produced a fresh file holding a stale height and Bob opened a
       channel whose locktime had already passed on the network, invoiced on
       it, and acked a payment no node would relay. The mtime check below still
       catches a feed that died; the tip time further down is what catches a
       feed that is alive and reporting a chain that is not moving. */
    time_t now = time(NULL);
    if (now > sb.st_mtime && (unsigned long)(now - sb.st_mtime) > max_age) {
        *why = "height file is stale";
        return 0;
    }

    FILE *f = fopen(path, "r");
    if (!f) { *why = "height file will not open"; return 0; }
    char buf[32] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) { *why = "height file is empty"; return 0; }

    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(buf, &end, 10);
    if (errno || end == buf || v == 0 || v > UINT32_MAX) {
        *why = "height file is not a height";
        return 0;
    }
    /* A second field, a unix time, required: without it there is no way to tell
       a chain that has stopped from one that is keeping up, and telling those
       apart is the whole point of the age check.
       It is when the feed last saw the chain move, by the feed's own clock, and
       deliberately not the tip block's own timestamp. A miner chooses that one,
       consensus takes it two hours ahead, and a tip dated forward reads as
       fresh for as long as the date says. The README's loop writes the first
       and this treats whatever arrives as the second, so a feed still writing
       block times is weaker here rather than broken. Either way it is one
       node's word, which is why the opening and the sweep both take a second
       account of the height from the confirmation backend. */
    while (end && (*end == ' ' || *end == '\t')) end++;
    if (!end || !*end || *end == '\n' || *end == '\r') {
        *why = "height file has no tip time";
        return 0;
    }
    char *tend = NULL;
    errno = 0;
    unsigned long long tip = strtoull(end, &tend, 10);
    if (errno || tend == end) { *why = "height file has no tip time"; return 0; }
    while (tend && (*tend == '\n' || *tend == '\r' || *tend == ' ' || *tend == '\t')) tend++;
    if (tend && *tend) { *why = "height file is not a height"; return 0; }

    /* A tip dated in the future would never go stale, so it is refused rather
       than trusted. The allowance is for clock skew between the feed's host
       and this one, not for a chain that is ahead. */
    if ((unsigned long long)now + PC_HEIGHT_SKEW_SEC < tip) {
        *why = "height file tip time is in the future";
        return 0;
    }
    if ((unsigned long long)now > tip
        && (unsigned long long)now - tip > (unsigned long long)max_age) {
        *why = "chain in the height file is stale";
        return 0;
    }

    *out = (uint32_t)v;
    return 1;
}

/* Is the funding output real, buried, unspent, and worth what Alice said?
 *
 * Everything else Bob checks about the funding is checked against a transaction
 * Alice handed him. She never has to have broadcast it. A confirmation backend
 * is the only thing that turns "she showed me a transaction" into "the chain
 * has this output", and it answers the three questions that matter at once:
 * present, deep enough, and not already spent.
 *
 * The command is run with execvp and an argv array, never a shell, because the
 * txid on that command line came off the wire. It gets its own deadline too: a
 * backend that hangs would otherwise be a way to pin Bob's children open, which
 * is the thing wire.c has two timeouts to prevent.
 *
 * The contract is koinu's kw outpoint: argv of --watch ADDR --outpoint TXID:VOUT,
 * exit 0 when unspent and confirmed, 3 when not, 4 when it did not look back far
 * enough, printing "depth N" and "value N koinu". Any other status is a backend
 * that could not tell us, which includes the 2 a kwd exits when --since-window
 * left it no since height. Any other backend wraps to the same shape.
 *
 * The outpoint is one pc_tx_find_channel_output() worked out of Alice's funding
 * transaction, not one she named, so what is asked here is only whether the
 * chain holds it. --watch makes the backend check the script it pays as well,
 * which is a second opinion on the same fact. */
/* Shorter than the peer's per-read budget on purpose. A backend that takes
   longer than PC_WIRE_IO_SEC cannot produce a reject Alice is still there to
   read: she times out first and gets a dropped socket instead of a reason. A
   cold backend that needs to sync headers is warmed out of band, which is what
   an on-disk header cache is for. */
#define PC_CONFIRM_SECONDS 3


/* "depth 12" or "value 100000000 koinu" out of that one line */
static int confirm_field(const char *s, const char *key, unsigned long long *out)
{
    size_t klen = strlen(key);
    for (const char *p = s; (p = strstr(p, key)) != NULL; p += klen) {
        if (p != s && p[-1] != ' ' && p[-1] != '\n') continue;
        const char *v = p + klen;
        if (*v != ' ') continue;
        v++;
        if (*v < '0' || *v > '9') continue;
        char *end = NULL;
        errno = 0;
        unsigned long long acc = strtoull(v, &end, 10);
        if (errno || end == v) return 0;
        *out = acc;
        return 1;
    }
    return 0;
}

/* Where a confirmation should start looking.
 *
 * A channel that has confirmed once records the block its funding landed in,
 * so every later question is exact and near the tip, which is where a
 * height-bounded backend is fast. Only a first open has to guess, and it
 * guesses (window) blocks back: too recent and the answer is "not in the
 * scanned range", which is refused rather than mistaken for a spend.
 *
 * Zero means do not pass --since at all, which is the default and what a
 * backend without a filter cache needs. */
static uint32_t sweep_since(const pc_channel *ch, uint32_t height, unsigned window)
{
    if (!window) return 0;
    if (ch->funding_height) return ch->funding_height;
    return height > window ? height - window : 1;
}

static int run_confirm(const char *cmd, const char *addr, const char *outpoint,
                       const char *since, char *out, size_t cap, int *status)
{
    /* --since is appended only when the operator asked for it. It requires a
       filter cache, or a daemon holding one, so a backend without either
       rejects it as an unknown option and every open fails. Off by default
       keeps a plain kw outpoint working. */
    const char *extra[6] = { "--watch", addr, "--outpoint", outpoint,
                             "--since", since };
    return pc_run_backend(cmd, extra, since ? 6 : 4, NULL, PC_CONFIRM_SECONDS,
                       out, cap, status);
}

/* Hand the transaction to the chain rather than to the operator.
 *
 * Bob printed it and someone else had to broadcast it, which left the money
 * sitting between the last payment and whenever that person got round to it.
 * That window is the one Alice's refund is racing, so the shorter it is the
 * less the timeout matters. It is also where a funding output can be spent out
 * from under a transaction Bob is still holding.
 *
 * The contract is koinu's kw send: --tx - reads the hex from stdin, exit 0 with
 * "broadcast:" when no reject came back, non-zero and "rejected: <reason>"
 * otherwise. p2p has no positive acknowledgement, so no reject is the strongest
 * answer there is and the wording says so rather than claiming acceptance. */
#define PC_BROADCAST_SECONDS 30

static int broadcast(const char *cmd, const char *raw_tx_hex)
{
    const char *extra[2] = { "--tx", "-" };
    char out[512];
    int status = -1;
    if (!pc_run_backend(cmd, extra, 2, raw_tx_hex, PC_BROADCAST_SECONDS,
                     out, sizeof(out), &status)) {
        printf("broadcast did not answer in %ds, broadcast it yourself\n",
               PC_BROADCAST_SECONDS);
        return 0;
    }
    for (char *p = out; *p; p++) if (*p == '\n') *p = ' ';
    if (status == 0) { printf("%s\n", out); return 1; }
    printf("broadcast refused (%d) %s, broadcast it yourself\n", status, out);
    return 0;
}

/* Hand a PSBT to the external signer on its stdin and read the signed PSBT back
   from its stdout. The signer holds the key; this process does not. The result
   is still checked by pc_tx_verify_payment downstream, so a signer that returns
   the wrong thing fails the verify rather than being shipped. Returns an
   allocated hex string the caller frees, or NULL. */
static char *run_signer(const char *cmd, const char *psbt_hex)
{
    size_t cap = 2 * PC_MAX_PSBT_HEX + 64;
    char *out = (char *)malloc(cap);
    if (!out) return NULL;
    int status = -1;
    if (!pc_run_backend(cmd, NULL, 0, psbt_hex, PC_CONFIRM_SECONDS,
                     out, cap, &status) || status != 0) { free(out); return NULL; }
    size_t n = strlen(out);
    while (n && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                 out[n - 1] == ' '  || out[n - 1] == '\t')) out[--n] = '\0';
    if (n == 0) { free(out); return NULL; }
    return out;
}

/* Copy the just-written state somewhere a single disk failure will not take
   with it. Run as CMD <state-file-path> with no shell, the path being one this
   process built. Its exit status gates the ack: a payment not yet on the replica
   is one Bob must not answer for, so a non-zero exit fails the save it follows.
   Must be fast, since it runs inside the payer's read budget; a slow or remote
   replica risks her timeout, which fails closed to a retry rather than a loss. */
static int replicate(const char *cmd, const char *path)
{
    const char *extra[1] = { path };
    char out[256];
    int status = -1;
    if (!pc_run_backend(cmd, extra, 1, NULL, PC_CONFIRM_SECONDS,
                     out, sizeof(out), &status))
        return 0;
    return status == 0;
}

/* 1 confirmed, 0 spent or absent, 2 present but not yet acceptable, -1 could
 * not be determined.
 *
 * The -1 is not a detail. A sweep that treats "the backend fell over" the same
 * as "the output is gone" retires the channel and drops the payment, which is
 * the one outcome worse than doing nothing.
 *
 * The gap between 0 and 2 matters as much. 0 is the backend saying the outpoint
 * is not in the unspent set: it is gone, and a channel on it is finished. 2 is
 * the outpoint present and unspent but shallower than min_depth or not worth its
 * stated capacity. The held transaction can still spend it, so the sweep must
 * keep broadcasting rather than retire; folding this into 0 retired a live
 * channel the moment a reorg or a raised min_depth put its funding below the
 * bar. An open refuses on anything but 1; only 0 retires. */
static int funding_is_confirmed(const char *cmd, const pc_channel *ch,
                                unsigned min_depth, const char **why,
                                uint32_t since, uint32_t *height_out,
                                uint32_t *tip_out)
{
    if (strlen(ch->funding_txid) != 64 || ch->funding_vout < 0) {
        *why = "funding outpoint is malformed";
        return -1;
    }
    char outpoint[80];
    if (snprintf(outpoint, sizeof(outpoint), "%s:%d",
                 ch->funding_txid, ch->funding_vout) < 0) {
        *why = "funding outpoint is malformed";
        return -1;
    }

    /* Where to start looking. A channel that has confirmed once knows exactly,
       which is both correct and near-tip fast; a first open has to guess, and
       guessing too recently gets "not in the scanned range" rather than a
       wrong answer. */
    char sincebuf[24];
    const char *since_arg = NULL;
    if (since) {
        if (snprintf(sincebuf, sizeof(sincebuf), "%u", since) < 0) {
            *why = "funding outpoint is malformed";
            return -1;
        }
        since_arg = sincebuf;
    }

    char buf[512];
    int status = -1;
    if (!run_confirm(cmd, ch->p2sh_address, outpoint, since_arg,
                     buf, sizeof(buf), &status)) {
        *why = "confirmation backend did not reply";
        return -1;
    }
    /* 3 is a definite no: the backend looked and the output is not in the
       unspent set. 4 is kwd saying it did not look far enough back, which is
       not the same answer at all, and reading it as a no would have the sweep
       retire a live channel. Everything else is a backend that could not tell
       us. Only 3 is allowed to be terminal. */
    if (status == 3) { *why = "funding is unconfirmed or spent"; return 0; }
    if (status == 4) { *why = "funding not in the scanned range"; return -1; }
    if (status != 0) { *why = "confirmation backend failed";     return -1; }

    unsigned long long depth = 0, value = 0;
    if (!confirm_field(buf, "depth", &depth)) {
        *why = "confirmation gave no depth";
        return -1;
    }
    if (depth < min_depth) { *why = "funding is not buried deep enough"; return 2; }

    /* The capacity came from the transaction Alice supplied, and it is the
       bound every amount downstream is measured against: what an output may
       pay, what the outputs may total, and the whole fee band. The chain is the
       only thing that can say whether that transaction is the one that paid, so
       a backend that does not say is refused rather than believed. Reading it
       as optional meant a backend printing only a depth handed Alice's claim
       through with nothing contradicting it. */
    if (!confirm_field(buf, "value", &value)) {
        *why = "confirmation gave no value";
        return -1;
    }
    if (value != ch->capacity_koinu) {
        *why = "funding is not worth what it says";
        return 2;
    }

    /* The height it reports is where to start looking next time. */
    unsigned long long at = 0;
    if (confirm_field(buf, "height", &at) && at && at <= 0xffffffffULL) {
        if (height_out) *height_out = (uint32_t)at;
        /* And the backend's own tip is one less than that height and the depth
           together: a second account of how high the chain is, from whatever
           the backend is connected to rather than from the height file's node. */
        if (tip_out && depth && depth <= 0xffffffffULL && at + depth - 1 <= 0xffffffffULL)
            *tip_out = (uint32_t)(at + depth - 1);
    }
    return 1;
}

/* Fire an operator alert. The message is one string this process built from
   counts and a height, never anything off the wire, appended to the command and
   run like the other backends: execvp, no shell, bounded by the confirm budget.
   Best effort, the exit status is not read: an alert that cannot be delivered is
   not a reason to stop sweeping. */
static void run_alert(const char *cmd, const char *msg)
{
    const char *extra[1] = { msg };
    char buf[256];
    int status = -1;
    pc_run_backend(cmd, extra, 1, NULL, PC_CONFIRM_SECONDS, buf, sizeof(buf), &status);
}

/* One pass over the state directory, broadcasting what is about to expire.
 *
 * A session that ends without a close leaves the payment in its state file and
 * the child exits. Nothing read that transaction back, so if Alice paid and
 * simply walked away it sat there until the locktime passed and her refund took
 * back the money and the goods with it. The ratchet and --broadcast-cmd each
 * solved half of this and the halves were not joined.
 *
 * A pass rather than a thread, because Bob has no loop that outlives a
 * connection and adding one would be a bigger change than the problem. Run it
 * from cron or a systemd timer, as often as suits the margin.
 *
 * A channel a live session holds is skipped: the lock is what says so, and
 * sweeping one out from under a peer mid-payment would broadcast a state older
 * than the one being negotiated. */
static int do_sweep(const char *dir, const char *height_file, unsigned max_age,
                    const char *broadcast_cmd, const char *confirm_cmd,
                    unsigned min_depth, unsigned margin, pc_chain chain,
                    unsigned window, unsigned warn_margin, const char *alert_cmd,
                    const char *replicate_cmd, const char *metrics_file)
{
    const char *why = "";
    uint32_t height = 0;
    int height_known = read_height_file(height_file, max_age, &height, &why);
    if (!height_known) {
        fprintf(stderr, "bob: %s: %s\n", height_file, why);
        /* A sweep that cannot read a fresh height is blind to every deadline, so
           this is the emergency, not a quiet skip. */
        if (alert_cmd) run_alert(alert_cmd, "height feed is stale or unreadable");
        /* Blind is not the same as idle. With no backend there is no other
           account of the chain and nothing can be decided, so the pass stops as
           it always did. With one, the confirmation answer carries a height and
           a depth per channel, and that is enough to tell what is due. Stopping
           here instead is how a payment is lost while the operator reads the
           alert: the file going stale is exactly when the locktime arrives
           unwatched. The height below is 0 until a backend says otherwise, so
           nothing is due by the file and everything is due by the chain. */
        if (!confirm_cmd) return 1;
        printf("sweep    the height file is unusable, running on the "
               "confirmation backend alone\n");
        height = 0;
    }
    uint32_t reported = height;   /* the highest chain anything named this pass */

    DIR *d = opendir(dir);
    if (!d) { fprintf(stderr, "bob: cannot read %s\n", dir); return 1; }

    int swept = 0, held = 0, waiting = 0, warning = 0, dead = 0, unknown = 0, confirmed = 0;
    int replica_stale = 0;  /* a replication this pass failed; the replica lags */
    uint64_t at_risk = 0;   /* koinu held in channels not yet spent on chain */
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        /* <64 hex>-<vout>.channel, and nothing else in the directory */
        char txid[65];
        int vout = -1;
        size_t nlen = strlen(e->d_name);
        if (nlen < 68 || strcmp(e->d_name + nlen - 8, ".channel") != 0) continue;
        if (e->d_name[64] != '-') continue;
        memcpy(txid, e->d_name, 64); txid[64] = '\0';
        if (!pc_is_hex(txid, 64)) continue;
        /* %n after the literal, because sscanf's return counts conversions and
           says nothing about whether the tail matched: without it
           <txid>-12xyz.channel reads as vout 12 and adopt then opens a path
           that is not the file on disk. */
        int consumed = 0;
        if (sscanf(e->d_name + 65, "%d.channel%n", &vout, &consumed) != 1
            || vout < 0 || e->d_name[65 + consumed] != '\0') continue;

        pc_state st;
        pc_channel ch;
        char tx[PC_MAX_PSBT_HEX];
        int closed = 0, already_sent = 0;
        pc_result r = pc_state_adopt(&st, dir, txid, vout, &ch, tx, sizeof(tx),
                                     &closed, &already_sent);
        if (r == PC_ERR_STATE) { held++; continue; }
        if (r != PC_OK) {
            fprintf(stderr, "sweep    %s:%d unreadable\n", txid, vout);
            continue;
        }
        /* A closed channel is not a finished one. Closing refuses new sessions
           on the outpoint; what finishes it is that outpoint being spent.
           skipping closed channels here switched the safety net off at exactly
           the moment it was needed: a close with no --broadcast-cmd, or one
           interrupted between retiring and sending, left the transaction in
           the file with nothing that would ever send it. */
        if (tx[0] == '\0') { pc_state_close(&st); continue; }

        /* The file stores the parts, not the whole channel: no p2sh address
           because it is derivable, and no chain because it is the operator's.
           Rebuilding from the parts produces both, and comparing the script it
           produces to the stored one is the same canonical check used
           everywhere else, so a file that has been edited stops here. */
        {
            pc_channel canon;
            if (pc_channel_init(&canon, ch.alice_pubkey_hex, ch.bob_pubkey_hex,
                                ch.locktime, chain) != PC_OK ||
                strcmp(canon.redeem_script_hex, ch.redeem_script_hex) != 0) {
                fprintf(stderr, "sweep    %s:%d does not rebuild, skipping\n",
                        txid, vout);
                pc_state_close(&st);
                continue;
            }
            snprintf(ch.p2sh_address, sizeof(ch.p2sh_address), "%s",
                     canon.p2sh_address);
        }

        /* Due now if the channel is closed, which leaves no rest of the channel
           to lose, or if the locktime is near enough that waiting risks the
           refund becoming spendable first. Decided before the backend is asked,
           because what to do when the backend cannot answer depends on it. */
        /* Due by the height file. The backend may say the chain is higher,
           which can only bring this forward, so it is recomputed below once
           the backend has answered. */
        int due = closed || (uint64_t)ch.locktime <= (uint64_t)height + margin;

        /* Ask the chain first, because what to do next depends on whether the
           funding output is still there rather than on what was sent. */
        if (confirm_cmd) {
            uint32_t at = ch.funding_height, tip = 0;
            int ok = funding_is_confirmed(confirm_cmd, &ch, min_depth, &why,
                                          sweep_since(&ch, height, window), &at, &tip);
            if (ok == 1 && at && at != ch.funding_height) ch.funding_height = at;
            /* The same second witness the opening takes. A height file behind
               the chain makes a due channel look like it has time left, which
               is how the payment is lost at the locktime, and the backend has
               just said how high its own chain is. Higher only, so a backend
               behind the file cannot hold a channel back. */
            if (ok == 1 && tip > reported) reported = tip;
            if (ok == 1 && tip > height) {
                if (!due && (uint64_t)ch.locktime <= (uint64_t)tip + margin) {
                    printf("sweep    %s:%d the height file says %u and the "
                           "backend's chain is at %u\n", txid, vout, height, tip);
                    due = 1;
                }
            }
            if (ok < 0) {
                /* Not knowing is a reason to try again, never a reason to
                   retire: the transaction is the payment. It is also no reason
                   to hold the transaction once the channel is due. A close
                   offered when the funding is gone is refused by the network
                   and costs nothing; one held back because the backend was
                   down is the payment lost to Alice's refund at the locktime.
                   So an undetermined channel that is not yet due waits, and one
                   that is due is broadcast anyway. It stays counted as
                   undetermined either way, which is what --alert-cmd fires on:
                   a blind send is the case an operator most needs to hear
                   about, so the two counts overlap here on purpose. */
                unknown++;
                if (!due) {
                    printf("sweep    %s:%d %s, leaving it for the next pass\n",
                           txid, vout, why);
                    pc_state_close(&st);
                    continue;
                }
                printf("sweep    %s:%d %s, broadcasting anyway: it is due\n",
                       txid, vout, why);
            }
            if (ok == 0) {
                /* The outpoint is spent. If this is the transaction that spent
                   it, the channel is genuinely finished; if something else did,
                   there is nothing left to broadcast either way. */
                printf("sweep    %s:%d %s\n", txid, vout,
                       already_sent ? "the close confirmed" : why);
                /* Checked, like the other write below it. A retire that fails
                   leaves the channel on disk, so the next pass looks at it
                   again and retires it again, which is self-healing and is why
                   this was survivable unchecked. What it was not is visible: a
                   persistent failure, a full disk being the ordinary one,
                   reported "the close confirmed" and counted it every pass
                   forever, and replicated a file that did not say so. */
                if (pc_state_retire(&st, &ch, tx) != PC_OK)
                    fprintf(stderr, "sweep    %s:%d confirmed but not recorded\n",
                            txid, vout);
                else if (replicate_cmd && !replicate(replicate_cmd, st.path)) {
                    fprintf(stderr, "sweep    %s:%d replica not updated\n", txid, vout);
                    replica_stale = 1;
                }
                if (already_sent) confirmed++; else dead++;
                pc_state_close(&st);
                continue;
            }
        }

        /* Still unspent. An open channel waits for the locktime to come close
           enough that waiting risks the refund becoming spendable first, since
           sending early costs a customer the rest of the channel. A closed one
           has no rest of the channel to lose and is due now. */
        if (!due) {
            at_risk += ch.paid_to_bob_koinu;
            /* Approaching, but not yet due. Surface it now so a channel drifting
               toward its locktime, or a height feed that stopped advancing, is
               seen coming rather than discovered at the broadcast. warn_margin
               of 0 disables the tier. */
            if (warn_margin && (uint64_t)ch.locktime <= (uint64_t)height + warn_margin) {
                printf("sweep    WARNING %s:%d %" PRIu64 " blocks to locktime, "
                       "%" PRIu64 " koinu held\n",
                       txid, vout, (uint64_t)ch.locktime - (uint64_t)height,
                       ch.paid_to_bob_koinu);
                warning++;
            } else {
                waiting++;
            }
            pc_state_close(&st);
            continue;
        }
        at_risk += ch.paid_to_bob_koinu;   /* due now, still not on chain */

        printf("sweep    %s:%d locktime %u, height %u, %" PRIu64 " koinu%s%s\n",
               txid, vout, ch.locktime, height, ch.paid_to_bob_koinu,
               closed ? ", closed and unconfirmed" : "",
               already_sent ? ", still unspent, sending again" : "");
        if (broadcast_cmd) {
            if (broadcast(broadcast_cmd, tx)) {
                /* Marked as sent, not retired. kw send says "no reject" and
                   means it: p2p has no acknowledgement, so a peer may never
                   relay this and a mempool may drop it later. The pass that
                   finds the outpoint spent is the one that closes the channel,
                   and re-sending in between is harmless. Without a
                   confirmation backend nothing will ever say more than this,
                   so there it retires and says so. */
                /* The write is checked. It failing is safe, since an
                   unrecorded send is simply sent again, but the summary is the
                   only thing telling an operator this ran and it must not
                   claim a record it does not have. */
                pc_result w = confirm_cmd
                                ? pc_state_mark_sent(&st, &ch, tx, closed)
                                : pc_state_retire(&st, &ch, tx);
                if (w != PC_OK)
                    fprintf(stderr, "sweep    %s:%d sent but not recorded\n",
                            txid, vout);
                else if (replicate_cmd && !replicate(replicate_cmd, st.path)) {
                    fprintf(stderr, "sweep    %s:%d replica not updated\n",
                            txid, vout);
                    replica_stale = 1;
                }
                swept++;
            }
        } else {
            printf("%s\n", tx);
            swept++;
        }
        pc_state_close(&st);
    }
    closedir(d);
    /* One machine-readable line per pass, so a monitor scrapes state by its
       prefix without parsing prose. at_risk_koinu is the money Bob is holding
       that the chain has not yet made final, the number a merchant watches. The
       human summary follows it and stays last, so a reader's eye lands there. */
    /* off when no replica is configured, stale when one fell behind this pass,
       ok when every write reached it: the health a monitor pages on. */
    const char *replica = replicate_cmd ? (replica_stale ? "stale" : "ok") : "off";
    printf("sweep-status height=%u broadcast=%d confirmed=%d waiting=%d "
           "approaching=%d held=%d dead=%d undetermined=%d at_risk_koinu=%" PRIu64
           " replica=%s\n",
           reported, swept, confirmed, waiting, warning, held, dead, unknown,
           at_risk, replica);
    if (!height_known)
        printf("sweep-status height_source=backend\n");
    printf("sweep    %d broadcast, %d confirmed, %d waiting, %d approaching, "
           "%d held by a session, %d dead, %d undetermined\n",
           swept, confirmed, waiting, warning, held, dead, unknown);
    fflush(stdout);

    /* A metrics snapshot for a scraper (Prometheus textfile collector reads this
       shape), written atomically so a poll never sees a half-file. Best effort:
       a monitor that finds it stale learns as much as one that finds it missing. */
    if (metrics_file) {
        char mtmp[600];
        if (snprintf(mtmp, sizeof(mtmp), "%s.tmp", metrics_file) < (int)sizeof(mtmp)) {
            FILE *mf = fopen(mtmp, "w");
            if (mf) {
                fprintf(mf,
                    "pc_sweep_height %u\n"
                    "pc_sweep_broadcast %d\n"
                    "pc_sweep_confirmed %d\n"
                    "pc_sweep_waiting %d\n"
                    "pc_sweep_approaching %d\n"
                    "pc_sweep_held %d\n"
                    "pc_sweep_dead %d\n"
                    "pc_sweep_undetermined %d\n"
                    "pc_sweep_at_risk_koinu %" PRIu64 "\n"
                    "pc_sweep_replica_enabled %d\n"
                    "pc_sweep_replica_stale %d\n",
                    reported, swept, confirmed, waiting, warning, held, dead,
                    unknown, at_risk, replicate_cmd ? 1 : 0, replica_stale);
                if (fclose(mf) == 0) rename(mtmp, metrics_file);
                else unlink(mtmp);
            }
        }
    }
    /* An operator needs to hear about the two states nobody should sit on: a
       channel nearing its locktime, and a funding the backend could not resolve.
       Best effort, since an alert that fails is no reason to stop sweeping. */
    if (alert_cmd && (warning > 0 || unknown > 0)) {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "%d approaching locktime, %d undetermined at height %u",
                 warning, unknown, height);
        run_alert(alert_cmd, msg);
    }
    return 0;
}

static int handle_open(int fd, session *s, const pc_envelope *in,
                       const char *wif, pc_chain chain,
                       const char *bob_pub, uint32_t height, uint32_t slack,
                       const char *state_dir,
                       const char *height_file, unsigned height_max_age,
                       const char *confirm_cmd, unsigned min_depth,
                       unsigned window)
{
    (void)wif;
    unsigned char rbuf[520];
    size_t rlen = 0;
    int ok = 0;
    size_t hl = strlen(in->psbt_hex);
    if (hl && !(hl % 2)) {
        unsigned char *pb = (unsigned char *)malloc(hl / 2);
        if (pb && pc_hex_to_bin(in->psbt_hex, pb, hl / 2)) {
            kw_psbt *p = kw_psbt_new();
            if (p && kw_psbt_parse(pb, hl / 2, p)) {
                const kw_tx *utx = kw_psbt_unsigned_tx(p);
                const uint8_t *rs = NULL;
                size_t rslen = 0;
                /* the script is borrowed out of the psbt, so it is copied
                   before the psbt is freed below rather than kept */
                if (utx && kw_tx_nin(utx) == 1 &&
                    kw_psbt_redeem(p, 0, &rs, &rslen) &&
                    rslen > 0 && rslen <= sizeof(rbuf)) {
                    rlen = rslen;
                    memcpy(rbuf, rs, rlen);
                    ok = 1;
                }
            }
            kw_psbt_free(p);
        }
        free(pb);
    }
    if (!ok) return send_reject(fd, "no redeem script"), 0;

    char rhex[PC_MAX_SCRIPT_HEX];
    if (rlen * 2 + 1 > sizeof(rhex)) return send_reject(fd, "script too long"), 0;
    pc_bin_to_hex(rbuf, rlen, rhex);

    /* who is this channel between, and until when */
    char alice_pub[PUBKEYHEXLEN], named_bob[PUBKEYHEXLEN];
    uint32_t locktime = 0;
    if (pc_redeem_parse(rhex, alice_pub, named_bob, &locktime) != PC_OK)
        return send_reject(fd, "not a channel script"), 0;
    if (strcmp(named_bob, bob_pub) != 0)
        return send_reject(fd, "script does not name me"), 0;

    pc_result r = pc_channel_init(&s->ch, alice_pub, bob_pub, locktime, chain);
    if (r != PC_OK) return send_reject(fd, "cannot build channel"), 0;

    /* Read it here, not at startup: this is the moment the margin is decided. */
    if (height_file) {
        const char *why = "height file";
        if (!read_height_file(height_file, height_max_age, &height, &why))
            return send_reject(fd, why), 0;
    }

    uint64_t capacity = 0;
    r = pc_channel_open_accept(&s->ch, in->psbt_hex, in->tx_hex,
                               height, slack, &capacity);
    if (r != PC_OK) {
        /* Two of these say something Alice can act on and the rest do not, so
           they are named and the remainder collapses. "funding does not check
           out" covers a funding that pays no channel of his, a psbt that will
           not parse, a redeem that is not the one he computed: all of them mean
           she built the wrong thing and none of them tell her which safely.
           A funding too large to pay on is different. She can see it in the
           transaction she already holds, it will be true of every retry, and
           collapsing it sent her to look for a mistake she had not made. */
        const char *why = "funding does not check out";
        if (r == PC_ERR_STATE)             why = "locktime too near";
        else if (r == PC_ERR_FUNDING_SIZE) why = pc_strerror(r);
        return send_reject(fd, why), 0;
    }

    /* Everything above checked the funding against a transaction Alice sent.
       This is the first thing that checks it against a chain. */
    if (confirm_cmd) {
        const char *why = "funding is not confirmed";
        uint32_t at = s->ch.funding_height;
        uint32_t tip = 0;
        if (funding_is_confirmed(confirm_cmd, &s->ch, min_depth, &why,
                                 sweep_since(&s->ch, height, window), &at, &tip) != 1)
            return send_reject(fd, why), 0;
        if (at) s->ch.funding_height = at;
        /* The slack was measured against the height file. The backend has just
           said how high its own chain is, and the larger of the two is the one
           to hold the locktime to: a backend that is ahead can only make this
           stricter, and one that is behind changes nothing. */
        if (tip > height && (uint64_t)s->ch.locktime <= (uint64_t)tip + slack) {
            fprintf(stderr, "bob: the height file says %u and the confirm backend's "
                            "chain is at %u\n", height, tip);
            return send_reject(fd, "locktime too near"), 0;
        }
        printf("funding  confirmed to at least %u blocks\n", min_depth);
    }

    /* The ratchet belongs to the outpoint, not to this connection. Claim it
       before anything is invoiced: without this each session starts at zero and
       one funding output pays for goods as many times as Alice reconnects. */
    if (state_dir) {
        pc_result sr = pc_state_open(&s->st, state_dir, &s->ch);
        if (sr == PC_ERR_STATE)  return send_reject(fd, "channel is in use"), 0;
        if (sr == PC_ERR_CLOSED) return send_reject(fd, pc_strerror(sr)), 0;
        if (sr == PC_ERR_SCRIPT) return send_reject(fd, "outpoint is another channel"), 0;
        if (sr != PC_OK)         return send_reject(fd, "cannot claim channel"), 0;

        /* Invoices are cumulative totals, so they carry on from what the
           channel has already paid rather than restarting. Without this a
           resumed channel invoices an amount its own ratchet refuses, and the
           replay is fixed by making the channel unusable, which is not a fix. */
        s->owed = s->ch.paid_to_bob_koinu;
    }

    char cap_s[32];
    pc_koinu_to_doge(capacity, cap_s, sizeof(cap_s));
    printf("channel  %s\n", s->ch.p2sh_address);
    printf("funding  %s:%d worth %s DOGE, locktime %u (height %u)\n",
           s->ch.funding_txid, s->ch.funding_vout, cap_s, locktime, height);
    if (s->ch.paid_to_bob_koinu)
        printf("resumed  %" PRIu64 " koinu already paid on this outpoint\n",
               s->ch.paid_to_bob_koinu);
    fflush(stdout);

    pc_envelope out;
    memset(&out, 0, sizeof(out));
    out.type = PC_MSG_ACCEPT;
    snprintf(out.ref, sizeof(out.ref), "%s", s->ch.funding_txid);
    out.vout = s->ch.funding_vout;
    out.to_bob_koinu = capacity;
    snprintf(out.psbt_hex, sizeof(out.psbt_hex), "01");
    MX(opens, 1);
    return pc_wire_send(fd, &out);
}

/* Whether another order is due, and what it would bring the running total to.
   Bob has to answer this before the ack goes out rather than discover it inside
   send_invoice(), so the two share it and cannot disagree. */
static int invoice_due(const session *s, const char **prices, int nprices,
                       uint64_t *total_out)
{
    if (s->order >= nprices) return 0;
    uint64_t amount = 0;
    if (pc_doge_to_koinu(prices[s->order], &amount) != PC_OK) return 0;
    /* subtraction, like every other amount guard here. bounded inputs make the
       addition safe today; the shape is the point. */
    if (amount > s->ch.capacity_koinu || s->owed > s->ch.capacity_koinu - amount)
        return 0;
    if (total_out) *total_out = s->owed + amount;
    return 1;
}

/* [5] Bob prices the next order and asks for the running total. */
static int send_invoice(int fd, session *s, const char *bob_addr,
                        const char **prices, int nprices)
{
    uint64_t total = 0;
    if (!invoice_due(s, prices, nprices, &total)) return 0;
    s->owed = total;
    s->order++;

    pc_envelope out;
    memset(&out, 0, sizeof(out));
    out.type = PC_MSG_INVOICE;
    snprintf(out.ref, sizeof(out.ref), "%s", s->ch.funding_txid);
    out.to_bob_koinu = s->owed;
    snprintf(out.addr, sizeof(out.addr), "%s", bob_addr);
    snprintf(out.psbt_hex, sizeof(out.psbt_hex), "01");
    printf("invoice  order %d, %s DOGE, %" PRIu64 " total\n",
           s->order, prices[s->order - 1], s->owed);
    fflush(stdout);
    return pc_wire_send(fd, &out);
}

/* [6][G] A payment counts only once Bob has read what he signed. */
static int handle_payment(int fd, session *s, const pc_envelope *in,
                          const char *wif, const char *sign_cmd,
                          const char *replicate_cmd, int more_to_come,
                          uint32_t height, uint32_t slack,
                          const char *height_file, unsigned height_max_age,
                          const char *confirm_cmd, unsigned min_depth,
                          unsigned window)
{
    if (strcmp(in->ref, s->ch.funding_txid) != 0)
        return send_reject(fd, "wrong funding"), 0;
    if (in->to_bob_koinu != s->owed)
        return send_reject(fd, "not the invoiced amount"), 0;

    /* What the open checked is checked again here: the chain has moved since,
       and an ack for a payment the refund can outrun is goods given away. */
    if (height_file) {
        const char *why = "height file";
        if (!read_height_file(height_file, height_max_age, &height, &why))
            return send_reject(fd, why), 0;
    }
    if ((uint64_t)s->ch.locktime <= (uint64_t)height + slack)
        return send_reject(fd, "locktime too near"), 0;
    if (confirm_cmd) {
        const char *why = "funding is not confirmed";
        uint32_t tip = 0;
        if (funding_is_confirmed(confirm_cmd, &s->ch, min_depth, &why,
                                 sweep_since(&s->ch, height, window), NULL, &tip) != 1)
            return send_reject(fd, why), 0;
        if (tip > height && (uint64_t)s->ch.locktime <= (uint64_t)tip + slack)
            return send_reject(fd, "locktime too near"), 0;
    }

    /* Sign first, then read it. Bob's signature is added, then the transaction
       is assembled and re-checked before anything is answered, and assembling it
       is the only way to see the outpoint and the amounts. With --sign-cmd the
       signing happens in a separate process that holds the key; this one gets a
       signed PSBT back and assembles it without ever holding a key. Either way
       pc_tx_verify_payment below is what makes the result trustworthy, so the
       signer is not trusted, only used. */
    char *raw = NULL;
    pc_result r;
    if (sign_cmd) {
        char *signed_psbt = run_signer(sign_cmd, in->psbt_hex);
        if (!signed_psbt) {
            MX(signer_errors, 1);
            return send_reject(fd, "signer did not sign"), 0;
        }
        r = pc_payment_assemble(&s->ch, signed_psbt, &raw);
        free(signed_psbt);
    } else {
        r = pc_payment_countersign(&s->ch, in->psbt_hex, wif, &raw);
    }
    if (r != PC_OK) return send_reject(fd, "will not countersign"), 0;

    r = pc_tx_verify_payment(&s->ch, raw, in->to_bob_koinu);
    if (r != PC_OK) {
        free(raw);
        /* say which. four of these are nothing to do with the amount, and a
           customer told "pays less than it says" over a short fee has no route
           from that to the problem. */
        return send_reject(fd, pc_strerror(r)), 0;
    }

    /* A payment carries the running total, not the increment, and a resumed
       channel starts this session part-paid. Take the delta off the ratchet
       before it advances, or a resume counts everything the outpoint ever paid
       a second time. */
    uint64_t was = s->ch.paid_to_bob_koinu;

    r = pc_payment_accept(&s->ch, in->psbt_hex, in->to_bob_koinu);
    if (r != PC_OK) { free(raw); return send_reject(fd, "does not advance the channel"), 0; }

    if (s->best) free(s->best);
    s->best = raw;
    s->best_amount = in->to_bob_koinu;

    /* Durable before the ack, never after. The ack is what tells a merchant to
       ship, so a crash between the two has to cost Alice a retry rather than
       cost Bob the payment he already answered for. With --replicate-cmd the
       same rule extends past one disk: the payment must reach the replica before
       the ack, so a disk that dies between here and the sweep is not a loss. */
    if (pc_state_save(&s->st, &s->ch, s->best) != PC_OK)
        return send_reject(fd, "cannot record payment"), 0;
    if (replicate_cmd && !replicate(replicate_cmd, s->st.path)) {
        MX(replica_errors, 1);
        return send_reject(fd, "cannot replicate payment"), 0;
    }
    /* Counted here, after the payment is durable and before the ack, so the
       number a merchant reconciles against is money Bob has answered for. */
    MX(payments, 1);
    MX(received_koinu, s->ch.paid_to_bob_koinu - was);
    /* "held" is not "confirmed": Bob cannot see the chain, so this is money only
       once the funding output is buried. Do not ship against this line alone. */
    printf("paid     %" PRIu64 " koinu held (%zu byte tx), "
           "unconfirmed until funding is buried\n",
           s->best_amount, strlen(s->best) / 2);
    fflush(stdout);

    pc_envelope out;
    memset(&out, 0, sizeof(out));
    out.type = PC_MSG_ACK;
    snprintf(out.ref, sizeof(out.ref), "%s", s->ch.funding_txid);
    out.to_bob_koinu = s->ch.paid_to_bob_koinu;
    /* Only Bob knows the order is finished. Alice reads this to tell a pause
       from an ending, and blocks on recv forever if it is missing. */
    out.more = more_to_come;
    snprintf(out.psbt_hex, sizeof(out.psbt_hex), "01");
    return pc_wire_send(fd, &out);
}

/* Total lifetime of a connection before it opens a channel, and of a session
   after. The wire deadline is per message and any valid line renews it. */
#define PC_PREOPEN_SEC     60
#define PC_SESSION_MAX_SEC 3600

/* One connection, start to finish. Runs in a child, so its state is its own and
   nothing it does can touch another peer's session. */
static void serve_connection(int fd, const char *wif, pc_chain chain,
                             const char *bob_pub, const char *bob_addr,
                             uint32_t height, uint32_t slack, uint32_t pay_slack,
                             const char *state_dir,
                             const char *height_file, unsigned height_max_age,
                             const char *confirm_cmd, unsigned min_depth,
                             const char *broadcast_cmd, unsigned window,
                             const char *sign_cmd, const char *replicate_cmd,
                             const char **prices, int nprices)
{
    session s;
    memset(&s, 0, sizeof(s));
    /* after the memset, not before: zeroing the struct sets the state fd to 0,
       which is a descriptor rather than the -1 that means "no state here" */
    pc_state_disable(&s.st);

    pc_envelope in, out;
    int alive = 1, opened = 0, sent = 0, requested = 0;
    /* A total, not a per-message, limit: a stranger gets a minute to open and a
       session an hour, whatever it sends in between. */
    time_t until = time(NULL) + PC_PREOPEN_SEC;
    /* After the first message this peer is a session rather than a stranger, so
       it may think between messages for the deadline doc/PROTOCOL.md gives it.
       Until then it is held to the per-read budget. */
    int established = 0;
    while (alive && pc_wire_recv_session(fd, &in, established) == 1) {
        established = 1;
        if (time(NULL) >= until) { send_reject(fd, "session too long"); break; }
        switch (in.type) {
        case PC_MSG_REQUEST:                      /* [1][2] */
            /* Once, and only before the open. Answering every one let a peer
               hold the slot, and the channel's lock, for as long as it liked. */
            if (requested || opened) {
                send_reject(fd, "unexpected message");
                alive = 0;
                break;
            }
            requested = 1;
            memset(&out, 0, sizeof(out));
            out.type = PC_MSG_ANNOUNCE;
            snprintf(out.psbt_hex, sizeof(out.psbt_hex), "%s", bob_pub);
            snprintf(out.addr, sizeof(out.addr), "%s", bob_addr);
            alive = pc_wire_send(fd, &out);
            break;

        case PC_MSG_OPEN:                         /* [3][4] */
            /* a second one resets the channel and the amount paid while the
               order count and the held transaction survive from the first */
            if (opened) { send_reject(fd, "channel already open"); alive = 0; break; }
            alive = handle_open(fd, &s, &in, wif, chain, bob_pub, height, slack,
                                state_dir, height_file, height_max_age,
                                confirm_cmd, min_depth, window);
            if (alive) {
                opened = 1;
                until = time(NULL) + PC_SESSION_MAX_SEC;
                if (!send_invoice(fd, &s, bob_addr, prices, nprices)) {
                    send_reject(fd, "nothing to invoice");
                    alive = 0;
                }
            }
            break;

        case PC_MSG_PAYMENT: {                    /* [6][G] */
            if (!opened) { alive = send_reject(fd, "no channel"); break; }
            int more = invoice_due(&s, prices, nprices, NULL);
            if (!more && s.order < nprices)
                fprintf(stderr, "order %d would exceed the channel\n", s.order + 1);
            alive = handle_payment(fd, &s, &in, wif, sign_cmd, replicate_cmd, more,
                                   height, pay_slack, height_file, height_max_age,
                                   confirm_cmd, min_depth, window);
            /* Not fatal when nothing more is due: Alice still has a close
               to send, and Bob has the transaction she wants back. */
            if (alive && more)
                alive = send_invoice(fd, &s, bob_addr, prices, nprices);
            break;
        }

        case PC_MSG_CLOSE:                        /* [H] */
            if (!s.best) { alive = send_reject(fd, "nothing to close on"); break; }
            /* Retire before answering, for the same reason the ratchet is saved
               before the ack: after this the channel is over, and a session
               that reopened the outpoint would be asking to be shipped against
               a transaction this one is about to broadcast. */
            if (pc_state_retire(&s.st, &s.ch, s.best) != PC_OK) {
                alive = send_reject(fd, "cannot close channel");
                break;
            }
            if (replicate_cmd && !replicate(replicate_cmd, s.st.path)) {
                MX(replica_errors, 1);
                alive = send_reject(fd, "cannot replicate the close");
                break;
            }
            MX(closes, 1);
            memset(&out, 0, sizeof(out));
            out.type = PC_MSG_CLOSE;
            snprintf(out.ref, sizeof(out.ref), "%s", s.ch.funding_txid);
            out.to_bob_koinu = s.best_amount;
            snprintf(out.psbt_hex, sizeof(out.psbt_hex), "%s", s.best);
            pc_wire_send(fd, &out);
            printf("closed   at %" PRIu64 " koinu\n", s.best_amount);

            /* Alice has been answered, so what follows is Bob's own business
               and is not inside her read budget. That is why the broadcast can
               take longer than a confirmation is allowed to. */
            if (confirm_cmd) {
                const char *why = "";
                if (funding_is_confirmed(confirm_cmd, &s.ch, 1, &why,
                                         sweep_since(&s.ch, height, window),
                                         NULL, NULL) != 1)
                    printf("WARNING  the funding output is gone: %s\n"
                           "         the transaction below cannot confirm\n", why);
            }
            if (broadcast_cmd) sent = broadcast(broadcast_cmd, s.best);
            alive = 0;
            break;

        default:
            send_reject(fd, "unexpected message");
            alive = 0;
            break;
        }
    }

    if (s.best) {
        printf(sent ? "\nsent, keep this in case it needs sending again:\n%s\n\n"
                    : "\nbroadcast this to take the money:\n%s\n\n", s.best);
        fflush(stdout);
        free(s.best);
    }
    pc_state_close(&s.st);
}

/* A metrics snapshot for a scraper (Prometheus textfile collector reads this
   shape), written atomically so a poll never sees a half-file, and by the
   parent only. Best effort, for the same reason the sweep's is: a monitor that
   finds it stale learns as much as one that finds it missing.

   The counters a merchant pages on are the two error totals and the gap between
   payments and rejects. live_connections against MAX_CONNS is what says whether
   the refusals are a busy shop or an exhausted one. */
static void write_serve_metrics(const char *path, int live)
{
    char tmp[600];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) return;
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f,
        "pc_serve_up 1\n"
        "pc_serve_live_connections %d\n"
        "pc_serve_max_connections %d\n"
        "pc_serve_connections_total %" PRIu64 "\n"
        "pc_serve_refused_connections_total %" PRIu64 "\n"
        "pc_serve_refused_per_ip_total %" PRIu64 "\n"
        "pc_serve_opens_total %" PRIu64 "\n"
        "pc_serve_payments_total %" PRIu64 "\n"
        "pc_serve_received_koinu_total %" PRIu64 "\n"
        "pc_serve_closes_total %" PRIu64 "\n"
        "pc_serve_rejects_total %" PRIu64 "\n"
        "pc_serve_signer_errors_total %" PRIu64 "\n"
        "pc_serve_replica_errors_total %" PRIu64 "\n",
        live, MAX_CONNS,
        mx_get(&g_mx->connections),
        mx_get(&g_mx->refused_conns),
        mx_get(&g_mx->refused_per_ip),
        mx_get(&g_mx->opens),
        mx_get(&g_mx->payments),
        mx_get(&g_mx->received_koinu),
        mx_get(&g_mx->closes),
        mx_get(&g_mx->rejects),
        mx_get(&g_mx->signer_errors),
        mx_get(&g_mx->replica_errors));
    if (fclose(f) == 0) rename(tmp, path);
    else unlink(tmp);
}

/* Set by SIGTERM/SIGINT so a --watch loop finishes its sleep and exits between
   passes rather than mid-broadcast. */
static volatile sig_atomic_t g_stop = 0;
static void on_stop(int sig) { (void)sig; g_stop = 1; }

int main(int argc, char **argv)
{
    const char *wif_arg = NULL, *listen_at = NULL;
    const char *prices[MAX_ORDERS];
    int nprices = 0;
    /* 200 rather than 100. A height file naming a chain that has stopped is
       worth at most the two hours consensus lets a block be dated ahead plus
       --height-max-age, about 130 blocks at a block a minute, so a slack above
       that is out of its reach whatever the feed believes. The backend
       cross-check is the better defence and it needs the backend and the feed
       to be looking at different nodes, which the deployment in the README does
       not give: its feed runs dogecoin-cli against the operator's node and its
       --daemon points at a kwd behind the same one. This number holds there. */
    uint32_t height = 0, slack = 200, pay_slack = 0;
    int pay_slack_set = 0;
    const char *state_dir = NULL, *height_file = NULL, *confirm_cmd = NULL;
    int trust_peer = 0;
    const char *broadcast_cmd = NULL;
    int sweep = 0, sign = 0;
    unsigned margin = 50, warn_margin = 0, watch = 0;
    const char *alert_cmd = NULL, *sign_cmd = NULL, *bob_pubkey_arg = NULL;
    const char *replicate_cmd = NULL, *metrics_file = NULL;
    unsigned height_max_age = 600, min_depth = 6, window = 0;
    int max_per_ip = DEFAULT_MAX_PER_IP;
    pc_chain chain = PC_CHAIN_MAIN;
    int want_pubkey = 0, once = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        #define NEXT() (++i < argc ? argv[i] : NULL)
        if      (!strcmp(a, "--wif"))       wif_arg = NEXT();
        else if (!strcmp(a, "--listen"))    listen_at = NEXT();
        else if (!strcmp(a, "--height"))    { const char *v = NEXT(); height = v ? (uint32_t)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--state"))     { state_dir = NEXT(); }
        else if (!strcmp(a, "--height-file")) { height_file = NEXT(); }
        else if (!strcmp(a, "--confirm-cmd")) { confirm_cmd = NEXT(); }
        else if (!strcmp(a, "--trust-peer"))  { trust_peer = 1; }
        else if (!strcmp(a, "--broadcast-cmd")) { broadcast_cmd = NEXT(); }
        else if (!strcmp(a, "--sign"))      { sign = 1; }
        else if (!strcmp(a, "--sign-cmd"))  { sign_cmd = NEXT(); }
        else if (!strcmp(a, "--bob-pubkey")) { bob_pubkey_arg = NEXT(); }
        else if (!strcmp(a, "--replicate-cmd")) { replicate_cmd = NEXT(); }
        else if (!strcmp(a, "--metrics-file")) { metrics_file = NEXT(); }
        else if (!strcmp(a, "--sweep"))     { sweep = 1; }
        else if (!strcmp(a, "--sweep-margin")) { const char *v = NEXT(); margin = v ? (unsigned)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--warn-margin")) { const char *v = NEXT(); warn_margin = v ? (unsigned)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--alert-cmd"))  { alert_cmd = NEXT(); }
        else if (!strcmp(a, "--watch"))      { const char *v = NEXT(); watch = v ? (unsigned)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--min-depth"))  { const char *v = NEXT(); min_depth = v ? (unsigned)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--since-window")) { const char *v = NEXT(); window = v ? (unsigned)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--height-max-age")) { const char *v = NEXT(); height_max_age = v ? (unsigned)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--min-slack")) { const char *v = NEXT(); slack  = v ? (uint32_t)strtoul(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--pay-slack")) { const char *v = NEXT(); pay_slack = v ? (uint32_t)strtoul(v, NULL, 10) : 0; pay_slack_set = 1; }
        else if (!strcmp(a, "--max-per-ip")){ const char *v = NEXT(); max_per_ip = v ? (int)strtol(v, NULL, 10) : 0; }
        else if (!strcmp(a, "--testnet"))   chain = PC_CHAIN_TEST;
        else if (!strcmp(a, "--regtest"))   chain = PC_CHAIN_REGTEST;
        else if (!strcmp(a, "--pubkey"))    want_pubkey = 1;
        /* answered here rather than through the usual flow, so it works without
           a key and cannot be made to fail by any other argument */
        else if (!strcmp(a, "--version")) {
            printf("bob %s (koinu %s)\n", PC_VERSION, PC_KOINU_TAG);
            return 0;
        }
        else if (!strcmp(a, "--once"))      once = 1;
        else if (!strcmp(a, "--price")) {
            const char *v = NEXT();
            if (!v || nprices == MAX_ORDERS) { usage(); return 2; }
            prices[nprices++] = v;
        }
        else { usage(); return 2; }
        #undef NEXT
    }
    if (max_per_ip < 0) { usage(); return 2; }

    /* a peer that closes mid-write must not take the process with it */
    signal(SIGPIPE, SIG_IGN);

    /* Keep the key off disk. A core dump of a long-running daemon would carry
       the WIF and the decoded key in the clear, and PR_SET_DUMPABLE also stops
       another user from attaching to read the process memory. Set before the key
       is read and inherited across the per-connection fork. */
    {
        struct rlimit no_core = { 0, 0 };
        setrlimit(RLIMIT_CORE, &no_core);
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    /* A sweep signs nothing and answers nobody: it reads the directory,
       broadcasts what is about to expire, and exits. So it needs no key, which
       is why it comes before --wif is demanded: asking for one would put a key
       on a cron line for no reason. */
    if (sweep) {
        if (!state_dir || !height_file) {
            fprintf(stderr, "bob: --sweep needs --state DIR and --height-file PATH\n");
            return 2;
        }
        /* rebuilding a channel validates both pubkeys, which needs the curve
           context, so this cannot run before it is up. A context that failed to
           come up makes every kw_ec_* call return 0, which is fail-closed but
           surfaces as a parse error three layers down; say what it is. */
        if (!kw_ec_start()) {
            fprintf(stderr, "bob: no curve context\n");
            return 1;
        }
        int srv = 0;
        if (watch) {
            /* Supervised mode: one pass every --watch seconds until a signal,
               so the deadline safety net is a running service rather than a
               cron line that can silently stop being installed. A pass that
               fails (a stale height feed) does not end the loop; the next
               interval retries and the alert has already fired. */
            signal(SIGTERM, on_stop);
            signal(SIGINT,  on_stop);
            printf("sweep    watching %s every %u s\n", state_dir, watch);
            fflush(stdout);
            while (!g_stop) {
                srv = do_sweep(state_dir, height_file, height_max_age,
                               broadcast_cmd, confirm_cmd, min_depth, margin,
                               chain, window, warn_margin, alert_cmd,
                               replicate_cmd, metrics_file);
                for (unsigned s = 0; s < watch && !g_stop; s++) poll(NULL, 0, 1000);
            }
            printf("sweep    stopped\n");
            srv = 0;
        } else {
            srv = do_sweep(state_dir, height_file, height_max_age,
                           broadcast_cmd, confirm_cmd, min_depth, margin, chain,
                           window, warn_margin, alert_cmd, replicate_cmd,
                           metrics_file);
        }
        kw_ec_stop();
        return srv;
    }

    /* The signer half of --sign-cmd. Holds the key, sees no socket: reads a PSBT
       on stdin, adds Bob's signature to input 0, writes the PSBT back. Run it
       where the key lives, reached only by its own Bob over a trusted link. */
    if (sign) {
        if (!wif_arg) { fprintf(stderr, "bob: --sign needs --wif\n"); return 2; }
        char *skey = pc_read_secret_arg(wif_arg);
        if (!skey) { fprintf(stderr, "bob: cannot read --wif\n"); return 2; }
        char *line = NULL;
        size_t cap = 0;
        ssize_t n = getline(&line, &cap, stdin);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' ||
                         line[n - 1] == ' '  || line[n - 1] == '\t')) line[--n] = '\0';
        if (n <= 0) { free(line); pc_secret_free(skey);
                      fprintf(stderr, "bob: no psbt on stdin\n"); return 2; }
        if (!kw_ec_start()) {
            free(line); pc_secret_free(skey);
            fprintf(stderr, "bob: no curve context\n");
            return 1;
        }
        char *signed_psbt = NULL;
        pc_result sr = pc_payment_sign(line, skey, chain, &signed_psbt);
        kw_ec_stop();
        free(line);
        pc_secret_free(skey);
        if (sr != PC_OK || !signed_psbt) { fprintf(stderr, "bob: sign failed\n"); return 1; }
        printf("%s\n", signed_psbt);
        free(signed_psbt);
        return 0;
    }

    /* Two ways to hold the signing key: in this process (--wif), or in a separate
       signer this one drives (--sign-cmd), which keeps the key out of the
       network-facing process entirely. In the second, Bob is given only its
       public key, enough to announce itself and know its payout address. */
    if (sign_cmd) {
        if (wif_arg) {
            fprintf(stderr, "bob: --sign-cmd holds the key elsewhere, so --wif "
                            "does not belong with it\n");
            return 2;
        }
        if (!bob_pubkey_arg) {
            fprintf(stderr, "bob: --sign-cmd needs --bob-pubkey HEX (the key "
                            "stays in the signer)\n");
            return 2;
        }
    } else if (!wif_arg) { usage(); return 2; }

    /* Pull the key out of argv immediately, so it is not sitting in ps for the
       life of the process. In --sign-cmd mode there is no key here at all. */
    char *wif = NULL;
    if (!sign_cmd) {
        wif = pc_read_secret_arg(wif_arg);
        if (!wif) { fprintf(stderr, "bob: cannot read --wif\n"); return 2; }
    }

    int rc = 1;
    if (!kw_ec_start()) { fprintf(stderr, "bob: no curve context\n"); goto done; }

    char bob_pub[PUBKEYHEXLEN], bob_addr[P2PKHLEN];
    if (sign_cmd) {
        snprintf(bob_pub, sizeof(bob_pub), "%s", bob_pubkey_arg);
        if (!pc_identity_pub(bob_pub, chain, bob_addr)) {
            fprintf(stderr, "bob: --bob-pubkey is not a valid compressed pubkey\n");
            goto done;
        }
    } else if (!pc_identity(wif, chain, bob_pub, bob_addr)) {
        fprintf(stderr, "bob: wif would not decode\n");
        goto done;
    }
    if (want_pubkey) { printf("%s\n", bob_pub); rc = 0; goto done; }
    if (nprices == 0) { usage(); goto done; }
    /* A Bob that serves more than one connection and forgets between them
       pays for goods once per reconnection: three sessions on one funding
       output each acked five DOGE and only one of those transactions can
       confirm. --once cannot replay, so it is the only configuration that is
       safe without a place to keep the ratchet. */
    if (!state_dir && !once) {
        fprintf(stderr, "bob: --state DIR is required without --once, or one "
                        "funding output pays for goods once per reconnection\n");
        goto done;
    }
    if (state_dir) {
        struct stat sb;
        if (stat(state_dir, &sb) != 0 || !S_ISDIR(sb.st_mode)) {
            fprintf(stderr, "bob: --state %s is not a directory\n", state_dir);
            goto done;
        }
    }

    /* A payment needs room for the sweep to confirm it, which is less than an
       opening needs. At or above min-slack a channel opens and takes nothing. */
    if (!pay_slack_set) pay_slack = slack / 2;
    if (pay_slack >= slack && slack) {
        fprintf(stderr, "bob: --pay-slack %u has to be below --min-slack %u\n",
                pay_slack, slack);
        goto done;
    }

    /* Same argument as --state, one field over. A number given once is correct
       once, and min-slack is checked against it at every open, so a long-lived
       Bob compares locktimes to a height as old as his uptime. --once cannot
       outlive its own number. */
    if (!height_file && !once) {
        fprintf(stderr, "bob: --height-file PATH is required without --once, or "
                        "min-slack is measured against a height that stops "
                        "being true\n");
        goto done;
    }
    /* --once permits a static number because it cannot outlive one, but the
       margin is still frozen at whatever was typed, and a --once that sits
       waiting for a peer ages exactly like a long-lived one. Say it, since the
       whole reason --height-file exists is that this erodes silently. */
    if (!height_file && once)
        fprintf(stderr, "bob: --height %u is fixed, so --min-slack is measured "
                        "against it however long this waits\n", height);

    /* The same argument again, and the one that costs the most. Without a
       backend nothing consults a chain, so Alice never has to have broadcast
       the funding she hands over: a transaction she built and kept, one she
       double spent, one an earlier close already spent, or one her own refund
       swept all pass every check here, because every check here is arithmetic
       over bytes she supplied. The signatures verify. Bob acks and ships.

       --trust-peer is the opt-out, named for what it actually does rather than
       for the flag it disables. The loopback and protocol tests want it, and so
       does anyone who has some other way to know the funding is real. */
    if (!confirm_cmd && !trust_peer) {
        fprintf(stderr, "bob: --confirm-cmd CMD is required, or nothing checks "
                        "the funding against a chain and an unbroadcast or "
                        "already spent output pays for goods.\n"
                        "     Pass --trust-peer to serve without it.\n");
        goto done;
    }
    if (height == 0 && !height_file) {
        fprintf(stderr, "bob: --height or --height-file is required, since the "
                        "locktime is only meaningful against a height\n");
        goto done;
    }
    if (height_file) {
        const char *why = "";
        uint32_t probe = 0;
        if (!read_height_file(height_file, height_max_age, &probe, &why)) {
            fprintf(stderr, "bob: %s: %s\n", height_file, why);
            goto done;
        }
        printf("height   %u from %s, refused when older than %us\n",
               probe, height_file, height_max_age);
    }

    char host[64] = "127.0.0.1";
    int port = PC_DEFAULT_PORT;
    if (listen_at) {
        port = pc_wire_split(listen_at, host, sizeof(host), PC_DEFAULT_PORT);
        if (port < 0) { fprintf(stderr, "bob: bad --listen\n"); goto done; }
        if (!host[0]) snprintf(host, sizeof(host), "127.0.0.1");
    }
    int lfd = pc_wire_listen(host, port);
    if (lfd < 0) { fprintf(stderr, "bob: cannot listen on %s:%d\n", host, port); goto done; }

    /* Shared before the first fork, so every child bumps the same counters.
       MAP_ANONYMOUS|MAP_SHARED and nothing on disk: the file is written from
       these, it is not the counters themselves. A mapping that cannot be made
       costs the metrics, not the service. */
    if (metrics_file) {
        void *m = mmap(NULL, sizeof(pc_metrics), PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) {
            fprintf(stderr, "bob: no shared page for metrics, serving without them\n");
            metrics_file = NULL;
        } else {
            g_mx = m;
            memset(g_mx, 0, sizeof(*g_mx));
            struct sigaction sa;
            memset(&sa, 0, sizeof(sa));
            sa.sa_handler = on_metrics_tick;
            sigaction(SIGALRM, &sa, NULL);   /* no SA_RESTART: accept() must return */
        }
    }

    printf("paid to  %s\n", bob_addr);
    printf("listening on %s:%d\n\n", host, port);
    fflush(stdout);

    struct { pid_t pid; uint32_t ip; } kids[MAX_CONNS];
    int live = 0;
    do {
        uint32_t peer_ip = 0;
        if (metrics_file) alarm(PC_METRICS_SECONDS);
        int fd = pc_wire_accept(lfd, &peer_ip);

        /* Reap finished children and reclaim their slots, then enforce the
           caps. Reaping here (not via SIG_IGN) is what keeps the counts honest,
           so the caps track connections that are actually live. Above the
           fd check, so an idle Bob still reclaims and still reports. */
        if (!once) {
            pid_t gone;
            while ((gone = waitpid(-1, NULL, WNOHANG)) > 0)
                for (int k = 0; k < live; k++)
                    if (kids[k].pid == gone) { kids[k] = kids[--live]; break; }
        }
        if (metrics_file) write_serve_metrics(metrics_file, live);

        if (fd < 0) continue;

        /* Global cap first: an unbounded fork-per-connection is its own denial
           of service. Then the per-source cap, so one address cannot take every
           slot. Both refuse rather than fork past the limit. */
        if (live >= MAX_CONNS) {
            MX(refused_conns, 1);
            send_reject(fd, "too many connections");
            close(fd);
            continue;
        }
        if (max_per_ip > 0 && peer_ip) {
            int from_ip = 0;
            for (int k = 0; k < live; k++) if (kids[k].ip == peer_ip) from_ip++;
            if (from_ip >= max_per_ip) {
                MX(refused_per_ip, 1);
                send_reject(fd, "too many from one address");
                close(fd);
                continue;
            }
        }

        pid_t pid = fork();
        if (pid < 0) { close(fd); continue; }
        if (pid == 0) {
            close(lfd);
            alarm(0);              /* the parent's refresh timer is not the child's */
            limit_child();
            serve_connection(fd, wif, chain, bob_pub, bob_addr,
                             height, slack, pay_slack, state_dir, height_file,
                             height_max_age, confirm_cmd, min_depth,
                             broadcast_cmd, window, sign_cmd, replicate_cmd,
                             prices, nprices);
            close(fd);
            _exit(0);
        }
        kids[live].pid = pid;
        kids[live].ip  = peer_ip;
        live++;
        MX(connections, 1);
        close(fd);                 /* the child owns it now */
        if (once) { waitpid(pid, NULL, 0); live--; break; }
    } while (1);

    /* --once forks one child and leaves the loop, so without a last write the
       counters that child bumped would never reach the file at all. */
    if (metrics_file) write_serve_metrics(metrics_file, live);

    close(lfd);
    rc = 0;
done:
    pc_secret_free(wif);
    kw_ec_stop();
    return rc;
}
