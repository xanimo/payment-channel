# payment-channel

a unidirectional dogecoin payment channel in c, built on koinu. alice
locks coins in a 2-of-2 p2sh output with a timelocked refund branch, then hands
bob a series of partially signed transactions that each pay him more than the
last. bob holds them and broadcasts only the newest. nothing goes on chain
between the funding and the close, so the payments themselves are free and
instant.

this works on a chain without segwit because the channel is one directional.
bob never has a reason to broadcast an old state, since every old state pays him
less, so there is nothing to revoke and no penalty machinery to get wrong. alice
gets her money back through the `OP_CHECKLOCKTIMEVERIFY` branch if bob
disappears.

    OP_IF <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP <alice> OP_CHECKSIG
    OP_ELSE OP_2 <alice> <bob> OP_2 OP_CHECKMULTISIG OP_ENDIF

each branch is self contained. the if branch gates alice's unilateral refund on
the locktime and needs one signature, the else branch is a plain 2-of-2. closing
the endif after the multisig rather than before it is what keeps them apart:
with a shared tail the refund falls through into a multisig the if branch pushes
no `m` for, so alice's scriptsig has to carry the same signature twice and an
`m` of its own to feed it. both scriptsigs are assembled by hand, because
`OP_IF` means no generic finalizer can classify the script:

    OP_0 <alice sig> <bob sig> OP_0 <redeem script>     cooperative close
    <alice sig> OP_1 <redeem script>                    alice's refund

the trailing push selects the branch. the refund sets `nLockTime` to the
channel's locktime and leaves the input non-final, both of which
`OP_CHECKLOCKTIMEVERIFY` requires, so no node will mine it until the locktime
passes. `contrib/regtest.sh` broadcasts one and checks it confirms and returns
the balance, which is the only thing that makes the recovery path more than a
reading of the script.

## building

the crypto, transactions, psbt and base58 come from koinu, which is a released
static library and a submodule pinned at v0.3.0.

    git submodule update --init --recursive depends/koinu
    make -C depends/koinu
    make check

a pin that moves wants `make -C depends/koinu clean` in front of that build. an
object whose `.c` did not change between the two tags is not rebuilt, and koinu
has at least one with no `.d` file to say which headers it reads, so a struct
that grew a field links two layouts into one archive and `kw` reads the wrong
offsets.

koinu is public, so that fetch needs nothing in particular; a plain `git clone`
of this repo does not attempt it and everything else still builds once `KOINU`
points somewhere. ci does not use the submodule at all, it clones koinu into the
job's own workspace and passes `KOINU` explicitly. both pin the same tag, which
is the whole point of the pin, and the gitlink this repo records is now a commit
anyone can resolve against that remote rather than a hash you have to take on
trust.

the build refuses a koinu that is not at the pinned tag, because whatever
`KOINU` points at is what gets linked and nothing in the output says which
revision that was. a sibling checkout mid-feature builds a different program
than ci does and the failure surfaces as anything at all: this was found as a
link error against an archive someone had rebuilt with sanitizers. set
`KOINU_ANY=1` to build against another revision on purpose, which is what
developing both trees together wants.

    make KOINU=../koinu KOINU_ANY=1 check

this used to build against an unreleased libdogecoin fork and needed nine
patches to do it. those are archived in depends/patches and are no longer part
of the build.

`make check` runs the protocol test and then runs alice against bob over a
socket with a locally minted funding transaction, including a peer that
misbehaves so bob's refusals get exercised rather than only his arithmetic.
`contrib/regtest.sh` does the same against a real regtest node and broadcasts
both transactions this scheme can produce, which is the only thing that proves
either is valid. it passes: the close confirms and pays bob exactly what he was
promised, and the refund confirms and returns the balance to alice.

pick the chain with `--testnet` or `--regtest`. it is not a boolean because
dogecoin regtest shares testnet's p2sh prefix but not its p2pkh one, 0x6f
against 0x71, so testnet parameters against a regtest node print addresses the
node does not recognise even though the scripts are identical. the same reason
the tests' `generatePrivPubKeypair` shim cannot mint a regtest key: it takes a
boolean, and regtest's 0xef wif prefix is neither of the two it can produce.

## running it

bob is told nothing about the channel. he prices the orders he is willing to
sell and learns the rest from the opening psbt: who the channel is between, what
it is worth, and until when. `--price` is what one order costs, so the three
below invoice cumulative totals of 5, 12.5 and 30.

he cannot see the chain, so the height he measures the locktime against is given
to him, and he refuses a channel whose locktime is not at least `--min-slack`
blocks above it, 200 by default. alice can refund once the locktime passes, so a
channel that expires while bob is holding a payment is one he loses.

the same rule holds for every payment and not only the open: the height is read
again each time, a payment inside `--pay-slack` is refused and the session ended,
and with `--confirm-cmd` the funding output is asked for again before bob
countersigns. a funding transaction that is a coinbase is refused, since its
output cannot be spent for 240 blocks and the slack is shorter than that.

`--pay-slack` is half of `--min-slack` unless given, so 100, and bob does not
start with it at or above `--min-slack`. the sweep skips a channel while its
session is live and a session lasts an hour at most, which is about 60 blocks,
so a payment taken at 100 leaves the sweep 40.

200 is chosen against a height file naming a chain that has stopped. the most
such a file is worth is the two hours consensus lets a block be dated ahead of
the clock plus `--height-max-age`, about 130 blocks at a block a minute, so a
slack above that is out of its reach however convincing the file looks. bob also
compares the file against the height the confirmation backend reports and holds
the locktime to whichever chain is higher, which is the better check and only
works when the two are looking at different nodes. the deployment below does not
give that: its feed runs `dogecoin-cli` against the operator's node and its
`--daemon` points at a kwd behind the same one. the slack is what holds there.

that height has to keep being true. `--height N` is correct once, so a process
running for a day compares locktimes to a height a day old and the margin erodes
silently until a channel whose locktime has already passed still looks like it
has room. `--height-file PATH` is re-read for every channel. it holds two
decimal fields, the height and the unix time of the tip that height belongs to,
and it is refused once that tip is older than `--height-max-age` seconds, 600
by default, or once nothing has rewritten the file for as long.

    $ while :; do
          b=$(dogecoin-cli getbestblockhash)
          last=; seen=; [ -e tip.txt ] && read -r last seen < tip.txt
          if [ "$b" != "$last" ]; then
              seen=$(date +%s)
              printf '%s %s\n' "$b" "$seen" > tip.txt
          fi
          h=$(dogecoin-cli getblockheader "$b" \
              | python3 -c 'import json,sys; print(json.load(sys.stdin)["height"])')
          printf '%s %s\n' "$h" "$seen" > height.txt
          sleep 60
      done

the second field is when this loop first saw that tip, by its own clock. it is
not the block's own timestamp. the loop before this one wrote only the height
and ran every minute whatever the node answered, so a node that had lost its
peers produced a file with a brand new mtime holding a height the network had
left behind. the loop after that wrote the block's `time`, which is better and
still wrong: a miner chooses it, consensus takes it two hours ahead of the
clock, and dogecoin retargets every block so a private chain of blocks dated
five minutes apart costs about three blocks of work to keep going. a tip dated
forward reads as fresh for as long as the date says. what no timestamp moves is
when your own node last heard something new, which is what this writes.

it has one blind spot: the first pass has no `tip.txt`, so a node that was
already stalled when the loop started reads as current for one
`--height-max-age`. and it is still one node's word, which is why bob takes a
second opinion from the confirmation backend and holds the locktime to
whichever chain is higher.

he refuses to run without it unless `--once` is given, which cannot outlive its
own number.

`--confirm-cmd` is the only thing that checks the funding against a chain rather
than against alice, so bob refuses to serve without it unless `--trust-peer`
says you have some other reason to believe her. it is the same refusal `--state`
and `--height-file` make, for the same reason: forgetting it costs money and the
program should not start. without it she never has to have broadcast the transaction
she hands him, and a double spend, an earlier close or her own refund all end
the same way: bob ships against something that can never confirm. the command is
split into argv and run with alice's outpoint appended, `CMD --watch ADDR
--outpoint TXID:VOUT`, which is koinu's `kw outpoint` and needs its own `--node`
in front, and has to exit 0 for an unspent confirmed output while printing its
depth and value. bob refuses anything shallower than `--min-depth`, defaulting
to 6, and refuses an output whose on-chain value is not the capacity alice
claimed.

    $ bob --wif $BOB_WIF --listen 127.0.0.1:9876 \
          --min-slack 200 --height-file height.txt --state channels \
          --confirm-cmd "kw outpoint --daemon /run/kwd.sock" --min-depth 6 \
          --since-window 400 --price 5.0

that confirmation has three seconds, which is deliberately under what alice will
wait, so on mainnet it wants `--daemon` and a running `kwd` rather than a `kw`
that syncs for itself. a `kw outpoint` loads the header cache before it speaks to
a peer, and that load is linear in the chain and paid again on every single
call. measured on mainnet at 6.4M headers it has been a second of it, then a few
hundred milliseconds once koinu made the path faster, with the warm answer on
top landing in the low seconds against one `--node` and higher against seed
peers. the figures move and the shape does not: the budget is fixed, the load is
not, and the margin is small enough on a fast machine with a warm cache that
anything going wrong spends it. kwd pays that load once at startup and holds the
chain resident, which is what it is for. measure your own rather than trusting
either number here.

so `--daemon` is the mainnet path, and it has a prerequisite that is not optional
and is not a footnote: a dogecoin node you run yourself, with

    blockfilterindex=1
    peerblockfilters=1

kwd takes `--filters` and syncs a bip158 filter cache at startup, and exits
without one. the public network does not serve them. probing every address
dogecoin's dns seeds hand out, 47 answered the handshake and one advertised
`NODE_COMPACT_FILTERS`, and that one was this network's own node, so no
third-party peer in the set serves filters at all. the rest are `services 0x5`,
network and bloom, mostly 1.14.9. so you cannot point kwd at a peer you found;
there is nothing to find. `contrib/probe-filters.py` is that probe, so take the
number yourself rather than believing this paragraph.

`-blockfilterindex` is incompatible with pruning and the index costs disk on top
of the chain. the filter cache is also kwd's, not bob's, so it is sized and
written by kwd's unit.

kwd binds its socket 0600 with no group or mode option, so bob has to run as the
user kwd runs as. both shipped units say `User=bob`, which means kwd runs as bob
too, or the confirm gets a permission denied on every open.

without a node of your own the mainnet options are worse rather than different:
a `kw outpoint` that syncs for itself is over bob's budget and over his
address-space cap, both below, and `--spv` downloads whole blocks, which no
per-open call can do. that is the constraint, not a preference.

    --confirm-cmd "kw outpoint --headers hdrs --node NODE"

is the form without a daemon and it suits regtest or a short chain, which is a
narrower claim than it reads. on mainnet it does not fit inside a serving bob at
all. bob caps each connection child at 512MB of address space and that rlimit is
inherited through the fork and the exec, so it bounds the backend too, while a
`kw` that loads a header store for itself wants 112 bytes a header, which is
684MB at 6.4M. so this form does not fail slowly there, it fails on the first
allocation, and it fails on every open.

the trap is that it works when you test it. `limit_child` is the connection
child's, and `bob --sweep` runs in the main process with no cap, so the same
`--confirm-cmd` answers correctly by hand and under a sweep pass and refuses
everything under a serving bob, on one machine against one cache. bob's own
message is "confirmation backend failed"; `kw` says why on bob's stderr, which is
the journal under the packaged unit.

raising the cap would weaken the bound on all 64 children to suit a backend the
recommended configuration does not run, and exempting the backend would exempt
the signer with it, since both go through `pc_run_backend`. so the answer is that
this form belongs outside a serving bob: on a short chain, under `bob --sweep`,
or by hand. a serving bob on mainnet wants `--daemon`, where the resident chain
is kwd's and sized by kwd's own unit.

without `--headers` at all there is no cache to resume from and no path for the
parallel fill, so every call syncs from genesis: not slow once, slow always.

at the pinned v0.3.0 that fallback does start from nothing, so the first call
against a fresh cache is slow rather than refused. at v0.2.5 it could not: a `kw
outpoint` given an empty header store dropped every peer it asked and returned
having synced no chain, which failed closed, so bob refused the open instead of
accepting one he had not checked. `--daemon` never had the problem because kwd
syncs at startup and an empty store there is a daemon that does not come up
rather than an open that does not confirm.

`--since-window N` appends `--since HEIGHT` to that command so a height bounded
backend only scans from there to the tip rather than the whole chain. a first
open has no better guess than the current height minus `N`, so `N` has to cover
how far back the funding might be and no further, since too recent a start gets
"not in the scanned range" and is refused. once a channel confirms bob records
the funding block in its state file and asks from there exactly, so the guess
only ever costs the first question.

it is off by default because a backend that scans whatever cache it has needs no
bound. a bare `kw outpoint --headers` takes `--since` either way at the pinned
v0.3.0, with or without `--cf` and `--filters`, downloading the blocks in the
range when no peer serves filters for it.

the daemon path is the other way round and requires it. `kw outpoint --daemon`
refuses with "--daemon needs --since HEIGHT" and exits 2 before it opens the
socket, and bob reads any status that is not 0, 3 or 4 as "confirmation backend
failed" and refuses the open. so a `--confirm-cmd` using `--daemon` wants
`--since-window` set, and without it every open is refused.

`contrib/regtest.sh` checks that path against a real chain when `KW` points at a
built backend, covering an unconfirmed output, a buried one and one a close
already spent. without `KW` it says it skipped rather than passing quietly. ci
clones the backend publicly, with a read-only deploy key in `KOINU_DEPLOY_KEY`
still wired as a fallback from when that repository was private. a stub is
enough to check what bob does with an answer
and useless for checking that the question is right.

`--broadcast-cmd` hands the close to the chain instead of printing it for
someone to relay, which is the window alice's refund is racing and the one place
a funding output can be spent out from under a transaction bob is still holding.
it runs after alice has been answered, so it is not inside her read budget, and
it re-checks the funding first and says so loudly if it has gone. the contract
is koinu's `kw send`, which needs `--yes` because it refuses a non-interactive
broadcast without it, takes the hex on stdin and reports no reject rather
than claiming acceptance, since p2p has no positive acknowledgement.

    --broadcast-cmd "kw send --node NODE --yes"

both are run with execvp and no shell, since the txid on that line came off the
wire, and the confirmation has three seconds to answer. the split honours single
quotes, double quotes and backslash, so a backend somewhere with a space in the
path can still be named; nothing else about a shell is there, no expansion and
no operators. an unterminated quote or a trailing backslash fails the exec
rather than guessing.

    --confirm-cmd "'/opt/my tools/kw' outpoint --node NODE"

a session that ends without a close leaves the payment in its state file and
nothing broadcasts it, so if alice pays and walks away the locktime arrives and
her refund takes back the money and the goods with it. `bob --sweep` is one pass
over the state directory that broadcasts anything within `--sweep-margin` blocks
of its locktime and retires it. it skips a channel a live session is holding,
and retires without sending when the funding output has gone rather than
broadcasting something that cannot confirm. it signs nothing, so it needs no
key.

a missed sweep is lost principal, so it runs as a service rather than a cron
line that can quietly stop being installed. `--watch SEC` loops the pass every
SEC seconds and stops cleanly on SIGTERM, which is what `contrib/bob-sweep.service`
runs. `--warn-margin N` reports a channel N blocks from its locktime before it is
due, `--alert-cmd CMD` is run as `CMD "<reason>"` when one is approaching or a
funding is undetermined or the height feed goes stale, and every pass prints a
`sweep-status` line carrying the counts and `at_risk_koinu`, the money bob is
holding that the chain has not yet made final, for a monitor to scrape:

    $ bob --sweep --state channels --height-file height.txt --watch 60 \
          --broadcast-cmd "kw send --node NODE --yes" \
          --confirm-cmd "kw outpoint --daemon /run/kwd.sock" --since-window 400 \
          --sweep-margin 50 --warn-margin 200 --alert-cmd "notify-ops"

the margin is a margin rather than a deadline. sweeping early costs a customer
the rest of the channel; sweeping late costs bob the payment.

a broadcast is recorded, not treated as finished. `kw send` reports no reject
rather than acceptance, because p2p has no positive acknowledgement, so a peer
may never relay a transaction and a mempool may drop it later. the sweep sends
again on the next pass while the outpoint is still unspent and retires the
channel only once the chain shows it spent, which is what confirmation looks
like from outside. without a `--confirm-cmd` nothing can ever say more, so it
retires on the send and says so.

`--state` is where the channel lives between connections. bob serves each one in
its own process, so without it the running total starts at zero every time and
one funding output pays for goods once per reconnection: three sessions naming
the same outpoint each get shipped and only one of those transactions can ever
confirm. he refuses to run without it unless `--once` is given, which cannot
replay. one file per outpoint, locked for the life of a session, written to a
temporary and renamed, so a crash mid-payment leaves the previous total rather
than half of a new one.

    $ mkdir -p channels
    $ bob --wif $BOB_WIF --listen 127.0.0.1:9876 --trust-peer --once \
          --height 5100000 --min-slack 200 --state channels \
          --price 5.0 --price 7.5 --price 17.5

`--trust-peer` and `--once` are what make this a demo rather than a deployment:
without a backend nothing checks the funding against a chain, and `--height` is
a number that stops being true. the form to actually run is at the top of this
section and in `contrib/bob.service`.

alice prints the address, funds it, then pays what she is invoiced up to
`--max`. wait for the funding to confirm before paying: without segwit the
funding txid is malleable, and a payment signed against an unconfirmed one
points at an outpoint that can cease to exist.

    $ alice --wif $ALICE_WIF --peer-pubkey $BOB_PUB --locktime 5200000 --address
    $ alice --wif $ALICE_WIF --peer-pubkey $BOB_PUB --locktime 5200000 \
            --funding-tx @funding.hex --max 100.0 \
            --connect 127.0.0.1:9876 --close

she is handed the funding transaction rather than an outpoint and works out
which of its outputs pays the channel herself. `--peer-pubkey` pins bob's key;
without it she trusts whatever he announces, and the transport is plain tcp in
the clear. both take `--pubkey` to print their own key. see doc/PROTOCOL.md for
the wire format.

alice pays a flat `--fee` which defaults to 1.0 doge. `--feerate` sizes it from
a rate in doge/kB instead, and `--feerate-cmd` runs a command for that rate, so
a node's own estimate drives it:

    $ alice --wif $ALICE_WIF --peer-pubkey $BOB_PUB --locktime 5200000 \
            --funding-tx @funding.hex --max 100.0 \
            --feerate-cmd 'dogecoin-cli estimatefee 6' \
            --connect 127.0.0.1:9876 --close

the rate is applied to 400 bytes which is what a payment serializes to, since
the real size is not known until bob countersigns, and the result never falls
under the policy floor of 0.00400000 doge. `estimatefee` prints -1 when it has
too little history to answer, and that, a failing command or an unparseable
line all fall back to the floor rather than block a close alice needs to make.
the fee she settles on is printed on stderr. it sizes the refund below the same
way, where paying the current network rate is what a time-critical unilateral
close wants.

there is a ceiling as well as a floor, and it is dogecoin core's:
`DEFAULT_TRANSACTION_MAXFEE`, which is 100 doge. a node rejects anything paying
more than that as `absurdly-high-fee`, and `sendrawtransaction` applies it
unless told `allowhighfees`, so a fee over it is not merely wasteful but a
transaction the normal broadcast path refuses. alice will not build one and bob
will not countersign one, which is the same check the floor makes at the other
end. `--max-fee` moves alice's ceiling for someone who means it; bob holds to
the default on his own, so raising it only carries a refund she broadcasts
herself. the cap is absolute rather than proportional because core's is, so it
refuses 500 doge to move 1 doge and has nothing to say about 50.

between the floor and that cap is a wide band where a fee is legal, relayable
and still absurd for the channel paying it, so alice reports the fee as a share
of the channel once it passes a tenth of it. she reports and does not refuse,
because the transaction most likely to trip it is the refund, which has to
confirm before its locktime or the balance is lost, and a nearly drained
channel is where the share looks worst. refusing there would spend the balance
to save the fee.

alice reads the closing transaction before she prints it, with the same check
bob makes: it spends this funding outpoint, pays him exactly what was agreed,
stays inside the capacity, carries two signatures that verify, and is one a
default node would mine. bob cannot forge one, since it carries her signature
over a digest he cannot produce without her key, so nothing is lost either way.
it is still the one thing she takes from him and puts in front of someone as an
instruction to broadcast, and she holds everything needed to check it.

if bob stops answering, alice takes the money back through the timelocked
branch. it needs no peer, which is the situation it is for, and the transaction
it prints is worthless to anyone until the locktime passes.

    $ alice --wif $ALICE_WIF --peer-pubkey $BOB_PUB --locktime 5200000 \
            --funding-tx @funding.hex --refund

## what bob checks

at the opening he checks that the redeem script names his own key, that the
transaction travelling beside the psbt really pays that script, and that the
locktime clears the height he was given by `--min-slack`. the capacity is what
he reads off the funding output, not what he is told it is worth.

every payment is countersigned and then parsed before it counts. bob's signature
never leaves his process, so assembling the transaction first is free, and it is
the only way to see the outpoint and the amounts. src/txcheck.c parses the
serialized transaction itself rather than calling koinu's `kw_tx_parse`, since
the checks run over the same bytes the digest is computed on and need the exact
scriptsig byte range to splice the script code in. under libdogecoin there was
no choice: `dogecoin_tx` was opaque and no psbt accessor reported an input's
prevout or an output's value.

a payment is money only if it spends the funding outpoint bob confirmed, pays
bob exactly what was claimed, spends no more than the capacity, and pays him
strictly more than the previous one. exactly rather than at least, so the
ratchet records the transaction bob is holding rather than the smaller number
it was described by.

being addressed correctly is not the same as being spendable, so it also has to
carry two signatures that verify, pay a large enough fee, carry no dust, and be
final. a non-zero locktime or a sequence under `0xffffffff` is a transaction no
node will mine yet, and neither field is constrained by the script, since the
else branch never executes `OP_CHECKLOCKTIMEVERIFY`.

all of that is calibrated to a node running default policy. `-blockmintxfee`,
`-dustlimit` and `-harddustlimit` are all settable, so on a network configured
otherwise these checks are confidently wrong in one direction or the other:
too strict and bob refuses payments that would have been mined, too loose and he
ships against one that will not be. what bob guarantees is "this would be
accepted and mined by a default node", not "this will be mined".

the fee is measured against the floor a miner uses, `DEFAULT_BLOCK_MIN_TX_FEE`,
not the one a relay uses. they differ by ten times, so checking only the relay
floor accepts a payment that propagates, sits in mempools and is never mined,
which is the same failure as not checking and harder to notice. an output under
`DEFAULT_HARD_DUST_LIMIT` makes the whole transaction non-standard, so one dusty
change output would leave bob's newest state worthless and send him back to an
older one, and an output under the soft limit adds a full soft limit to the fee
the transaction owes.

the digest is checked against 156 signatures pc did not produce, in
`test/sighash_vectors`: six transactions dogecoin core's own `tx_valid.json`
asserts are valid, and 150 confirmed mainnet spends read straight out of
`blk*.dat`. 100 of those are p2pkh and 50 are p2sh, which is the shape the
channel itself uses, so the redeem-script script code pc computes over is
covered by the chain and not only by pc's own tests. every signature a vector
carries has to verify, so a 2-of-2 is two answers rather than one. the second set is the useful one, since the whole network already
validated those signatures against the digest consensus really uses, so a
digest that differs anywhere fails to verify and cannot pass by coincidence.
flipping one byte of the preimage takes it to 0/156. both files are checked in,
so the test needs no node and no network.

the sighash those signatures are checked against is computed in src/txcheck.c
too. koinu's `kw_tx_signature` computes the same digest and pc signs through it,
so this is a second, independent implementation of a consensus-critical digest.
bob's own signature is verified alongside alice's to keep the two from drifting:
his came from koinu's signer, so if they ever stop agreeing the honest path
fails on the next payment rather than a forgery passing quietly.

## deployment

bob is a merchant daemon, so most of what keeps him safe is around the code
rather than in it.

pass the key as `--wif @path` or `--wif -`, never as a bare argument: a key on
the command line sits in `ps` and the shell history for any local user to read.
the file should be mode 0600, and alice takes the same forms. once read, the key
is `mlock`ed so it never reaches swap and is wiped on exit, bob disables core
dumps and marks itself non-dumpable so a crash or another user cannot capture
it, and the decoded key is cleared after each signature. a low `RLIMIT_MEMLOCK`
makes the lock fail, and bob says so on stderr rather than running as though the
key were protected.

to keep the key out of the network-facing process entirely, run bob with
`--sign-cmd CMD --bob-pubkey HEX` and no `--wif`: it is given only the public
key, and each payment's psbt is piped to CMD, which holds the private key, signs
input 0, and returns the signed psbt. bob assembles and re-verifies the result,
so the signer is used rather than trusted: a signer that returns the wrong thing
fails `pc_tx_verify_payment` rather than being broadcast. `bob --sign --wif @key`
is a signer that speaks this contract, meant to run where the key lives (a
hardened host, an hsm wrapper) reachable only by its own bob, since to anything
that can reach it the signer is an oracle for the key.

    $ bob --sign-cmd "ssh signer bob --sign --wif @/etc/pc/bob.wif" \
          --bob-pubkey 02ab... --listen 127.0.0.1:9876 --state channels \
          --height-file height.txt --min-depth 6 \
          --confirm-cmd "kw outpoint --daemon /run/kwd.sock" --since-window 400 \
          --price 5.0

a payment is one fsync to one local file, so a disk lost between the payment and
the sweep is the payment lost. `--replicate-cmd CMD` closes that: after each
payment and close is saved and before it is acked, `CMD <state-file>` is run, so
the payment reaches a second place before Bob answers for it, and a non-zero exit
fails the ack to a retry rather than shipping against one disk. it runs inside
the payer's read budget, so the replica has to be quick (a second local disk, a
fast link); a slow one times out, which fails closed. the sweep replicates its
own writes too, best effort: it broadcasts first, so a replica that is briefly
unreachable warns and is caught up on the next pass rather than holding the
transaction back.

    --replicate-cmd "cp -t /mnt/mirror"   # or rsync, an object-store put, ...

`--metrics-file` works in both modes and they are not the same numbers: the
sweep writes `pc_sweep_*`, a serving bob writes `pc_serve_*`, and each rewrites
the whole file it is given. point them at one path and a scraper watches each
set disappear and come back, which for a counter is a reset rather than two
programs. give them a file each.

losing the primary is doc/RUNBOOK.md. there is no restore step: the sweep
rebuilds each channel from the file alone, so a replica directory is already a
working primary and `bob --sweep --state /replica` is the whole failover.
`test/failover.sh` destroys a primary holding a payment and recovers the money
from the replica, so the runbook describes something that passes rather than
something that should work.

do not put the listen port on the open internet. the wire protocol is plaintext
and unauthenticated, so anyone on the path reads every amount, address and txid,
and an active man in the middle can substitute the announced pubkey during the
handshake and stand up a channel to a key it controls. terminate tls or a tunnel
(wireguard, ssh, tor) in front of bob and keep `--listen` on loopback.
`contrib/bob.service` runs him that way, unprivileged and sandboxed, with the key
read from a file.

`--listen` and `--connect` are ipv4 only, an address and a port split on the
last colon, so a tunnel terminating on `127.0.0.1` is the intended shape and a
bracketed ipv6 literal is not parsed.

a held payment is not a confirmed one. bob cannot see the chain, so
`paid ... koinu held` means the transaction verifies, not that the funding output
exists or is buried, so do not release goods against it: wait until the funding
transaction and the close are both confirmed. this is the one thing that actually
loses money, and no amount of transport hardening changes it.

each connection is served in its own process, capped at 64 live children with at
most `--max-per-ip` (16 by default) from any one source, so a single peer cannot
stall or starve the rest and a runaway child is bounded by an address-space and
cpu rlimit. behind a tunnel every peer shares the tunnel's address, so set
`--max-per-ip 0` there and bound connections at the firewall instead. a
distributed flood still wants a firewall connlimit, since the caps here are not a
substitute for one.
