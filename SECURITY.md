# reporting a vulnerability

mail bluezr@dogecoin.com. encrypt it if it is sensitive, to

    00D7 BCFF 5778 2D5D 91D6  281A 0DC6 4171 D69D 92F4

which is the key every commit in this repository is signed with. that is the
whole fingerprint rather than the long key id, because a 64 bit id is short
enough to collide on purpose and this is the one place that matters. fetch it
from a keyserver or from `https://github.com/xanimo.gpg`, and check it against a
clone rather than against this file:

    git log --show-signature -1

a source archive has no git history, so that check only means anything from a
clone. there is no bounty and no committee. one person reads the mail.

in scope is alice and bob, the library they share, and the wire protocol between
them: anything where bob acks a payment he cannot spend, or alice pays without
being able to recover, or either accepts a transaction no node would mine. koinu
is a separate project and its own report path, and so is dogecoin core, so if a
finding is really about one of those say so and it will get there.

the rest of this is what is already known. it is stated in the README, it is the
design rather than a defect in it, and it is not a finding.

the wire protocol is plaintext and unauthenticated. anyone on the path reads
every amount, address and txid, and an active attacker can substitute the pubkey
bob announces during the handshake. `--peer-pubkey` pins his key and is the only
defence; terminate tls or a tunnel in front of the listener.

bob cannot see a chain. `--confirm-cmd` is what checks the funding against one,
and `--trust-peer` turns that off deliberately, so a bob running with
`--trust-peer` against an untrusted alice is doing what it says on the flag.

and `--confirm-cmd` is only as good as the backend behind it. bob gets one line
back which is a depth and a value, and he checks both and refuses either
missing. he cannot check that the block those came out of is a block, because he
never sees it. a backend that reports an output which is not in the chain makes
bob open a channel against nothing, invoice, verify every payment correctly, ack,
and ship goods for a funding output that does not exist. at the sweep there is
nothing to broadcast, and the merchant has lost the goods outright.

the outpoint itself he does not take on trust. alice sends a funding transaction
rather than an outpoint, and `pc_tx_find_channel_output` works out which output
pays the channel, so the txid, the vout and the value are all facts about a
transaction bob parsed. what the backend adds is the only part he cannot do: that
the chain holds it, buried, unspent.

so the backend must verify that the transactions it scans hash to the merkle
root of the header it trusts, and that the header is on the chain with the most
work. an spv client that parses a block body a peer handed it without that check
is not a chain check, it is a peer check wearing one. if you run `--confirm-cmd`
against something you did not write, that is the question to ask it first. this
is stated here because it is the assumption pc cannot verify and cannot defend
against, not because any particular backend is known to be wrong.

a filter backend carries one more assumption that the merkle and work checks do
not cover, and `--daemon` is a filter backend. koinu checks a filter-header
chain against anchors compiled into chainparams, 648 of them at the pinned
v0.6.0, every 10000 blocks to 6470000 and a last at 6474774, so a peer serving
a different filter set is caught at the first anchor it crosses. above the last
one the base is that peer's word. a peer that omits the block a spend landed in
has bob told the funding is unspent when it is not, which is the direction that
costs him: he opens against an outpoint already gone. the window is the blocks
mined since the tag, so it is narrow on the day a release lands and widens
until the next one, and the chain is always inside it rather than beyond it.
count the table rather than trusting this line: the anchors move every release
and the number above is the one in the koinu the submodule points at.

what makes it tolerable is that `--daemon` points at a kwd the operator runs,
and trusting your own node is the assumption anyway. it stops being tolerable
the moment that kwd is pointed at somebody else's filter server, and the reason
nobody does that today is that there are none to point it at.

for the same reason there is a version floor, which is koinu v0.3.0 or later,
and the reasons are different ones.

v0.2.3 and earlier do not verify that a block's transactions belong to the
header they arrived behind, which is the check the paragraph above says a backend
has to make. without it `--confirm-cmd` is answered by whichever peer served the
block rather than by the chain, and that is the full-loss path: a funding output
that was never mined, goods shipped, nothing to broadcast at the sweep. that is
the one worth upgrading away from.

v0.2.4 fixes it, and also checks the proof of work on the headers `kw outpoint`
syncs, which v0.2.3 did not do on that call. it cannot sync mainnet: an auxpow
parent coinbase carrying a witness hashes wrong, and enough recent mainnet
headers have one that any command checking work stops a few dozen blocks above
the newest anchor. so v0.2.4 is sound and unusable, which is a strange pair and
worth saying rather than rounding to "upgrade".

v0.2.5 fixes both of those on `kw outpoint`, and leaves kwd answering from a
chain whose work it never checked. that is the same gap one release earlier,
moved to the other backend, and kwd is the one `--daemon` runs, which is the
mainnet path here. a peer that serves kwd a worthless chain is a peer answering
`--confirm-cmd` rather than the chain answering it. v0.3.0 checks the work of
every header above the newest anchor, on the startup sync and on each request,
and takes up to three `--node` and keeps the chain with the most work. koinu's
test_kwd covers it; i did not reproduce it here.

so v0.2.5 is sound on the path this does not use and unchecked on the path it
does, which is why the floor is above it.

v0.3.0 also made `kw outpoint --since` and kwd compare the script they were asked
to watch, which they previously did not: they reported an output on its txid and
vout alone. that one does not reach pc, since bob derives the outpoint rather
than being handed it, and `contrib/regtest.sh` asserts the comparison anyway
because `--watch` is in the contract bob relies on.

this repository's history contains commits pinning v0.2.1 through v0.2.5.
building pc at one of those and pointing it at the koinu it names gets you a
funding check that does not do what this file says it does, or one that does and
cannot reach a chain to do it with. `alice --version` and `bob --version` print
the koinu they were built against, which is the quickest way to tell.

`--sign-cmd` hands a signer any input 0 it is given, which makes it an oracle for
the key. it is used and not trusted, since what comes back is re-verified, but it
has to be reachable only by its own bob.

the channel is unidirectional and single-payer, because dogecoin has no segwit
and the funding txid is malleable. that is the shape of the thing, not a gap.

nobody has run this in production. it is tested, fuzzed, checked against the
chain's own signatures, and deployed nowhere.

a good report is the transaction or the bytes, and what you expected instead.
`make check` is 264 checks, 17 attacks and 156 external sighash vectors, so a
case that gets past all of it is worth writing down precisely.
