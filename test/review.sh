#!/usr/bin/env bash
# Cases from an outside review. Each one fails until the thing it names is
# changed, so this is not part of make check: run it with make review.
#
# Offline, with the same stub backends test/sweep.sh uses.
set -u

cd "$(dirname "$0")/.."
PORT=${PORT:-19911}
LOCKTIME=${LOCKTIME:-300000}

for b in alice bob test/mkfunding; do
    [ -x "$b" ] || { echo "build first: make review" >&2; exit 1; }
done

WORK=$(mktemp -d)
BOB_PID=
trap 'rm -rf "$WORK"; [ -n "$BOB_PID" ] && kill "$BOB_PID" 2>/dev/null || true' EXIT
mkdir -p "$WORK/state"
fail=0
say() { printf "  %-58s %s\n" "$1" "$2"; }
check() { if [ "$2" = yes ]; then say "$1" yes; else say "$1" NO; fail=$((fail + 1)); fi; }

read -r ALICE_WIF ALICE_ADDR < <(./test/mkfunding --keys)
read -r BOB_WIF   _          < <(./test/mkfunding --keys)
BOB_PUB=$(./bob --wif "$BOB_WIF" --pubkey)
CHANNEL=$(./alice --wif "$ALICE_WIF" --peer-pubkey "$BOB_PUB" \
                  --locktime "$LOCKTIME" --address)
read -r FUNDING_HEX _ _ < <(./test/mkfunding "$CHANNEL" "$ALICE_ADDR" 100.0)
printf '%s' "$FUNDING_HEX" > "$WORK/funding.hex"

cat > "$WORK/confirm" <<'STUB'
#!/usr/bin/env bash
case "$(cat "$CONFIRM_ANSWER")" in
  ok)     echo "unspent height 900 depth 100 value 10000000000 koinu"; exit 0 ;;
  broken) echo "cannot reach daemon" >&2; exit 1 ;;
esac
STUB
cat > "$WORK/send" <<'SEND'
#!/usr/bin/env bash
read -r hex
[ ${#hex} -gt 100 ] || { echo "no transaction on stdin" >&2; exit 1; }
echo "broadcast: ${hex:0:64} (no reject)"
printf '%s\n' "${hex:0:64}" >> "$SENT_LOG"
SEND
chmod +x "$WORK/confirm" "$WORK/send"
export CONFIRM_ANSWER="$WORK/answer" SENT_LOG="$WORK/sent"

serve() {   # port, extra bob arguments...
    local port=$1; shift
    ./bob --wif "$BOB_WIF" --listen "127.0.0.1:$port" --trust-peer --min-slack 100 \
          --height-file "$WORK/height" "$@" --price 5.0 > "$WORK/bob.log" 2>&1 &
    BOB_PID=$!
    for _ in $(seq 1 100); do
        grep -q "listening" "$WORK/bob.log" 2>/dev/null && break
        sleep 0.1
    done
}
stop() { kill "$BOB_PID" 2>/dev/null || true; wait "$BOB_PID" 2>/dev/null || true; BOB_PID=; }

echo "a channel that is due, and a backend that cannot answer:"
printf '1000 %s\n' "$(date +%s)" > "$WORK/height"
serve "$PORT" --state "$WORK/state"
./alice --wif "$ALICE_WIF" --peer-pubkey "$BOB_PUB" --locktime "$LOCKTIME" \
        --funding-tx "@$WORK/funding.hex" --connect "127.0.0.1:$PORT" \
        --max 100.0 > "$WORK/alice.log" 2>&1 || true
stop
sweep() {
    : > "$SENT_LOG"
    ./bob --sweep --state "$WORK/state" --height-file "$WORK/height" \
          --broadcast-cmd "$WORK/send" --confirm-cmd "$WORK/confirm" \
          --sweep-margin 50 > "$WORK/sweep.log" 2>&1 || true
}
cp "$WORK"/state/*.channel "$WORK/pristine"
printf '%s %s\n' $((LOCKTIME - 10)) "$(date +%s)" > "$WORK/height"       # ten blocks from the refund
echo ok > "$CONFIRM_ANSWER"; sweep
check "control: the backend answers, the payment is broadcast" \
      "$([ -s "$SENT_LOG" ] && echo yes || echo no)"
cp "$WORK/pristine" "$WORK"/state/*.channel
echo broken > "$CONFIRM_ANSWER"; sweep
check "the backend cannot answer, the payment is still broadcast" \
      "$([ -s "$SENT_LOG" ] && echo yes || echo no)"
grep -E '^sweep +[0-9a-f]{64}' "$WORK/sweep.log" | sed 's/^/      bob said: /' | cut -c1-150

echo "a funding transaction with 34 inputs:"
# the fabricated funding has one input; repeat it under 34 different txids
F=$FUNDING_HEX
MANY="${F:0:8}22"
for i in $(seq 1 34); do MANY="$MANY$(printf '%02x' "$i")${F:12:80}"; done
MANY="$MANY${F:92}"
printf '%s' "$MANY" > "$WORK/many.hex"
printf '1000 %s\n' "$(date +%s)" > "$WORK/height"
serve "$((PORT + 1))" --once
./alice --wif "$ALICE_WIF" --peer-pubkey "$BOB_PUB" --locktime "$LOCKTIME" \
        --funding-tx "@$WORK/many.hex" --connect "127.0.0.1:$((PORT + 1))" \
        --max 100.0 > "$WORK/alice.log" 2>&1 || true
stop
OPENED=$(grep -q '^accepted' "$WORK/alice.log" && echo yes || echo no)
PAID=$(grep -q '^paid ' "$WORK/alice.log" && echo yes || echo no)
check "bob takes the opening only if alice can then pay on it" \
      "$([ "$OPENED" = no ] || [ "$PAID" = yes ] && echo yes || echo no)"
grep -E '^alice:' "$WORK/alice.log" | head -1 | sed 's/^/      /'

echo "a customer who thinks for six seconds:"
serve "$((PORT + 2))" --once
ANSWER=
if exec 3<>"/dev/tcp/127.0.0.1/$((PORT + 2))"; then
    printf '{"type":"request","psbt":"01"}\n' >&3
    read -r -t 3 _ <&3 || true
    sleep 6
    printf '{"type":"request","psbt":"01"}\n' >&3 2>/dev/null || true
    read -r -t 3 ANSWER <&3 || true
    exec 3<&- 3>&-
fi
stop
check "doc/PROTOCOL.md gives a peer thirty seconds, and bob does too" \
      "$(echo "$ANSWER" | grep -q announce && echo yes || echo no)"

# From a second pass of the same review. pc_tx_find_channel_output is what tells
# alice which output of the funding pays the channel, and alice --refund asks it
# before she builds her unilateral close. Its bounds are the opening's: at most
# KW_TX_MAX_IN inputs since c60201f, and at most PC_MAX_OUTPUTS outputs since
# before that. A funding outside them is refused with "does not pay", and by
# then it is on chain, so the refund is the one thing she still needs.
echo "the refund, for a funding the opening would refuse:"
refund() {   # funding hex file
    ./alice --wif "$ALICE_WIF" --peer-pubkey "$BOB_PUB" --locktime "$LOCKTIME" \
            --refund --funding-tx "@$1" 2>"$WORK/refund.err" | grep -cE '^[0-9a-f]{100,}$' || true
}
check "control: a funding with one input and two outputs refunds" \
      "$([ "$(refund "$WORK/funding.hex")" = 1 ] && echo yes || echo no)"
check "a funding with 34 inputs refunds" \
      "$([ "$(refund "$WORK/many.hex")" = 1 ] && echo yes || echo no)"
sed 's/^/      /' "$WORK/refund.err" | head -1
# the same funding with sixteen more outputs before its locktime, eighteen in
# all: the shape of a batch payout that happens to pay the channel
WIDE="${F:0:92}12${F:94:$(( ${#F} - 102 ))}"
for i in $(seq 1 16); do
    WIDE="$WIDE$(printf '00e1f50500000000%s%02x%s' 1976a914 "$i" 0000000000000000000000000000000000000088ac)"
done
WIDE="$WIDE${F:$(( ${#F} - 8 ))}"
printf '%s' "$WIDE" > "$WORK/wide.hex"
[ "${F:92:2}" = 02 ] || { echo "  the fabricated funding does not have two outputs; fix this case" >&2; fail=$((fail + 1)); }
check "a funding with 18 outputs refunds" \
      "$([ "$(refund "$WORK/wide.hex")" = 1 ] && echo yes || echo no)"
sed 's/^/      /' "$WORK/refund.err" | head -1

# From a third pass. Since 0797453 the opening bounds a funding by 256 inputs and
# leaves its size to "the field", which is PC_MAX_PSBT_HEX: 8192 bytes of psbt.
# Three psbts are held in that many bytes and each carries the whole funding:
# the opening, the payment, which adds two outputs and alice's signature, and
# with --sign-cmd the one the signer hands back, which adds bob's. So the size
# the opening fits is larger than the size a payment fits, and a funding
# between the two opens a channel nobody can pay on. In gathered coins that is
# 53 ordinary inputs, and 52 when bob's key is in a signer.
echo "a funding transaction near the size of the field:"
sized() {   # how many 41-byte inputs -> $WORK/sized.hex
    local hex="${F:0:8}$(printf '%02x' "$1")" i
    for i in $(seq 1 "$1"); do hex="$hex$(printf '%02x' "$i")${F:12:80}"; done
    printf '%s' "$hex${F:92}" > "$WORK/sized.hex"
}
opens_and_pays() {   # port
    ./alice --wif "$ALICE_WIF" --peer-pubkey "$BOB_PUB" --locktime "$LOCKTIME" \
            --funding-tx "@$WORK/sized.hex" --connect "127.0.0.1:$1" \
            --max 100.0 > "$WORK/alice.log" 2>&1 || true
    stop
    OPENED=$(grep -q '^accepted' "$WORK/alice.log" && echo yes || echo no)
    PAID=$(grep -q '^paid ' "$WORK/alice.log" && echo yes || echo no)
    [ "$OPENED" = no ] || [ "$PAID" = yes ] && echo yes || echo no
}
printf '1000 %s\n' "$(date +%s)" > "$WORK/height"
sized 185
serve "$((PORT + 3))" --once
check "control: 185 inputs, $(( $(wc -c < "$WORK/sized.hex") / 2 )) bytes, opens and is paid on" \
      "$(R=$(opens_and_pays "$((PORT + 3))"); [ "$R" = yes ] && grep -q '^paid ' "$WORK/alice.log" && echo yes || echo no)"
sized 190
serve "$((PORT + 4))" --once
check "190 inputs, $(( $(wc -c < "$WORK/sized.hex") / 2 )) bytes: opened only if payable" \
      "$(opens_and_pays "$((PORT + 4))")"
grep -E '^alice:' "$WORK/alice.log" | head -1 | sed 's/^/      /'
# the same question with the key in a signer, three inputs smaller
printf '%s\n' "$BOB_WIF" > "$WORK/bob.wif"; chmod 600 "$WORK/bob.wif"
printf '#!/usr/bin/env bash\nexec %s/bob --sign --wif @%s\n' "$PWD" "$WORK/bob.wif" > "$WORK/signer"
chmod +x "$WORK/signer"
sized 187
./bob --sign-cmd "$WORK/signer" --bob-pubkey "$BOB_PUB" --listen "127.0.0.1:$((PORT + 5))" \
      --trust-peer --min-slack 100 --height-file "$WORK/height" --once --price 5.0 > "$WORK/bob.log" 2>&1 &
BOB_PID=$!
for _ in $(seq 1 100); do grep -q "listening" "$WORK/bob.log" 2>/dev/null && break; sleep 0.1; done
check "187 inputs, $(( $(wc -c < "$WORK/sized.hex") / 2 )) bytes, --sign-cmd: the same" \
      "$(opens_and_pays "$((PORT + 5))")"
grep -E '^alice:' "$WORK/alice.log" | head -1 | sed 's/^/      /'

# From a fourth pass. Since 510ea3a the height file carries the tip's time and
# its age is measured against that, which is the block's own timestamp: the
# miner's to write, and dogecoin core takes one up to two hours ahead. A node
# that stalls on a block dated ahead is believed until that date has passed and
# --height-max-age more, 113 to 128 minutes after the block with the defaults,
# and --min-slack is 100. The backend that confirms the funding is a second
# account of the chain that bob already asks at every opening: it answers with
# the funding's height and its depth, and its tip is one less than their sum.
cat > "$WORK/confirm_at" <<'STUB'
#!/usr/bin/env bash
echo "unspent height $CONFIRM_HEIGHT depth $CONFIRM_DEPTH value 10000000000 koinu"
STUB
chmod +x "$WORK/confirm_at"
opens_against() {   # port, the funding's height, its depth
    CONFIRM_HEIGHT=$2 CONFIRM_DEPTH=$3 ./bob --wif "$BOB_WIF" --listen "127.0.0.1:$1" \
          --confirm-cmd "$WORK/confirm_at" --min-depth 6 --min-slack 100 \
          --height-file "$WORK/height" --once --price 5.0 > "$WORK/bob.log" 2>&1 &
    BOB_PID=$!
    for _ in $(seq 1 100); do grep -q "listening" "$WORK/bob.log" 2>/dev/null && break; sleep 0.1; done
    ./alice --wif "$ALICE_WIF" --peer-pubkey "$BOB_PUB" --locktime "$LOCKTIME" \
            --funding-tx "@$WORK/funding.hex" --connect "127.0.0.1:$1" \
            --max 100.0 > "$WORK/alice.log" 2>&1 || true
    stop
    grep -q '^accepted' "$WORK/alice.log" && echo yes || echo no
}
echo "a height file behind the chain the confirm backend is on:"
# the file is fresh and says the locktime is 200 blocks off
printf '%s %s\n' $((LOCKTIME - 200)) "$(date +%s)" > "$WORK/height"
check "control: the backend's tip is the file's height, opens" \
      "$(opens_against "$((PORT + 6))" $((LOCKTIME - 220)) 21)"
# the backend's tip is ten blocks past the locktime
check "the backend's tip is past the locktime: refused" \
      "$([ "$(opens_against "$((PORT + 7))" $((LOCKTIME - 10)) 21)" = no ] && echo yes || echo no)"
grep -E '^alice:' "$WORK/alice.log" | head -1 | sed 's/^/      /'
# and fifty short of it, which is inside the slack
check "the backend's tip is inside the slack: refused" \
      "$([ "$(opens_against "$((PORT + 8))" $((LOCKTIME - 70)) 21)" = no ] && echo yes || echo no)"
grep -E '^alice:' "$WORK/alice.log" | head -1 | sed 's/^/      /'

echo
if [ "$fail" -eq 0 ]; then echo "review ok"; else echo "review: $fail of these do not hold"; exit 1; fi
