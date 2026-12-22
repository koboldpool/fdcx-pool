#!/usr/bin/env python3
"""PPLNS payouts for fdcx-pool (FDCX). Adapted from coins/aura/payout.py.

Credits a pool block once it is --confirmations deep (default 101: FDCX coinbases can be spent after 100 blocks, the
wallet counts them spendable at depth 101), still the block at its height on our node, and its coinbase pays the pool
wallet (gettransaction: generated). The split is over the last --window x block work of PPLNS shares; the fee per
block comes from the block record (fee_bp). Solo blocks pay the finder in the coinbase itself, so they are only
recorded.

With --pay, all balances of at least --min (default 0.1 FDCX) go out in ONE sendmany transaction. It spends at most
--max-inputs wallet coins (largest first); what does not fit is paid on the next run. The network fee is split equally
between the recipients, at --fee-rate sat/vB. An encrypted wallet is unlocked for 60 s with the passphrase from
--wallet-pass-file and locked again.
Ledger: <data>/payouts.json, amounts in base units (1 FDCX = 100,000,000).
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path

# Shared ledger helper (lock, dated copy, fsync'd saves, pending-before-send): kobold_ledger.py next to this file.
import importlib.util as _ilu
_spec = _ilu.spec_from_file_location("kobold_ledger", Path(__file__).resolve().parent / "kobold_ledger.py")
kl = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(kl)

COIN = 100_000_000
PAYMENT_CONFIRMATIONS = 10
STUCK_AFTER = 6 * 3600            # seconds a payment may stay unconfirmed before it is reported


def rpc_call(url: str, auth: str, method: str, params):
    body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).encode()
    headers = {"content-type": "application/json", "user-agent": "fdcx-pool-payout"}
    if auth:
        headers["authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:   # the node answers errors with a JSON body and a non-200 status
        try:
            out = json.loads(e.read())
        except Exception:
            raise RuntimeError(f"{method}: HTTP {e.code}") from None
    if out.get("error"):
        err = out["error"]
        raise RuntimeError(f"{method}: {err.get('message', err) if isinstance(err, dict) else err}")
    return out["result"]


RPC = {"url": "", "auth": ""}


def rpc(method: str, *params):
    return rpc_call(RPC["url"], RPC["auth"], method, list(params))


def rpc_named(method: str, **params):
    return rpc_call(RPC["url"], RPC["auth"], method, params)


def units(fdcx) -> int:
    return int((Decimal(str(fdcx)) * COIN).to_integral_value())


def fdcx(s: int) -> str:
    return f"{Decimal(s) / COIN:.8f}"


def fmt(s: int) -> str:
    return f"{fdcx(s)} FDCX"


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            pass  # a line cut by a crash
    return out


class ShareTail:
    """shares.jsonl read from the end a piece at a time, never whole (15 Dec 2026). walk_back(ts) gives the lines
    newest first, as reversed(read_jsonl(path)) did, but starts below a run of lines that all have a ts above `ts`
    (a split skips those anyway) and reads further back only while the caller keeps asking (until its window is
    full). So the result is the same as before with no fixed cut-off. The file size is taken once, at open."""
    CHUNK = 1 << 20

    def __init__(self, path: Path):
        self.f = open(path, "rb") if path.exists() else None
        self.size = self.f.seek(0, 2) if self.f else 0
        self.marks = [(self.size, float("inf"))]  # (offset, lowest ts of the lines from there to the end), going down
        self._scan = self._lines(self.size)
        self._low, self._off = float("inf"), self.size

    @staticmethod
    def _rows(raw: bytes) -> list:
        out = []
        for line in raw.decode("utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass  # a line cut by a crash
        return out

    def _lines(self, end: int):
        """(offset, line) going back from offset `end` to the first line of the file."""
        pos, rest = end, b""
        while pos > 0:
            n = min(self.CHUNK, pos)
            pos -= n
            self.f.seek(pos)
            parts = (self.f.read(n) + rest).split(b"\n")
            offs, o = [], pos
            for p in parts:
                offs.append(o)
                o += len(p) + 1
            first = 1 if pos > 0 else 0  # the first piece may be cut: read with the next chunk
            rest = parts[0] if pos > 0 else b""
            for i in range(len(parts) - 1, first - 1, -1):
                for row in reversed(self._rows(parts[i])):
                    yield offs[i], row

    def _start(self, ts) -> int:
        """Offset to walk back from for a block at `ts`: every line from there to the end has a ts above it."""
        while self._scan is not None and self.marks[-1][1] > ts:
            for off, row in self._scan:
                if off < self._off and self.marks[-1][0] - self._off >= self.CHUNK:
                    self.marks.append((self._off, self._low))  # every line at or after _off is counted in _low
                t = row.get("ts") if isinstance(row, dict) else None
                if isinstance(t, bool) or not isinstance(t, (int, float)) or t != t:
                    t = float("-inf")  # never skipped: the split sees it, as before
                self._low, self._off = min(self._low, t), off
                if self.marks[-1][1] <= ts:
                    break
            else:
                self._scan = None  # start of the file
                self.marks.append((self._off, self._low))
        i = len(self.marks) - 1
        while i > 0 and self.marks[i][1] <= ts:  # marks[0] is the end of the file: always safe
            i -= 1
        return self.marks[i][0]

    def walk_back(self, ts):
        if self.f is None:
            return iter(())
        return (row for _, row in self._lines(self._start(ts)))

    def forward(self):
        """Every line, oldest first, one at a time."""
        if self.f is None:
            return
        pos, rest = 0, b""
        while pos < self.size:
            self.f.seek(pos)
            buf = rest + self.f.read(min(self.CHUNK, self.size - pos))
            pos += min(self.CHUNK, self.size - pos)
            parts = buf.split(b"\n")
            rest = parts.pop()
            for p in parts:
                yield from self._rows(p)
        yield from self._rows(rest)


def coinbase_in_wallet(block_id: str) -> int | None:
    """The amount of the block's coinbase paid to the pool wallet, else None."""
    blk = rpc("getblock", block_id)
    try:
        tx = rpc("gettransaction", blk["tx"][0])
    except RuntimeError:
        return None  # not in this wallet: the coinbase pays someone else
    if not tx.get("generated"):
        return None
    got = sum(units(d["amount"]) for d in tx.get("details", []) if d.get("category") in ("immature", "generate"))
    return got or None


def valid_address(addr: str) -> bool:
    return bool(rpc("validateaddress", addr).get("isvalid"))


def reconcile(ledger: dict, now: int) -> None:
    """Pending payments become confirmed once PAYMENT_CONFIRMATIONS deep. One that stays unconfirmed for long is
    reported, not credited back: the wallet may still broadcast it, and crediting it back could pay twice."""
    for p in ledger["payments"]:
        if p.get("status", "pending") != "pending":
            continue
        try:
            tx = rpc("gettransaction", p["txid"])
        except RuntimeError as e:
            print(f"payment {p['txid'][:16]} to {p['addr']}: {e}; check by hand")
            continue
        conf = int(tx.get("confirmations", 0))
        if conf >= PAYMENT_CONFIRMATIONS:
            p["status"] = "confirmed"
            p["height"] = tx.get("blockheight")
            print(f"payment {p['txid'][:16]} to {p['addr']} confirmed at height {p['height']}")
        elif conf <= 0 and now - p["ts"] > STUCK_AFTER:
            print(f"PAYMENT STUCK: {p['txid']} to {p['addr']} ({fmt(p['amount'])}) unconfirmed for "
                  f"{(now - p['ts']) // 3600} h; check the node (bumpfee) by hand")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="pool-data")
    ap.add_argument("--rpc", default="http://127.0.0.1:3328/wallet/pool", help="node RPC URL with the pool wallet's path")
    ap.add_argument("--rpc-cred", default="", help="file holding user:password for the node's RPC")
    ap.add_argument("--wallet-pass-file", default="", help="file holding the pool wallet's passphrase (encrypted wallet)")
    ap.add_argument("--confirmations", type=int, default=101)
    ap.add_argument("--fee", type=float, default=0.0, help="fee in percent for block records without fee_bp")
    ap.add_argument("--window", type=float, default=2.0, help="PPLNS window in block work")
    ap.add_argument("--min", type=float, default=0.1, help="minimum payout in FDCX")
    ap.add_argument("--fee-rate", type=float, default=1.0, help="network fee rate in sat/vB for the payout transaction")
    ap.add_argument("--max-recipients", type=int, default=200, help="most recipients in one payout transaction")
    ap.add_argument("--max-inputs", type=int, default=400, help="most wallet coins spent in one payout transaction")
    ap.add_argument("--pay", action="store_true", help="actually send payments")
    args = ap.parse_args()

    RPC["url"] = args.rpc
    if args.rpc_cred:
        RPC["auth"] = Path(args.rpc_cred).read_text(encoding="utf-8").splitlines()[0].strip()

    data = Path(args.data)
    ledger_path = data / "payouts.json"
    led = kl.Ledger(ledger_path)  # lock + dated copy before the run
    ledger = led.open({
        "credited": {}, "orphaned": {}, "balances": {}, "paid": {}, "payments": [], "pool_fees": 0})

    def save():
        led.save(ledger)  # temp file, fsync, rename, fsync the folder

    now = int(time.time())
    tip = int(rpc("getblockcount"))
    reconcile(ledger, now)
    save()

    events = read_jsonl(data / "blocks.jsonl")
    found = {e["id"]: e for e in events if e.get("event") == "found"}
    accepted = {e["id"] for e in events if e.get("event") == "result" and e.get("accepted")}
    shares = ShareTail(data / "shares.jsonl")

    for bid, blk in sorted(found.items(), key=lambda kv: kv[1]["height"]):
        if bid in ledger["credited"] or bid in ledger["orphaned"] or bid not in accepted:
            continue
        h = blk["height"]
        if tip - h + 1 < args.confirmations:
            continue  # not deep enough yet
        if rpc("getblockhash", h) != bid:
            ledger["orphaned"][bid] = {"height": h, "ts": blk["ts"]}
            print(f"block {h} {bid[:16]} is not on the best chain: orphaned, nothing credited")
            save()
            continue
        mode = blk.get("mode", "pplns")
        if mode == "solo":
            ledger["credited"][bid] = {"height": h, "reward": int(blk.get("reward", 0)), "fee": 0, "fee_bp": 0,
                                       "mode": "solo", "miners": 1, "ts": blk["ts"],
                                       "finder": blk["finder"].split(".", 1)[0]}
            print(f"block {h} (solo): paid to {blk['finder'].split('.', 1)[0]} by its coinbase; recorded")
            save()
            continue
        reward = coinbase_in_wallet(bid)
        if reward is None:
            print(f"block {h} {bid[:16]}: its coinbase does not pay the pool wallet; skipped")
            continue
        fee_bp = int(blk["fee_bp"]) if "fee_bp" in blk else int(round(args.fee * 100))
        fee = reward * fee_bp // 10_000
        to_split = reward - fee
        work_by: dict[str, float] = {}
        total = 0.0
        window = args.window * float(blk.get("block_work") or 0)
        for s in shares.walk_back(blk["ts"]):
            if s["ts"] > blk["ts"] or s.get("mode", "pplns") == "solo":
                continue
            if window and total >= window:
                break
            work_by[s["addr"]] = work_by.get(s["addr"], 0.0) + s["work"]
            total += s["work"]
        if total <= 0:
            print(f"block {h}: no shares in the window, kept as pool income")
            ledger["pool_fees"] += reward
        else:
            given = 0
            for addr, w in work_by.items():
                part = int(to_split * w / total)
                ledger["balances"][addr] = ledger["balances"].get(addr, 0) + part
                given += part
            ledger["pool_fees"] += reward - given
        ledger["credited"][bid] = {"height": h, "reward": reward, "fee": fee, "fee_bp": fee_bp, "mode": "pplns",
                                   "miners": len(work_by), "ts": blk["ts"]}
        print(f"block {h} credited (fee {fee_bp / 100:.2f} %): {fmt(reward)} over {len(work_by)} miners")
        save()

    min_s = units(args.min)
    due = {a: b for a, b in ledger["balances"].items() if b >= min_s and b > 0}
    print(f"tip {tip}; {len(ledger['credited'])} blocks credited, {len(ledger['orphaned'])} orphaned; "
          f"{len(due)} balances due (>= {args.min} FDCX); owed in total {fmt(sum(ledger['balances'].values()))}")
    for a, b in sorted(ledger["balances"].items(), key=lambda kv: -kv[1]):
        print(f"  {a}  {fmt(b)}{'  (due)' if a in due else ''}")
    if args.pay and kl.hold(ledger, ledger_path):
        save()
        return kl.HOLD_EXIT
    if not args.pay or not due:
        save()
        return 0

    # Coins: confirmed, spendable wallet coins, largest first, at most --max-inputs (a segwit input is ~68 vbytes, so
    # 400 stay far below the standard transaction size). What does not fit is paid on the next run.
    coins = sorted((u for u in rpc("listunspent", 1) if u.get("spendable") and u.get("safe", True)),
                   key=lambda u: -units(u["amount"]))
    capacity = sum(units(u["amount"]) for u in coins[:args.max_inputs])
    batch: dict[str, int] = {}
    for addr, amount in sorted(due.items(), key=lambda kv: -kv[1]):
        if len(batch) >= args.max_recipients:
            break
        room = capacity - sum(batch.values())
        if room < min_s:
            print(f"PAYOUT PARTLY HELD: no room left in this transaction for {fmt(amount)} to {addr}; next run")
            continue
        if not valid_address(addr):
            print(f"{addr} is not a valid FDCX address for the node; skipped")
            continue
        batch[addr] = min(amount, room)   # a balance bigger than the room is paid in part, the rest next run
    if not batch:
        print(f"PAYOUT HELD: wallet has {fmt(sum(units(u['amount']) for u in coins))} spendable, "
              f"owed {fmt(sum(due.values()))}")
        save()
        return 0
    total, use = 0, 0
    for u in coins:
        if total >= sum(batch.values()):
            break
        total += units(u["amount"])
        use += 1
    # sendmany picks its own coins; the others are locked (in memory only) so it can use only these.
    held = [{"txid": u["txid"], "vout": u["vout"]} for u in coins[use:]]

    unlocked = False
    if args.wallet_pass_file:
        rpc("walletpassphrase", Path(args.wallet_pass_file).read_text(encoding="utf-8").splitlines()[0], 60)
        unlocked = True
    mark = kl.new_intent()
    recorded = False
    try:
        if held:
            rpc("lockunspent", False, held)
        # Pending before send: every payment of the batch is recorded and saved first.
        for addr, amount in batch.items():
            kl.add_intent(ledger, mark, addr, amount, sent=amount)
        save()
        recorded = True
        txid = rpc_named("sendmany", dummy="", amounts={a: fdcx(v) for a, v in batch.items()},
                         subtractfeefrom=list(batch), fee_rate=args.fee_rate)
        kl.mark_sent(ledger, mark, txid)  # from here the coins have left, whatever else fails
        save()
    except Exception as e:  # noqa: BLE001
        if recorded and not kl.refused(e):
            raise  # no answer: it may have gone out; stays 'sending', the next run holds
        if not recorded and not isinstance(e, RuntimeError):
            raise
        if recorded:
            kl.drop_intent(ledger, mark)
        print(f"PAYOUT NOT SENT ({len(batch)} recipients, {fmt(sum(batch.values()))}, {use} coins): {e}")
        save()
        return 1
    finally:
        if held:
            try:
                rpc("lockunspent", True, held)
            except RuntimeError as e:
                print(f"could not unlock {len(held)} wallet coins ({e}); a node restart unlocks them")
        if unlocked:
            try:
                rpc("walletlock")
            except RuntimeError:
                pass
    try:
        tx = rpc("gettransaction", txid)
        sent = {d["address"]: -units(d["amount"]) for d in tx.get("details", []) if d.get("category") == "send"}
        fee_total = -units(tx.get("fee", 0))
        for p in ledger["payments"]:
            if p["txid"] == txid and p["addr"] in sent:
                p["sent"] = sent[p["addr"]]
                p["network_fee"] = p["amount"] - p["sent"]
        save()
    except Exception as e:  # the payment is out; only the detail is missing
        fee_total = None
        print(f"payout {txid}: could not read its details ({e})")
    print(f"paid {len(batch)} miners {fmt(sum(batch.values()))} in {txid} (network fee "
          f"{fmt(fee_total) if fee_total is not None else '?'}, split between them)")
    for p in ledger["payments"]:
        if p["txid"] == txid:
            print(f"  {p['addr']}  {fmt(p['sent'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
