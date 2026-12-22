//! fdcx-pool: Kobold Pool's FDCX pool. Work from the node's standard getblocktemplate (segwit rules), the coinbase built
//! here (BIP34 height + extranonce1 + extranonce2, payout, witness commitment), ckpool-style Bitcoin stratum v1 as the
//! official fdcx-miner speaks it (subscribe / authorize / set_difficulty / notify / submit; diff 1 = 2^32 hashes), every
//! submit re-checked with FDCXHash (light mode), blocks sent with submitblock. PPLNS coinbases pay the pool address, solo
//! coinbases pay the miner's own address. Adapted from aura-pool; same data files (shares.jsonl, blocks.jsonl,
//! stats.json), read by payout.py and the site.

use fdcxpool::agents;
use fdcxpool::liveips;
use fdcxpool::common::*;
use fdcxpool::fdcx;
use fdcxpool::rpc::{self, Rpc};
use fdcxpool::work::{self, Header};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

mod dedupe;
mod limits;

const MAX_LINE: usize = 16_384;
/// Templates kept (one per tip change or refresh).
const KEEP_TEMPLATES: usize = 64;
/// A share on a replaced template still counts for this long (it was in flight).
const STALE_GRACE: Duration = Duration::from_secs(10);
/// Jobs remembered per session (a vardiff change makes a new job on the same template).
const KEEP_SESSION_JOBS: usize = 8;
/// Vardiff aims at about one share every 10 s: it retunes after VARDIFF_WINDOW.
const VARDIFF_WINDOW: Duration = Duration::from_secs(60);
const RATE_LOW: usize = 3; // fewer per window: easier
const RATE_HIGH: usize = 12; // more per window: harder
const MAX_SUBMITS_PER_SEC: usize = 25;
const MAX_BAD_IN_A_ROW: u32 = 30;
const HASHRATE_WINDOW: Duration = Duration::from_secs(600);
/// Latest header time accepted from a miner, ahead of our clock (the node allows 2 h; we stay well inside).
const MAX_NTIME_AHEAD: u64 = 600;

struct Config {
    listen: String,
    /// Every login on this port mines solo.
    listen_solo: String,
    node_rpc: String,
    /// File holding "user:password" for the node's RPC.
    rpc_cred: String,
    /// The pool wallet's address: PPLNS coinbases pay it.
    pool_address: String,
    data: PathBuf,
    /// Share difficulty = 2^e (e may be negative: a GPU share is well below difficulty 1 on FDCX). Vardiff keeps e in
    /// min_e..=max_e.
    start_e: i32,
    min_e: i32,
    max_e: i32,
    poll_ms: u64,
    /// A template on the same tip is replaced after this long when the node has new transactions for it.
    refresh_s: u64,
    /// Hold jobs while the node has no peers (production). Off for a private test chain.
    require_peers: bool,
    /// Lowest job difficulty even when the network's is lower. 0 (off) in production: there a job is capped at the
    /// network difficulty so no block is missed. Only for regtest, whose blocks need ~2 hashes.
    min_job_diff: f64,
    name: String,
}

fn log2_round(v: f64) -> i32 {
    v.max(f64::MIN_POSITIVE).log2().round() as i32
}

fn config() -> Config {
    let mut c = Config {
        listen: "0.0.0.0:4040".into(),
        listen_solo: "0.0.0.0:4050".into(),
        node_rpc: "http://127.0.0.1:3328".into(),
        rpc_cred: String::new(),
        pool_address: String::new(),
        data: "pool-data".into(),
        start_e: -5,  // 1/32: ~134 M hashes, ~10 s on a P106 (~14 MH/s)
        min_e: -10,   // 1/1024: ~4 M hashes
        max_e: 20,
        poll_ms: 500,
        refresh_s: 30,
        require_peers: true,
        min_job_diff: 0.0,
        name: "fdcx-pool".into(),
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).cloned().unwrap_or_default();
        let num = |what: &str| -> f64 { v.parse().unwrap_or_else(|_| panic!("{what} needs a number")) };
        match args[i].as_str() {
            "--listen" => c.listen = v,
            "--listen-solo" => c.listen_solo = v,
            "--node-rpc" => c.node_rpc = v,
            "--rpc-cred" => c.rpc_cred = v,
            "--pool-address" => c.pool_address = v,
            "--data" => c.data = v.into(),
            "--start-diff" => c.start_e = log2_round(num("--start-diff")),
            "--min-diff" => c.min_e = log2_round(num("--min-diff")),
            "--max-diff" => c.max_e = log2_round(num("--max-diff")),
            "--poll-ms" => c.poll_ms = num("--poll-ms") as u64,
            "--refresh-s" => c.refresh_s = num("--refresh-s") as u64,
            "--test-min-job-diff" => c.min_job_diff = num("--test-min-job-diff").max(0.0),
            "--name" => c.name = v,
            "--allow-no-peers" => {
                c.require_peers = false;
                i += 1;
                continue;
            }
            "--help" | "-h" => {
                println!(
                    "fdcx-pool --pool-address fdcx1... --rpc-cred FILE [--listen 0.0.0.0:4040] [--listen-solo 0.0.0.0:4050]\n          \
                     [--node-rpc http://127.0.0.1:3328] [--data pool-data] [--start-diff 0.03125] [--min-diff 0.0009765625]\n          \
                     [--max-diff 1048576] [--poll-ms 500] [--refresh-s 30] [--allow-no-peers] [--test-min-job-diff D] [--name fdcx-pool]\n\
                     FILE holds user:password for the node's RPC. Difficulties (diff 1 = 2^32 hashes) are rounded to a power of two.\n\
                     --allow-no-peers and --test-min-job-diff are for a private test chain only."
                );
                std::process::exit(0);
            }
            other => panic!("unknown option {other}"),
        }
        i += 2;
    }
    c.start_e = c.start_e.clamp(c.min_e, c.max_e);
    if !work::address_shape_ok(&c.pool_address) {
        panic!("--pool-address must be the pool wallet's FDCX address (fdcx1...)");
    }
    c
}

fn diff_of_e(e: i32) -> f64 {
    2f64.powi(e)
}

/// One piece of work from the node (getblocktemplate). Every payee mines it: the coinbase is built per session.
struct Template {
    id: u64,
    height: u64,
    version: u32,
    prev: [u8; 32],
    bits: u32,
    time: u32,
    /// Network target, little-endian; a hash wins if it is at or below it.
    target: [u8; 32],
    /// Expected hashes per block, and the network difficulty (stratum units).
    work: f64,
    difficulty: f64,
    /// Merkle branch of the coinbase (index 0) over the template's transaction ids.
    branch: Vec<[u8; 32]>,
    txs: Vec<Vec<u8>>,
    /// coinbasevalue: subsidy + fees.
    value: u64,
    /// default_witness_commitment (an OP_RETURN script).
    commitment: Option<Vec<u8>>,
    created: Instant,
    /// When a newer template took over (shares on it still count for STALE_GRACE).
    replaced: Mutex<Option<Instant>>,
    /// The chain moved past this template's parent: a solution can no longer be a block.
    dead: AtomicBool,
    /// The node took a block from this template: later solutions are shares only.
    won: AtomicBool,
}

struct Parsed {
    height: u64,
    version: u32,
    prev: [u8; 32],
    bits: u32,
    time: u32,
    target: [u8; 32],
    branch: Vec<[u8; 32]>,
    txs: Vec<Vec<u8>>,
    value: u64,
    commitment: Option<Vec<u8>>,
}

fn parse_template(v: &Value) -> Option<Parsed> {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str());
    let u = |k: &str| v.get(k).and_then(|x| x.as_u64());
    let bits = u32::from_str_radix(s("bits")?, 16).ok()?;
    let target = work::target_from_bits(bits)?;
    // The node's own target (display hex) must be the compact one we decoded.
    let mut node_target = unhex32(s("target")?)?;
    node_target.reverse();
    if node_target != target {
        return None;
    }
    let mut prev = unhex32(s("previousblockhash")?)?;
    prev.reverse();
    let mut txids = vec![[0u8; 32]]; // the coinbase's place; branch_of never uses it
    let mut txs = Vec::new();
    for t in v.get("transactions")?.as_array()? {
        let mut id = unhex32(t.get("txid")?.as_str()?)?;
        id.reverse();
        txids.push(id);
        txs.push(unhex(t.get("data")?.as_str()?)?);
    }
    let commitment = match s("default_witness_commitment") {
        None => None,
        Some(c) => Some(unhex(c)?),
    };
    Some(Parsed {
        height: u("height")?,
        version: v.get("version")?.as_i64()? as u32,
        prev,
        bits,
        time: u("curtime")? as u32,
        target,
        branch: work::branch_of(&txids),
        txs,
        value: u("coinbasevalue")?,
        commitment,
    })
}

/// A session's job: what is needed to rebuild the miner's header and the block's coinbase.
#[derive(Clone)]
struct Job {
    id: String,
    template: u64,
    difficulty: f64,
    coinb1: Arc<Vec<u8>>,
    coinb2: Arc<Vec<u8>>,
}

#[derive(Default)]
struct Counters {
    accepted: AtomicU64,
    rejected: AtomicU64,
    blocks_submitted: AtomicU64,
    blocks_accepted: AtomicU64,
}

struct Shared {
    cfg: Config,
    rpc: Rpc,
    /// Output scripts of addresses the node said are valid (the pool's and miners').
    scripts: Mutex<HashMap<String, Vec<u8>>>,
    templates: Mutex<VecDeque<Arc<Template>>>,
    /// Shares seen, by parent block: the 80-byte header (see dedupe.rs).
    seen: Mutex<dedupe::Seen<[u8; 32], [u8; 80]>>,
    sessions: Mutex<Vec<Arc<Session>>>,
    /// Recent accepted shares for the hash rate: (time, address, worker, work, solo).
    recent: Mutex<VecDeque<(Instant, String, String, f64, bool)>>,
    next_session: AtomicU64,
    next_template: AtomicU64,
    next_en: AtomicU32,
    node_up: AtomicBool,
    /// The node serves templates (it refuses while behind its peers).
    work_up: AtomicBool,
    peers: AtomicU64,
    /// Set when the pool's block was taken: the node loop asks for new work at once.
    kick: AtomicBool,
    /// PPLNS fee in basis points (100 = 1 %), from <data>/pool-config.json, re-read every 10 s. Solo blocks pay the
    /// finder in the coinbase, so there is no solo fee.
    fee_bp: AtomicU32,
    /// Share work since the pool's last block: effort = round work / block work.
    round_work: Mutex<f64>,
    counters: Counters,
    files: Mutex<(File, File, File)>, // shares.jsonl, blocks.jsonl, pool.log
    started: u64,
}

impl Shared {
    fn log(&self, msg: &str) {
        let line = format!("{} {msg}\n", now());
        print!("{line}");
        if let Ok(mut f) = self.files.lock() {
            let _ = f.2.write_all(line.as_bytes());
        }
    }

    fn record(&self, which: usize, v: Value) {
        if let Ok(mut f) = self.files.lock() {
            let file = if which == 0 { &mut f.0 } else { &mut f.1 };
            let _ = writeln!(file, "{v}");
        }
    }

    fn latest(&self) -> Option<Arc<Template>> {
        self.templates.lock().unwrap().back().cloned()
    }

    fn template(&self, id: u64) -> Option<Arc<Template>> {
        self.templates.lock().unwrap().iter().rev().find(|t| t.id == id).cloned()
    }

    /// The output script of an address, from the node's validateaddress (cached). None if the node says it is not a
    /// valid address for this chain, or cannot be asked.
    fn script_for(&self, addr: &str) -> Option<Vec<u8>> {
        if let Some(s) = self.scripts.lock().unwrap().get(addr) {
            return Some(s.clone());
        }
        let v = self.rpc.call("validateaddress", json!([addr])).ok()?;
        if v.get("isvalid").and_then(Value::as_bool) != Some(true) {
            return None;
        }
        let script = unhex(v.get("scriptPubKey")?.as_str()?)?;
        if script.is_empty() {
            return None;
        }
        let mut m = self.scripts.lock().unwrap();
        if m.len() > 100_000 {
            m.clear();
        }
        m.insert(addr.to_string(), script.clone());
        Some(script)
    }
}

struct SessState {
    subscribed: bool,
    /// The miner software, from the first param of mining.subscribe (for agents.json).
    agent: String,
    /// (address, worker) after authorize.
    login: Option<(String, String)>,
    solo: bool,
    /// The output script this session's coinbases pay: the pool's, or its own address's when solo.
    pay: Vec<u8>,
    en1: [u8; work::EN1_LEN],
    e: i32,
    /// The difficulty last sent with mining.set_difficulty.
    sent_diff: f64,
    jobs: VecDeque<Job>,
    next_job: u32,
    window_start: Instant,
    window_count: usize,
    second: (Instant, usize),
    bad_in_a_row: u32,
}

struct Session {
    id: u64,
    peer: String,
    solo_port: bool,
    out: Mutex<TcpStream>,
    st: Mutex<SessState>,
    alive: AtomicBool,
}

impl Session {
    fn send(&self, v: &Value) {
        let mut line = v.to_string();
        line.push('\n');
        let ok = self
            .out
            .lock()
            .map(|mut s| {
                let ok = s.write_all(line.as_bytes()).is_ok();
                if !ok {
                    let _ = s.shutdown(std::net::Shutdown::Both); // ends the session's reader too
                }
                ok
            })
            .unwrap_or(false);
        if !ok {
            self.alive.store(false, Ordering::Relaxed);
        }
    }
}

/// The job difficulty for a session on a template: its vardiff difficulty, capped at the network's so no block is
/// missed (a test chain may set a floor).
fn job_diff(sh: &Shared, e: i32, t: &Template) -> f64 {
    diff_of_e(e).min(t.difficulty.max(sh.cfg.min_job_diff))
}

/// Builds the session's job for a template and returns the messages to send: mining.set_difficulty (when it changed)
/// and mining.notify. The miner rolls extranonce2 and the nonce; our extranonce1 is per session.
fn make_job(sh: &Shared, sess: &Session, t: &Template, clean: bool) -> Option<Vec<Value>> {
    let mut st = sess.st.lock().unwrap();
    st.login.as_ref()?;
    let diff = job_diff(sh, st.e, t);
    st.next_job = st.next_job.wrapping_add(1);
    let job_id = format!("{:x}{:x}", t.id, st.next_job);
    let mut outputs = vec![(t.value, st.pay.clone())];
    if let Some(c) = &t.commitment {
        outputs.push((0, c.clone()));
    }
    let (coinb1, coinb2) = work::coinbase_parts(t.height, &outputs);
    let notify = json!({"id": null, "method": "mining.notify", "params": [
        job_id, work::stratum_prevhash(&t.prev), hex(&coinb1), hex(&coinb2),
        t.branch.iter().map(|b| hex(b)).collect::<Vec<_>>(),
        format!("{:08x}", t.version), format!("{:08x}", t.bits), format!("{:08x}", t.time), clean]});
    st.jobs.push_back(Job { id: job_id, template: t.id, difficulty: diff, coinb1: Arc::new(coinb1), coinb2: Arc::new(coinb2) });
    while st.jobs.len() > KEEP_SESSION_JOBS {
        st.jobs.pop_front();
    }
    let mut msgs = Vec::new();
    if st.sent_diff != diff {
        st.sent_diff = diff;
        msgs.push(json!({"id": null, "method": "mining.set_difficulty", "params": [diff]}));
    }
    msgs.push(notify);
    Some(msgs)
}

fn push_job(sh: &Shared, sess: &Session, t: &Template, clean: bool) {
    if let Some(msgs) = make_job(sh, sess, t, clean) {
        for m in msgs {
            sess.send(&m);
        }
    }
}

// ------------------------------------------------------------------------------------- node link

/// Installs a template and sends it to every authorized session.
fn install(sh: &Arc<Shared>, t: Arc<Template>) {
    let mut new_tip = true;
    {
        let mut ts = sh.templates.lock().unwrap();
        let now_i = Instant::now();
        for old in ts.iter() {
            let mut r = old.replaced.lock().unwrap();
            if r.is_none() {
                *r = Some(now_i);
            }
            if old.prev != t.prev {
                old.dead.store(true, Ordering::Release);
            }
        }
        if ts.back().is_some_and(|b| b.prev == t.prev) {
            new_tip = false;
        }
        ts.push_back(t.clone());
        while ts.len() > KEEP_TEMPLATES {
            ts.pop_front();
        }
    }
    sh.log(&format!(
        "new work: height {} difficulty {:.6} txs {} reward {} prev {}",
        t.height,
        t.difficulty,
        t.txs.len(),
        t.value,
        display_hex(&t.prev)
    ));
    let sessions: Vec<Arc<Session>> = sh.sessions.lock().unwrap().clone();
    for s in sessions {
        if s.alive.load(Ordering::Relaxed) {
            push_job(sh, &s, &t, new_tip);
        }
    }
}

fn node_loop(sh: Arc<Shared>) {
    let mut last_err = String::new();
    let mut held_logged = false;
    let mut pool_ok = false;
    loop {
        let waited = Instant::now();
        while waited.elapsed() < Duration::from_millis(sh.cfg.poll_ms) && !sh.kick.swap(false, Ordering::AcqRel) {
            thread::sleep(Duration::from_millis(20));
        }
        let tip = match sh.rpc.call("getbestblockhash", json!([])) {
            Ok(v) => {
                if !sh.node_up.swap(true, Ordering::Relaxed) {
                    sh.log(&format!("node RPC {} reachable", sh.cfg.node_rpc));
                }
                v.as_str().unwrap_or("").to_string()
            }
            Err(e) => {
                let down = e.starts_with("connect") || e.starts_with("HTTP");
                sh.node_up.store(!down, Ordering::Relaxed);
                if sh.work_up.swap(false, Ordering::Relaxed) || last_err != e {
                    sh.log(&format!("no work from the node: {e}"));
                    last_err = e;
                }
                continue;
            }
        };
        let peers = sh.rpc.call("getconnectioncount", json!([])).ok().and_then(|v| v.as_u64()).unwrap_or(0);
        sh.peers.store(peers, Ordering::Relaxed);
        if sh.cfg.require_peers && peers == 0 {
            if !held_logged {
                sh.log("node has no peers: jobs held (use --allow-no-peers only on a private test chain)");
                held_logged = true;
            }
            sh.work_up.store(false, Ordering::Relaxed);
            continue;
        }
        held_logged = false;
        if !pool_ok {
            if sh.script_for(&sh.cfg.pool_address).is_none() {
                let e = format!("pool address {} is not a valid address for the node", sh.cfg.pool_address);
                if last_err != e {
                    sh.log(&e);
                    last_err = e;
                }
                continue;
            }
            pool_ok = true;
        }
        let current = sh.latest();
        let new_tip = current.as_ref().is_none_or(|c| display_hex(&c.prev) != tip);
        let refresh = current.as_ref().is_some_and(|c| c.created.elapsed() >= Duration::from_secs(sh.cfg.refresh_s));
        if !new_tip && !refresh && sh.work_up.load(Ordering::Relaxed) {
            continue;
        }
        let v = match sh.rpc.call("getblocktemplate", json!([{"rules": ["segwit"]}])) {
            Ok(v) => v,
            Err(e) => {
                if sh.work_up.swap(false, Ordering::Relaxed) || last_err != e {
                    sh.log(&format!("no work from the node: {e}"));
                    last_err = e;
                }
                continue;
            }
        };
        let Some(p) = parse_template(&v) else {
            sh.log(&format!("getblocktemplate answer not understood: {}", v.to_string().chars().take(2000).collect::<String>()));
            continue;
        };
        let work = work_of(&p.target);
        let t = Template {
            id: sh.next_template.fetch_add(1, Ordering::Relaxed),
            height: p.height,
            version: p.version,
            prev: p.prev,
            bits: p.bits,
            time: p.time,
            target: p.target,
            work,
            difficulty: work::diff_of_target(&p.target),
            branch: p.branch,
            txs: p.txs,
            value: p.value,
            commitment: p.commitment,
            created: Instant::now(),
            replaced: Mutex::new(None),
            dead: AtomicBool::new(false),
            won: AtomicBool::new(false),
        };
        if !sh.work_up.swap(true, Ordering::Relaxed) {
            sh.log("node serves work");
            last_err.clear();
        }
        install(&sh, Arc::new(t));
    }
}

/// Sends a solution to the node and records the block.
#[allow(clippy::too_many_arguments)]
fn submit_block(sh: &Shared, t: &Template, job: &Job, header: &Header, extranonce: &[u8; 8], hash: &[u8; 32], finder: &str, mode: &str, effort: f64) {
    let cb = work::coinbase_with_witness(&job.coinb1, extranonce, &job.coinb2);
    let block = work::block_bytes(header, &cb, &t.txs);
    let id = display_hex(&header.id());
    sh.counters.blocks_submitted.fetch_add(1, Ordering::Relaxed);
    // Bitcoin's submitblock: null when the block was accepted, else a reason ("duplicate", "inconclusive",
    // "high-hash", ...). Then the node must know the block under the id we computed.
    let res = sh.rpc.call("submitblock", json!([hex(&block)]));
    let (sent, accepted, code) = match &res {
        Ok(Value::Null) => match sh.rpc.call("getblockheader", json!([id])) {
            Ok(_) => (true, true, "ok".to_string()),
            Err(e) => (true, false, format!("node took the block but does not know id {id}: {e}")),
        },
        Ok(v) => (true, false, format!("refused: {}", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))),
        Err(e) => (false, false, e.clone()),
    };
    if !accepted {
        t.won.store(false, Ordering::Release); // let a later solution on this template try again
    } else {
        sh.counters.blocks_accepted.fetch_add(1, Ordering::Relaxed);
        let now_i = Instant::now();
        for o in sh.templates.lock().unwrap().iter().filter(|o| o.prev == t.prev) {
            o.dead.store(true, Ordering::Release);
            let mut r = o.replaced.lock().unwrap();
            if r.is_none() {
                *r = Some(now_i);
            }
        }
        sh.kick.store(true, Ordering::Release);
    }
    let fee_bp = if mode == "solo" { 0 } else { sh.fee_bp.load(Ordering::Relaxed) };
    sh.log(&format!("BLOCK found by {finder} at height {} id {id}: node {code}", t.height));
    sh.record(1, json!({"ts": now(), "event": "found", "height": t.height, "id": id, "pow_hash": hex(hash),
                        "nonce": hex(&header.nonce), "extranonce": hex(extranonce), "reward": t.value,
                        "finder": finder, "sent": sent, "block_work": t.work, "mode": mode,
                        "effort": effort, "fee_bp": fee_bp}));
    sh.record(1, json!({"ts": now(), "event": "result", "height": t.height, "id": id, "finder": finder,
                        "accepted": accepted, "code": code}));
}

// ------------------------------------------------------------------------------------- miners

/// Stratum v1 error (ckpool / cgminer style: [code, message, traceback]).
fn err(id: &Value, code: i32, msg: &str) -> Value {
    json!({"id": id, "result": null, "error": [code, msg, null]})
}

fn ok(id: &Value, result: Value) -> Value {
    json!({"id": id, "result": result, "error": null})
}

/// "ADDRESS" or "ADDRESS.worker" (worker: letters, digits, _ and -, at most 32).
fn parse_login(login: &str) -> Option<(String, String)> {
    let ok_worker =
        |w: &str| !w.is_empty() && w.len() <= 32 && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    let (addr, worker) = match login.split_once('.') {
        Some((a, w)) if ok_worker(w) => (a, w.to_string()),
        Some(_) => return None,
        None => (login, "default".to_string()),
    };
    work::address_shape_ok(addr).then(|| (addr.to_string(), worker))
}

fn serve_miner(sh: Arc<Shared>, stream: TcpStream, solo_port: bool) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    // A miner that stops reading must not hold up new jobs for the others.
    let _ = stream.set_write_timeout(Some(limits::WRITE_TIMEOUT));
    let Ok(out) = stream.try_clone() else { return };
    let id = sh.next_session.fetch_add(1, Ordering::Relaxed);
    let en1 = sh.next_en.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let sess = Arc::new(Session {
        id,
        peer: peer.clone(),
        solo_port,
        out: Mutex::new(out),
        alive: AtomicBool::new(true),
        st: Mutex::new(SessState {
            subscribed: false,
            agent: String::new(),
            login: None,
            solo: solo_port,
            pay: Vec::new(),
            en1,
            e: sh.cfg.start_e,
            sent_diff: 0.0,
            jobs: VecDeque::new(),
            next_job: 0,
            window_start: Instant::now(),
            window_count: 0,
            second: (Instant::now(), 0),
            bad_in_a_row: 0,
        }),
    });
    sh.sessions.lock().unwrap().push(sess.clone());
    let mut reader = BufReader::new(limits::LoginReader::new(stream, Duration::from_secs(600)));
    let mut line = String::new();
    loop {
        line.clear();
        match (&mut reader).take(MAX_LINE as u64 + 1).read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(n) if n > MAX_LINE => break,
            Ok(_) => {}
        }
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else { break };
        let rid = req.get("id").cloned().unwrap_or(Value::Null);
        let p = req.get("params").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        match method {
            "mining.subscribe" => {
                {
                    let mut st = sess.st.lock().unwrap();
                    st.subscribed = true;
                    st.agent = agents::clean(p.get(0).and_then(|v| v.as_str()).unwrap_or(""));
                }
                let sub = format!("{:016x}", sess.id);
                sess.send(&ok(&rid, json!([[["mining.set_difficulty", sub], ["mining.notify", sub]], hex(&en1), work::EN2_LEN])));
            }
            "mining.authorize" => authorize(&sh, &sess, &rid, &p),
            "mining.submit" => {
                let r = submit(&sh, &sess, &rid, &p);
                sess.send(&r);
            }
            // 16 Dec 2026: stratum
            // extensions answered so the miner stays. Vardiff sets the difficulty: suggestions accepted and ignored.
            "mining.extranonce.subscribe" | "mining.suggest_difficulty" | "mining.suggest_target" => sess.send(&ok(&rid, json!(true))),
            // BIP310: every extension asked for is answered "not used" (no version rolling).
            "mining.configure" => {
                let asked = p.get(0).and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let no: serde_json::Map<String, Value> =
                    asked.iter().filter_map(|e| e.as_str()).map(|e| (e.to_string(), json!(false))).collect();
                sess.send(&ok(&rid, Value::Object(no)))
            }
            // suprminer's HashGate (HCP, Suprnova's marketplace control protocol) probe: Suprnova's own pools'
            // "Not supported"; suprminer then mines on as with a normal pool.
            "mining.hashgate" => sess.send(&json!({"id": rid, "result": null, "error": [20, "Not supported", null]})),
            // Hashrate reports: noted, nothing to do.
            "mining.multi_version" | "mining.hashrate" | "eth_submitHashrate" => sess.send(&ok(&rid, json!(true))),
            // Keepalives.
            "mining.ping" | "ping" => sess.send(&ok(&rid, json!("pong"))),
            "keepalived" => sess.send(&ok(&rid, json!({"status": "KEEPALIVED"}))),
            _ => sess.send(&err(&rid, 20, "unknown method")),
        }
        if sess.st.lock().unwrap().login.is_some() {
            reader.get_mut().logged_in();
        }
        if !sess.alive.load(Ordering::Relaxed) {
            break;
        }
    }
    sess.alive.store(false, Ordering::Relaxed);
    sh.sessions.lock().unwrap().retain(|s| s.id != sess.id);
    let who = sess.st.lock().unwrap().login.clone().map(|(a, w)| format!("{a}.{w}")).unwrap_or_default();
    sh.log(&format!("session {} {} closed ({who})", sess.id, sess.peer));
}

/// mining.authorize [user, password]: user = FDCX address, optionally .worker; a password containing "solo" (or the
/// solo port) mines solo. On success: true, then mining.set_difficulty and mining.notify.
fn authorize(sh: &Arc<Shared>, sess: &Session, rid: &Value, p: &Value) {
    let user = p.get(0).and_then(|v| v.as_str()).unwrap_or("");
    let pass = p.get(1).and_then(|v| v.as_str()).unwrap_or("");
    let fail = |msg: &str| {
        sess.send(&err(rid, 24, msg));
        sess.alive.store(false, Ordering::Relaxed); // closed after the error, so the miner reconnects
    };
    if !sess.st.lock().unwrap().subscribed {
        return fail("not subscribed");
    }
    let Some((addr, worker)) = parse_login(user) else {
        return fail("user must be an FDCX address (fdcx1...), optionally .worker");
    };
    if sess.st.lock().unwrap().login.is_some() {
        sess.send(&err(rid, 20, "already authorized"));
        return;
    }
    if !sh.work_up.load(Ordering::Relaxed) {
        return fail("pool has no work from its node yet");
    }
    let Some(own_script) = sh.script_for(&addr) else {
        return fail("not a valid FDCX address");
    };
    let solo = sess.solo_port || pass.to_ascii_lowercase().contains("solo");
    let pay = if solo { own_script } else { sh.script_for(&sh.cfg.pool_address).unwrap_or_default() };
    let Some(t) = sh.latest().filter(|_| !pay.is_empty()) else {
        return fail("pool has no work from its node yet");
    };
    let agent = {
        let mut st = sess.st.lock().unwrap();
        st.login = Some((addr.clone(), worker.clone()));
        st.solo = solo;
        st.pay = pay;
        st.agent.clone()
    };
    liveips::login(&addr, &sess.peer, pass);
    sess.send(&ok(rid, json!(true)));
    agents::note(&addr, &worker, &agent);
    sh.log(&format!("session {} {} authorized {addr}.{worker}{} agent={:?}", sess.id, sess.peer, if solo { " (solo)" } else { "" }, agent));
    push_job(sh, sess, &t, true);
}

fn reject(sh: &Shared, sess: &Session, rid: &Value, code: i32, msg: &str) -> Value {
    sh.counters.rejected.fetch_add(1, Ordering::Relaxed);
    let mut st = sess.st.lock().unwrap();
    st.bad_in_a_row += 1;
    if st.bad_in_a_row > MAX_BAD_IN_A_ROW {
        sess.alive.store(false, Ordering::Relaxed);
    }
    err(rid, code, msg)
}

fn hex_u32(v: Option<&Value>) -> Option<u32> {
    let s = v?.as_str()?;
    (s.len() == 8).then_some(())?;
    u32::from_str_radix(s, 16).ok()
}

/// mining.submit [worker, job_id, extranonce2, ntime, nonce] (hex; ntime and nonce as 8-digit big-endian numbers).
fn submit(sh: &Arc<Shared>, sess: &Session, rid: &Value, p: &Value) -> Value {
    let job_id = p.get(1).and_then(|v| v.as_str()).unwrap_or("");
    let en2 = p.get(2).and_then(|v| v.as_str()).and_then(unhex).and_then(|v| <[u8; work::EN2_LEN]>::try_from(v).ok());
    let ntime = hex_u32(p.get(3));
    let nonce = hex_u32(p.get(4));
    let (addr, worker, solo, en1, session_diff, job) = {
        let mut st = sess.st.lock().unwrap();
        let Some((addr, worker)) = st.login.clone() else { return err(rid, 24, "unauthorized worker") };
        let now_i = Instant::now();
        if now_i.duration_since(st.second.0) >= Duration::from_secs(1) {
            st.second = (now_i, 0);
        }
        st.second.1 += 1;
        if st.second.1 > MAX_SUBMITS_PER_SEC {
            sess.alive.store(false, Ordering::Relaxed);
            return err(rid, 20, "too many submits");
        }
        let job = st.jobs.iter().find(|j| j.id == job_id).cloned();
        (addr, worker, st.solo, st.en1, st.sent_diff, job)
    };
    let Some(job) = job else { return reject(sh, sess, rid, 21, "Stale: job not found") };
    let Some(t) = sh.template(job.template) else { return reject(sh, sess, rid, 21, "Stale share") };
    if t.replaced.lock().unwrap().is_some_and(|r| r.elapsed() > STALE_GRACE) {
        return reject(sh, sess, rid, 21, "Stale share");
    }
    let (Some(en2), Some(ntime), Some(nonce)) = (en2, ntime, nonce) else {
        return reject(sh, sess, rid, 20, "Bad extranonce2, ntime or nonce");
    };
    if (ntime as u64) < t.time as u64 || ntime as u64 > now() + MAX_NTIME_AHEAD {
        return reject(sh, sess, rid, 20, "ntime out of range");
    }
    let mut extranonce = [0u8; 8];
    extranonce[..4].copy_from_slice(&en1);
    extranonce[4..].copy_from_slice(&en2);
    let cb = work::coinbase(&job.coinb1, &extranonce, &job.coinb2);
    let header = Header {
        version: t.version,
        prev: t.prev,
        merkle: work::merkle_root(&sha256d(&cb), &t.branch),
        time: ntime,
        bits: t.bits,
        nonce: nonce.to_le_bytes(),
    };
    if !sh.seen.lock().unwrap().insert(t.prev, header.bytes()) {
        return reject(sh, sess, rid, 22, "Duplicate share");
    }
    let hash = fdcx::pow_hash(&header.bytes());
    // A vardiff change sends set_difficulty before the new job; the miner may briefly mine the old job at the new
    // difficulty, so a share counts at the lower of the two.
    let diff = if session_diff > 0.0 { job.difficulty.min(session_diff) } else { job.difficulty };
    let share_target = work::target_from_diff(diff);
    if !work::le_leq(&hash, &share_target) {
        return reject(sh, sess, rid, 23, "Low difficulty share");
    }
    let block = work::le_leq(&hash, &t.target) && !t.dead.load(Ordering::Acquire) && !t.won.swap(true, Ordering::AcqRel);
    let work_done = work_of(&share_target);
    let mode = if solo { "solo" } else { "pplns" };
    sh.counters.accepted.fetch_add(1, Ordering::Relaxed);
    sh.record(0, json!({"ts": now(), "addr": addr, "worker": worker, "work": work_done, "height": t.height,
                        "block": block, "mode": mode}));
    agents::seen(&addr, &worker);
    liveips::seen(&addr, &sess.peer);
    sh.recent.lock().unwrap().push_back((Instant::now(), addr.clone(), worker.clone(), work_done, solo));
    let effort = {
        let mut rw = sh.round_work.lock().unwrap();
        *rw += work_done;
        let e = *rw / t.work.max(1.0);
        if block {
            *rw = 0.0;
        }
        e
    };
    if block {
        submit_block(sh, &t, &job, &header, &extranonce, &hash, &format!("{addr}.{worker}"), mode, effort);
    }
    vardiff(sh, sess);
    ok(rid, json!(true))
}

fn vardiff(sh: &Shared, sess: &Session) {
    let changed = {
        let mut st = sess.st.lock().unwrap();
        st.bad_in_a_row = 0;
        st.window_count += 1;
        let elapsed = st.window_start.elapsed();
        let mut changed = false;
        if st.window_count > RATE_HIGH * 2 || elapsed >= VARDIFF_WINDOW {
            let scaled = st.window_count as f64 * VARDIFF_WINDOW.as_secs_f64() / elapsed.as_secs_f64().max(1.0);
            let old = st.e;
            if scaled > RATE_HIGH as f64 && st.e < sh.cfg.max_e {
                let steps = ((scaled / 6.0).log2().floor() as i32).clamp(1, sh.cfg.max_e - st.e);
                st.e += steps;
            } else if scaled < RATE_LOW as f64 && st.e > sh.cfg.min_e {
                st.e -= 1;
            }
            changed = st.e != old;
            st.window_start = Instant::now();
            st.window_count = 0;
        }
        changed
    };
    if changed {
        if let Some(t) = sh.latest() {
            push_job(sh, sess, &t, false);
        }
    }
}

// ------------------------------------------------------------------------------------- stats

/// Reads the PPLNS fee from <data>/pool-config.json: {"fee_percent": 0.0}. A missing file is created with 0 %.
/// A broken file or out-of-range value keeps the current fee and is logged, so a typo never changes it by accident.
fn load_fees(sh: &Shared) {
    let path = sh.cfg.data.join("pool-config.json");
    if !path.exists() {
        let _ = std::fs::write(&path, "{\n  \"fee_percent\": 0.0\n}\n");
    }
    let parsed = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let Some(cfg) = parsed else {
        sh.log("pool-config.json does not parse; fee unchanged");
        return;
    };
    let Some(pct) = cfg.get("fee_percent").and_then(|v| v.as_f64()) else { return };
    if !(0.0..=10.0).contains(&pct) {
        sh.log(&format!("pool-config.json: fee_percent {pct} outside 0..10 %; unchanged"));
        return;
    }
    let bp = (pct * 100.0).round() as u32;
    let old = sh.fee_bp.swap(bp, Ordering::Relaxed);
    if old != bp {
        sh.log(&format!("fee_percent is now {:.2} % (was {:.2} %)", bp as f64 / 100.0, old as f64 / 100.0));
    }
}

fn stats_loop(sh: Arc<Shared>) {
    loop {
        thread::sleep(Duration::from_secs(10));
        load_fees(&sh);
        let mut by_addr: HashMap<String, (f64, HashMap<String, f64>, bool)> = HashMap::new();
        let total = {
            let mut recent = sh.recent.lock().unwrap();
            while recent.front().is_some_and(|r| r.0.elapsed() > HASHRATE_WINDOW) {
                recent.pop_front();
            }
            let mut total = 0.0;
            for (_, a, w, work, solo) in recent.iter() {
                total += work;
                let e = by_addr.entry(a.clone()).or_default();
                e.0 += work;
                *e.1.entry(w.clone()).or_default() += work;
                e.2 |= *solo;
            }
            total
        };
        let secs = HASHRATE_WINDOW.as_secs_f64().min((now() - sh.started).max(60) as f64);
        let t = sh.latest();
        let miners: Vec<Value> = by_addr
            .iter()
            .map(|(a, (w, ws, solo))| {
                json!({"addr": a, "hashrate": w / secs, "solo": solo,
                       "workers": ws.iter().map(|(n, x)| json!({"name": n, "hashrate": x / secs})).collect::<Vec<_>>()})
            })
            .collect();
        let peers = sh.peers.load(Ordering::Relaxed);
        let st = json!({
            "updated": now(), "started": sh.started, "name": sh.cfg.name,
            "node_online": sh.node_up.load(Ordering::Relaxed) && sh.work_up.load(Ordering::Relaxed),
            "peer_online": peers > 0, "peers": peers,
            "sessions": sh.sessions.lock().unwrap().len(),
            "hashrate": total / secs, "unit": "H/s",
            "fee_percent": sh.fee_bp.load(Ordering::Relaxed) as f64 / 100.0,
            "solo_fee_percent": 0.0,
            "height": t.as_ref().map(|t| t.height),
            "difficulty": t.as_ref().map(|t| t.difficulty),
            "network_work_per_block": t.as_ref().map(|t| t.work),
            "round_effort": t.as_ref().map(|t| *sh.round_work.lock().unwrap() / t.work.max(1.0)),
            "pool_address": sh.cfg.pool_address,
            "accepted": sh.counters.accepted.load(Ordering::Relaxed),
            "rejected": sh.counters.rejected.load(Ordering::Relaxed),
            "blocks_submitted": sh.counters.blocks_submitted.load(Ordering::Relaxed),
            "blocks_accepted": sh.counters.blocks_accepted.load(Ordering::Relaxed),
            "miners": miners,
            "job_age_s": t.as_ref().map(|t| t.created.elapsed().as_secs()),
        });
        let tmp = sh.cfg.data.join("stats.json.tmp");
        if std::fs::write(&tmp, serde_json::to_vec_pretty(&st).unwrap()).is_ok() {
            let _ = std::fs::rename(&tmp, sh.cfg.data.join("stats.json"));
        }
    }
}

/// The round's work so far, rebuilt from the share log so a restart does not reset the round effort: the work of
/// every share after the last block share (the same rule the live count uses).
fn round_work_from_log(path: &std::path::Path) -> f64 {
    let Ok(f) = File::open(path) else { return 0.0 };
    let mut work = 0.0;
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        work += v.get("work").and_then(Value::as_f64).unwrap_or(0.0);
        if v.get("block").and_then(Value::as_bool) == Some(true) {
            work = 0.0;
        }
    }
    work
}

fn new_shared(cfg: Config, files: (File, File, File), rpc: Rpc, seed_en: u32) -> Arc<Shared> {
    Arc::new(Shared {
        rpc,
        scripts: Mutex::new(HashMap::new()),
        templates: Mutex::new(VecDeque::new()),
        seen: Mutex::new(dedupe::Seen::new()),
        sessions: Mutex::new(Vec::new()),
        recent: Mutex::new(VecDeque::new()),
        next_session: AtomicU64::new(1),
        next_template: AtomicU64::new(1),
        next_en: AtomicU32::new(seed_en),
        node_up: AtomicBool::new(false),
        work_up: AtomicBool::new(false),
        peers: AtomicU64::new(0),
        kick: AtomicBool::new(false),
        fee_bp: AtomicU32::new(0),
        round_work: Mutex::new(round_work_from_log(&cfg.data.join("shares.jsonl"))),
        counters: Counters::default(),
        files: Mutex::new(files),
        started: now(),
        cfg,
    })
}

fn main() {
    let cfg = config();
    std::fs::create_dir_all(&cfg.data).expect("create the data directory");
    let open = |n: &str| OpenOptions::new().create(true).append(true).open(cfg.data.join(n)).expect("open log file");
    let files = (open("shares.jsonl"), open("blocks.jsonl"), open("pool.log"));
    let (user, password) = if cfg.rpc_cred.is_empty() {
        (String::new(), String::new())
    } else {
        rpc::credentials(&cfg.rpc_cred).unwrap_or_else(|e| panic!("{e}"))
    };
    let rpc = Rpc::new(&cfg.node_rpc, &user, &password).unwrap_or_else(|e| panic!("{e}"));
    let seed_en = (now() as u32).wrapping_mul(2_654_435_761) ^ std::process::id();
    let t0 = Instant::now();
    assert!(fdcx::init(), "FDCXHash: cannot allocate the light cache");
    let init_ms = t0.elapsed().as_millis();
    let sh = new_shared(cfg, files, rpc, seed_en);
    load_fees(&sh);
    sh.log(&format!(
        "{} {} starting: node {}, pool address {}, share difficulty 2^{} (2^{}..2^{}), FDCXHash light cache {} ms{}{}",
        sh.cfg.name,
        env!("CARGO_PKG_VERSION"),
        sh.cfg.node_rpc,
        sh.cfg.pool_address,
        sh.cfg.start_e,
        sh.cfg.min_e,
        sh.cfg.max_e,
        init_ms,
        if sh.cfg.min_job_diff > 0.0 { format!(", TEST job difficulty floor {}", sh.cfg.min_job_diff) } else { String::new() },
        if sh.cfg.require_peers { "" } else { ", serving work without peers (test chain)" }
    ));
    {
        let s = sh.clone();
        thread::spawn(move || node_loop(s));
    }
    agents::start(sh.cfg.data.clone());
    liveips::start(sh.cfg.data.clone());
    {
        let s = sh.clone();
        thread::spawn(move || stats_loop(s));
    }
    let accept = |addr: String, solo: bool, sh: Arc<Shared>| {
        let listener = TcpListener::bind(&addr).unwrap_or_else(|e| panic!("listen {addr}: {e}"));
        sh.log(&format!("stratum (fdcxhash) listening on {addr} ({})", if solo { "solo" } else { "PPLNS" }));
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    let sh2 = sh.clone();
                    let ip = s.peer_addr().map(|a| a.ip()).unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
                    match limits::conns().admit(ip) {
                        Ok(slot) => {
                            thread::spawn(move || {
                                let _slot = slot;
                                serve_miner(sh2, s, solo)
                            });
                        }
                        Err(why) => {
                            if limits::conns().log_due() {
                                sh2.log(&format!("connection from {ip} refused: {why}"));
                            }
                        }
                    }
                }
                Err(e) => sh.log(&format!("accept failed: {e}")),
            }
        }
    };
    {
        let (sh2, addr) = (sh.clone(), sh.cfg.listen_solo.clone());
        thread::spawn(move || accept(addr, true, sh2));
    }
    accept(sh.cfg.listen.clone(), false, sh.clone());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_work_restarts_after_the_last_block() {
        let path = std::env::temp_dir().join(format!("fdcx-round-work-{}.jsonl", std::process::id()));
        std::fs::write(
            &path,
            concat!(
                "{\"work\":2.0,\"block\":false}\n",
                "{\"work\":3.0,\"block\":true}\n",
                "{\"work\":1.5,\"block\":false}\n",
                "not json\n",
                "{\"work\":4.0,\"block\":false}\n",
            ),
        )
        .unwrap();
        let work = round_work_from_log(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(work, 5.5);
        assert_eq!(round_work_from_log(&path), 0.0);
    }

    #[test]
    fn template_parse() {
        let v = json!({"height": 5, "previousblockhash": "11".repeat(32), "version": 0x20000000, "bits": "1d00ffff",
                       "target": format!("00000000ffff{}", "0".repeat(52)), "curtime": 1796990122u64, "coinbasevalue": 6400000000u64,
                       "transactions": [{"data": "abcd", "txid": "22".repeat(32), "hash": "33".repeat(32)}],
                       "default_witness_commitment": "6a24aa21a9ed".to_string() + &"44".repeat(32)});
        let t = parse_template(&v).unwrap();
        assert_eq!(t.height, 5);
        assert_eq!(t.bits, 0x1d00_ffff);
        assert_eq!(t.version, 0x2000_0000);
        assert_eq!(t.txs, vec![vec![0xab, 0xcd]]);
        assert_eq!(t.branch, vec![[0x22u8; 32]]);
        assert!((work::diff_of_target(&t.target) - 1.0).abs() < 1e-9);
        let mut bad = v.clone();
        bad["target"] = json!("00".repeat(32));
        assert!(parse_template(&bad).is_none());
    }

    #[test]
    fn logins() {
        let a = "fdcx1qehx6yq3y4njjnz29dqgjwnwh0rnzka45vn4m88";
        assert_eq!(parse_login(&format!("{a}.rig1")).unwrap(), (a.to_string(), "rig1".to_string()));
        assert_eq!(parse_login(a).unwrap().1, "default");
        assert!(parse_login(&format!("{a}.bad worker")).is_none());
        assert!(parse_login("0x1234").is_none());
    }

    #[test]
    fn vardiff_exponents() {
        assert_eq!(log2_round(0.03125), -5);
        assert_eq!(log2_round(1.0 / 1024.0), -10);
        assert_eq!(log2_round(1048576.0), 20);
        assert_eq!(diff_of_e(-5), 0.03125);
    }
}

#[cfg(test)]
mod nowork_tests {
    use super::*;

    fn shared_without_work() -> Arc<Shared> {
        let data = std::env::temp_dir().join(format!("fdcx-pool-nowork-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(data.join(n)).unwrap();
        let files = (open("shares.jsonl"), open("blocks.jsonl"), open("pool.log"));
        let cfg = Config {
            listen: "127.0.0.1:0".into(),
            listen_solo: "127.0.0.1:0".into(),
            node_rpc: "http://127.0.0.1:9".into(),
            rpc_cred: String::new(),
            pool_address: "fdcx1qehx6yq3y4njjnz29dqgjwnwh0rnzka45vn4m88".into(),
            data,
            start_e: -5,
            min_e: -10,
            max_e: 20,
            poll_ms: 250,
            refresh_s: 30,
            require_peers: true,
            min_job_diff: 0.0,
            name: "test".into(),
        };
        let rpc = Rpc::new(&cfg.node_rpc, "", "").unwrap();
        new_shared(cfg, files, rpc, 1)
    }

    /// 16 Dec 2026: stratum extensions get answers that keep the miner connected (suprminer's HashGate probe gets
    /// Suprnova's own reply); other protocols' methods stay "unknown method".
    #[test]
    fn extension_methods_keep_the_miner_and_other_protocols_stay_refused() {
        let sh = shared_without_work();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let t = {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false))
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut r = BufReader::new(c.try_clone().unwrap());
        let mut ask = |req: &str| -> Value {
            c.write_all(format!("{req}\n").as_bytes()).unwrap();
            let mut line = String::new();
            assert!(r.read_line(&mut line).unwrap() > 0, "the pool must answer and keep the connection");
            serde_json::from_str(&line).unwrap()
        };
        assert_eq!(
            ask(r#"{"id":4,"method":"mining.hashgate","params":{"miner":"suprminer","protocol":1,"version":"1.9.97","worker":"fdcx1.rig"}}"#),
            json!({"id": 4, "result": null, "error": [20, "Not supported", null]})
        );
        assert_eq!(
            ask(r#"{"id":5,"method":"mining.configure","params":[["version-rolling","minimum-difficulty"],{"version-rolling.mask":"1fffe000"}]}"#),
            json!({"id": 5, "result": {"version-rolling": false, "minimum-difficulty": false}, "error": null})
        );
        assert_eq!(ask(r#"{"id":6,"method":"mining.configure","params":[]}"#), json!({"id": 6, "result": {}, "error": null}));
        for (id, m) in [(7, "mining.extranonce.subscribe"), (8, "mining.suggest_difficulty"), (9, "mining.suggest_target"),
                        (10, "mining.multi_version"), (11, "mining.hashrate"), (12, "eth_submitHashrate")] {
            assert_eq!(ask(&format!(r#"{{"id":{id},"method":"{m}","params":[1]}}"#)), json!({"id": id, "result": true, "error": null}), "{m}");
        }
        assert_eq!(ask(r#"{"id":13,"method":"mining.ping","params":[]}"#), json!({"id": 13, "result": "pong", "error": null}));
        assert_eq!(ask(r#"{"id":14,"method":"ping"}"#), json!({"id": 14, "result": "pong", "error": null}));
        assert_eq!(ask(r#"{"id":15,"method":"keepalived","params":{"id":"x"}}"#), json!({"id": 15, "result": {"status": "KEEPALIVED"}, "error": null}));
        for (id, m) in [(16, "eth_submitLogin"), (17, "eth_getWork"), (18, "kobold.ping"), (19, "login"), (20, "mining.hashgate.hello")] {
            assert_eq!(ask(&format!(r#"{{"id":{id},"method":"{m}","params":[]}}"#)), json!({"id": id, "result": null, "error": [20, "unknown method", null]}), "{m}");
        }
        c.shutdown(std::net::Shutdown::Both).unwrap();
        t.join().unwrap();
    }

    /// A miner that authorizes while the pool has no work gets the error and the pool closes the connection, so the
    /// miner reconnects instead of waiting on a dead session (29 Nov, PeerCash).
    #[test]
    fn authorize_without_work_is_refused_and_closed() {
        let sh = shared_without_work();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        let t = {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false))
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"fdcxminer/1.0.0\"]}\n").unwrap();
        c.write_all(b"{\"id\":2,\"method\":\"mining.authorize\",\"params\":[\"fdcx1qehx6yq3y4njjnz29dqgjwnwh0rnzka45vn4m88.rig1\",\"x\"]}\n").unwrap();
        let mut r = BufReader::new(c);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 1);
        assert_eq!(v["result"][2], 4, "extranonce2 size");
        assert_eq!(v["result"][1].as_str().unwrap().len(), 8, "extranonce1 = 4 bytes");
        line.clear();
        r.read_line(&mut line).unwrap();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 2);
        assert_eq!(v["error"][1], "pool has no work from its node yet");
        line.clear();
        assert_eq!(r.read_line(&mut line).expect("the pool must close the connection"), 0, "{line}");
        t.join().unwrap();
        assert!(sh.sessions.lock().unwrap().is_empty());
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    const ADDR: &str = "fdcx1qehx6yq3y4njjnz29dqgjwnwh0rnzka45vn4m88";

    fn template(id: u64, time: u32) -> Arc<Template> {
        let target = [0u8; 32];
        Arc::new(Template {
            id, height: 100, version: 0x2000_0000, prev: [7; 32], bits: 0x1d00_ffff, time, target, work: 1e12,
            difficulty: 1000.0, branch: Vec::new(), txs: Vec::new(), value: 6_400_000_000, commitment: None,
            created: Instant::now(), replaced: Mutex::new(None), dead: AtomicBool::new(false), won: AtomicBool::new(false),
        })
    }

    /// The same share on a later job with the same content (the 30 s refresh, ntime set ahead) counts once.
    #[test]
    fn a_share_counts_once() {
        assert!(fdcx::init());
        let data = std::env::temp_dir().join(format!("fdcx-pool-replay-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(data.join(n)).unwrap();
        let files = (open("shares.jsonl"), open("blocks.jsonl"), open("pool.log"));
        let cfg = Config {
            listen: "127.0.0.1:0".into(), listen_solo: "127.0.0.1:0".into(), node_rpc: "http://127.0.0.1:9".into(),
            rpc_cred: String::new(), pool_address: ADDR.into(), data, start_e: -32, min_e: -32, max_e: 20,
            poll_ms: 250, refresh_s: 30, require_peers: true, min_job_diff: 0.0, name: "test".into(),
        };
        let rpc = Rpc::new(&cfg.node_rpc, "", "").unwrap();
        let sh = new_shared(cfg, files, rpc, 1);
        sh.scripts.lock().unwrap().insert(ADDR.into(), vec![0x00, 0x14, 0xaa, 0xbb]);
        sh.work_up.store(true, Ordering::Relaxed);
        let t = now() as u32;
        install(&sh, template(1, t));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        {
            let sh = sh.clone();
            thread::spawn(move || serve_miner(sh, s, false));
        }
        c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut w = c.try_clone().unwrap();
        let mut r = BufReader::new(c);
        let mut read = || -> Value {
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        };
        let mut id = 0;
        let mut jobs: Vec<String> = Vec::new();
        let mut ask = |method: &str, params: Value, jobs: &mut Vec<String>| -> Value {
            id += 1;
            writeln!(w, "{}", json!({"id": id, "method": method, "params": params})).unwrap();
            loop {
                let v = read();
                if v["method"] == "mining.notify" {
                    jobs.push(v["params"][0].as_str().unwrap().to_string());
                }
                if v["id"] == json!(id) {
                    return v;
                }
            }
        };
        ask("mining.subscribe", json!(["t"]), &mut jobs);
        assert_eq!(ask("mining.authorize", json!([ADDR, "x"]), &mut jobs)["result"], true);
        ask("mining.ping", json!([]), &mut jobs);
        let ahead = format!("{:08x}", t + 60);
        let submit = |job: &str, nonce: u32| json!(["w", job, "00000001", ahead, format!("{nonce:08x}")]);
        let first = jobs[0].clone();
        let nonce = (0..5000u32)
            .find(|n| ask("mining.submit", submit(&first, *n), &mut jobs)["result"] == true)
            .expect("an easy share");
        assert_eq!(ask("mining.submit", submit(&first, nonce), &mut jobs)["error"][1], "Duplicate share");
        install(&sh, template(2, t + 30));
        ask("mining.ping", json!([]), &mut jobs);
        let next = jobs.last().unwrap().clone();
        assert_ne!(next, first);
        assert_eq!(ask("mining.submit", submit(&next, nonce), &mut jobs)["error"][1], "Duplicate share", "on the next job");
    }
}
