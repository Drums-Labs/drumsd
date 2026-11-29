//! Capacity control on one host (drumsd_core::capacity has the model): per-template footprint estimates from
//! sampled env usage, admission of creates, captures and forks against what admitted envs will grow to, and
//! GET /v1/capacity.

use super::{ApiError, Manager, R};
use drumsd_core::capacity::{self as cap, Amounts, Estimator, HostCap, Tracked, RESOURCES};
use drumsd_linux::{cgroup, forget, slotfs};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

/// One live env as the sampler last saw it.
#[derive(Clone, Debug)]
pub struct LiveEnv {
    pub template: String,
    pub current: Amounts,
    pub peak: Amounts,
    cpu_usec: Option<(u64, Instant)>,
}

/// Capacity state of the manager.
#[derive(Default)]
pub struct CapState {
    pub est: StdMutex<Estimator>,
    /// slot id -> last sample
    pub live: StdMutex<BTreeMap<String, LiveEnv>>,
    /// admitted requests whose envs may not exist yet: id -> (template, envs, captures)
    pub pending: StdMutex<BTreeMap<u64, (String, u64, u64)>>,
    pub seq: AtomicU64,
    /// checkpoint or slot id -> template (memoized lineage)
    pub tpl: StdMutex<BTreeMap<String, String>>,
    /// last refusals (newest last)
    pub refusals: StdMutex<VecDeque<Value>>,
    pub counts: StdMutex<BTreeMap<String, u64>>,
}

/// Releases a pending reservation when the request ends (its envs, if any, are then tracked as live).
pub struct CapGuard {
    st: Arc<CapState>,
    id: u64,
}

impl Drop for CapGuard {
    fn drop(&mut self) {
        self.st.pending.lock().unwrap().remove(&self.id);
    }
}

fn host_cpus() -> f64 {
    std::thread::available_parallelism().map(|n| n.get() as f64).unwrap_or(1.0)
}

fn statvfs_total_used(p: &std::path::Path) -> Option<(u64, u64)> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let total = st.f_blocks as u64 * st.f_frsize as u64;
    let free = st.f_bfree as u64 * st.f_frsize as u64;
    Some((total, total.saturating_sub(free)))
}

/// The state store is tmpfs (RAM-backed).
fn is_tmpfs(p: &std::path::Path) -> bool {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return false };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statfs(c.as_ptr(), &mut st) } == 0) && st.f_type as i64 == 0x0102_1994
}

fn read_u64(p: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

fn cpu_usage_usec(cg: &std::path::Path) -> Option<u64> {
    let s = std::fs::read_to_string(cg.join("cpu.stat")).ok()?;
    s.lines().find(|l| l.starts_with("usage_usec")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse().ok())
}

impl Manager {
    fn capc(&self) -> &cap::CapacityConfig {
        &self.cfg.capacity
    }

    /// The template of a checkpoint: an installed image or a named saved state is its own; an unnamed state (a
    /// fork's, recorded at capture) is its source env's. After a restart the capture-time record is gone: a state with
    /// delete_with_children (a fork's, keep_state=false) whose source env still exists inherits it; anything else is
    /// its own template.
    pub fn template_of_ckpt(&self, id: &str) -> String {
        if let Some(t) = self.cap.tpl.lock().unwrap().get(id) {
            return t.clone();
        }
        let src = self.ckpts.read().unwrap().get(id).and_then(|c| c.delete_with_children.then(|| c.captured_from.clone()).flatten());
        let t = match src {
            Some(slot_id) if slot_id != id && self.slots.read().unwrap().contains_key(&slot_id) => self.template_of_slot(&slot_id),
            _ => id.to_string(),
        };
        self.cap.tpl.lock().unwrap().insert(id.to_string(), t.clone());
        t
    }

    /// The template of an env: its checkpoint's.
    pub fn template_of_slot(&self, id: &str) -> String {
        if let Some(t) = self.cap.tpl.lock().unwrap().get(id) {
            return t.clone();
        }
        let ck = self.slots.read().unwrap().get(id).map(|s| s.view.read().unwrap().checkpoint.clone());
        let t = match ck {
            Some(c) => self.template_of_ckpt(&c),
            None => id.to_string(),
        };
        self.cap.tpl.lock().unwrap().insert(id.to_string(), t.clone());
        t
    }

    /// Measured host capacity and use: memory from /proc/meminfo, state store from statvfs, CPU from the live envs.
    pub fn host_cap(&self) -> HostCap {
        let h = self.host_mem();
        let (st_total, st_used) = statvfs_total_used(&self.cfg.state_dir).unwrap_or((0, 0));
        let cpu_used: f64 = self.cap.live.lock().unwrap().values().map(|l| l.current.cpu).sum();
        HostCap {
            cap: Amounts::new(h.mem_total_mib as f64, (st_total >> 20) as f64, host_cpus() * 1000.0 * self.capc().cpu_overcommit),
            used: Amounts::new(h.mem_total_mib.saturating_sub(h.mem_available_mib) as f64, (st_used >> 20) as f64, cpu_used),
            state_in_memory: is_tmpfs(&self.cfg.state_dir),
        }
    }

    /// Envs admission charges: every live env (at its last sample; 0 if not sampled yet) and every pending request.
    fn tracked(&self) -> Vec<Tracked> {
        let live = self.cap.live.lock().unwrap().clone();
        let mut v: Vec<Tracked> = vec![];
        let ids: Vec<String> =
            self.slots.read().unwrap().values().filter(|s| !s.view.read().unwrap().state.is_terminal()).map(|s| s.view.read().unwrap().id.clone()).collect();
        for id in ids {
            match live.get(&id) {
                Some(l) => v.push(Tracked { template: l.template.clone(), current: l.current }),
                None => v.push(Tracked { template: self.template_of_slot(&id), current: Amounts::default() }),
            }
        }
        v
    }

    fn reserved_now(&self) -> Amounts {
        let c = self.capc();
        let e = self.cap.est.lock().unwrap().clone();
        let pending = self.cap.pending.lock().unwrap().clone();
        // an env that exists but was not sampled yet is (usually) one a pending request is building: charge each
        // template's unsampled envs only beyond what its pending requests already reserve
        let mut pend_envs: BTreeMap<String, u64> = BTreeMap::new();
        for (t, k, _) in pending.values() {
            *pend_envs.entry(t.clone()).or_default() += k;
        }
        let tracked = self.tracked();
        let mut unsampled: BTreeMap<String, u64> = BTreeMap::new();
        let sampled: Vec<Tracked> = tracked
            .into_iter()
            .filter(|t| {
                let s = t.current != Amounts::default();
                if !s {
                    *unsampled.entry(t.template.clone()).or_default() += 1;
                }
                s
            })
            .collect();
        let mut r = cap::reserved(c, &e, &sampled);
        for (t, n) in unsampled {
            let extra = n.saturating_sub(pend_envs.get(&t).copied().unwrap_or(0));
            r = r.add(&e.est(c, &t).scale(extra as f64));
        }
        for (t, k, caps) in pending.values() {
            r = r.add(&cap::need(c, &e.est(c, t), *k, *caps));
        }
        r
    }

    /// Admit `k` envs (and `captures` captures) of `template`, or refuse with 429 insufficient_capacity. The
    /// reservation is held by the guard until the request ends; its envs are then charged as live envs.
    pub fn admit_capacity(&self, op: &str, template: &str, k: u64, captures: u64, layer_mib: u64) -> R<Option<CapGuard>> {
        let c = self.capc();
        if !c.enabled {
            return Ok(None);
        }
        if layer_mib > 0 {
            self.cap.est.lock().unwrap().note_layer(c, template, layer_mib as f64);
        }
        // one decision at a time: two concurrent requests must not both count the same free space
        let _serial = self.cap_admit_lock.lock().unwrap();
        let h = self.host_cap();
        let reserved = self.reserved_now();
        let e = self.cap.est.lock().unwrap().clone();
        match cap::decide(c, &e, &h, &reserved, template, k, captures) {
            Ok(()) => {
                let id = self.cap.seq.fetch_add(1, SeqCst);
                self.cap.pending.lock().unwrap().insert(id, (template.to_string(), k, captures));
                *self.cap.counts.lock().unwrap().entry(format!("admitted:{op}")).or_default() += 1;
                Ok(Some(CapGuard { st: self.cap.clone(), id }))
            }
            Err(r) => {
                let key = format!("refused:{op}:{}", r.resource.name());
                *self.cap.counts.lock().unwrap().entry(key).or_default() += 1;
                self.metrics.inc("drumsd_capacity_refused_total", &[("op", op), ("resource", r.resource.name())], 1.0);
                let ev = json!({"capacity_refused": {"op": op, "template": template, "k": k, "resource": r.resource.name(),
                                "need": r.need.round(), "free": r.free.round(), "shortfall": r.shortfall.round(), "unit": r.unit,
                                "admit_able": r.admit_able, "at": drumsd_linux::now_epoch()}});
                self.event(ev.clone());
                {
                    let mut q = self.cap.refusals.lock().unwrap();
                    q.push_back(ev);
                    while q.len() > 200 {
                        q.pop_front();
                    }
                }
                let msg = r.message.clone();
                Err(ApiError::new(429, msg).with(json!({"code": "insufficient_capacity", "resource": r.resource.name(), "capacity": *r})))
            }
        }
    }

    /// One pass over the live envs: memory.current of the env's cgroup, bytes of its slot directory on the state
    /// store (its writable layer and whatever it captured), CPU rate since the last pass. Blocking (walks trees).
    pub fn sample_capacity(&self) {
        let ids: Vec<(String, u32)> = self
            .slots
            .read()
            .unwrap()
            .values()
            .filter_map(|s| {
                let v = s.view.read().unwrap();
                (!v.state.is_terminal()).then(|| (v.id.clone(), v.num))
            })
            .collect();
        let prev = self.cap.live.lock().unwrap().clone();
        let mut next = BTreeMap::new();
        let now = Instant::now();
        for (id, num) in ids {
            let template = self.template_of_slot(&id);
            let marker = slotfs::marker_for(&self.cfg.state_dir, num);
            let cg = cgroup::slot_cg(&marker);
            let mem = read_u64(&cg.join("memory.current")).unwrap_or(0) as f64 / 1048576.0;
            let state = forget::dir_bytes(&slotfs::paths(&self.cfg.state_dir, num).dir) as f64 / 1048576.0;
            let usec = cpu_usage_usec(&cg);
            let p = prev.get(&id);
            let cpu = match (usec, p.and_then(|p| p.cpu_usec)) {
                (Some(u), Some((u0, t0))) if u >= u0 => {
                    let dt = now.duration_since(t0).as_secs_f64().max(0.001);
                    (u - u0) as f64 / dt / 1000.0 // usec per second / 1000 = millicores
                }
                _ => p.map(|p| p.current.cpu).unwrap_or(0.0),
            };
            let current = Amounts::new(mem, state, cpu);
            let peak = p.map(|p| p.peak.map(|r, v| v.max(current.get(r)))).unwrap_or(current);
            next.insert(id, LiveEnv { template, current, peak, cpu_usec: usec.map(|u| (u, now)) });
        }
        let live: Vec<(String, Amounts)> = next.values().map(|l| (l.template.clone(), l.current)).collect();
        // envs that vanished without passing through destroy (failed creates): their peak still counts
        let gone: Vec<LiveEnv> = prev.iter().filter(|(k, _)| !next.contains_key(*k)).map(|(_, v)| v.clone()).collect();
        *self.cap.live.lock().unwrap() = next;
        let c = self.capc().clone();
        let mut e = self.cap.est.lock().unwrap();
        for g in gone {
            if g.peak.state > 0.0 || g.peak.memory > 0.0 {
                e.record_end(&c, &g.template, g.peak);
            }
        }
        e.set_live(&live);
        let _ = self.journal.put("meta", "capacity", &*e);
    }

    /// An env was destroyed: its peaks feed its template's estimate.
    pub fn capacity_env_ended(&self, id: &str) {
        let l = self.cap.live.lock().unwrap().remove(id);
        self.cap.tpl.lock().unwrap().remove(id);
        if let Some(l) = l {
            let c = self.capc().clone();
            let mut e = self.cap.est.lock().unwrap();
            e.record_end(&c, &l.template, l.peak);
            let _ = self.journal.put("meta", "capacity", &*e);
        }
    }

    /// Start the sampler (every `capacity.sample_interval_s`).
    pub fn start_capacity_sampler(self: &Arc<Self>) {
        if let Ok(Some(e)) = self.journal.get::<Estimator>("meta", "capacity") {
            *self.cap.est.lock().unwrap() = e;
        }
        if !self.cfg.capacity.enabled {
            return;
        }
        let w = Arc::downgrade(self);
        let every = std::time::Duration::from_secs_f64(self.cfg.capacity.sample_interval_s.clamp(1.0, 600.0));
        tokio::spawn(async move {
            loop {
                let Some(m) = w.upgrade() else { return };
                let _ = tokio::task::spawn_blocking(move || m.sample_capacity()).await;
                tokio::time::sleep(every).await;
            }
        });
    }

    /// GET /v1/capacity: caps, use, growth reserved, per-template estimates and how many envs of each fit now.
    pub fn capacity_view(&self) -> Value {
        let c = self.capc();
        let h = self.host_cap();
        let reserved = self.reserved_now();
        let e = self.cap.est.lock().unwrap().clone();
        let mut names: Vec<String> = e.templates.keys().cloned().collect();
        for id in self.ckpts.read().unwrap().keys() {
            let t = self.template_of_ckpt(id);
            if !names.contains(&t) {
                names.push(t);
            }
        }
        let live = self.cap.live.lock().unwrap().clone();
        let templates: BTreeMap<String, Value> = names
            .iter()
            .map(|t| {
                let te = e.templates.get(t).cloned().unwrap_or_default();
                let n_live = live.values().filter(|l| &l.template == t).count();
                (
                    t.clone(),
                    json!({"est": e.est(c, t), "source": te.source(c), "ended_envs": te.ended, "window_p95": te.window_p95(),
                           "live_envs": n_live, "live_max": te.live_max,
                           "admit_able": cap::admit_able(c, &e, &h, &reserved, t)}),
                )
            })
            .collect();
        let free = cap::free(c, &h, &reserved);
        let util: BTreeMap<&str, f64> =
            RESOURCES.iter().map(|&r| (r.name(), ((h.used.get(r) + reserved.get(r)) / h.cap.get(r).max(1.0) * 1000.0).round() / 1000.0)).collect();
        json!({"enabled": c.enabled, "config": c, "cap": h.cap, "used": h.used, "reserved": reserved,
               "limit": cap::limit(c, &h), "free": free, "utilization": util,
               "pending_requests": self.cap.pending.lock().unwrap().len(), "live_envs": live.len(),
               "templates": templates, "counts": *self.cap.counts.lock().unwrap(),
               "recent_refusals": self.cap.refusals.lock().unwrap().iter().rev().take(20).cloned().collect::<Vec<_>>()})
    }
}
