//! Capacity control: admit a create or fork only if the host can hold what it will grow into.
//!
//! Why: in a training run (program train-cheaper, deviation D-P2-5) a single host with a 440 GB state tmpfs served
//! FreeCAD desktops forked into groups of 8. Admission checked free space when each fork started, and a fork's
//! children were charged a fixed 256 MiB each. The envs then grew (each FreeCAD env holds ~8 GB of state once
//! running, its 3.1 GB writable layer copied again at every capture), the tmpfs filled, and 51 episodes failed
//! mid-run with `/screenshot did not return a PNG`. A check of free space *now* cannot see growth that has not
//! happened yet, so this module charges every env what envs of its template are measured to grow to.
//!
//! The model, per resource r (memory, state store, CPU):
//!
//! * `est_r(t)`: the footprint of one env of template t (the installed image or saved state at the root of its
//!   lineage: a fork's children are envs of their parent's template). It is measured: the p95 of the peak usage of
//!   the last `window` envs of t, smoothed by an EWMA so one odd env cannot swing it. Until `min_samples` envs have
//!   ended it is the larger of a conservative default and anything seen so far. A live env already above the
//!   estimate raises it at once: a template much larger than the default is not admitted on the default's terms
//!   while its first envs are still running (the D-P2-5 template was 8x the default and no env ever ended
//!   before the store was full).
//! * `used_r`: what the host measures now (MemTotal - MemAvailable, statvfs of the state store, CPU in use).
//! * `reserved_r`: growth already promised: for every admitted env (live or still being built) `max(0, est_r(t) -
//!   current_r(env))`, plus the capture a fork makes. This is the part D-P2-5 lacked: a promise lasts as long as the
//!   env, not as long as the request that made it.
//! * Admit a request for k envs of t iff, for every r: `used_r + reserved_r + k * est_r(t) <= cap_r * (1 -
//!   headroom_r)`. Otherwise refuse with HTTP 429 `insufficient_capacity`, naming the binding resource and its
//!   shortfall; nothing is started, so a fork is either built whole or not at all.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    Memory,
    State,
    Cpu,
}

pub const RESOURCES: [Resource; 3] = [Resource::Memory, Resource::State, Resource::Cpu];

impl Resource {
    pub fn name(&self) -> &'static str {
        match self {
            Resource::Memory => "memory",
            Resource::State => "state",
            Resource::Cpu => "cpu",
        }
    }
    pub fn unit(&self) -> &'static str {
        match self {
            Resource::Memory | Resource::State => "MiB",
            Resource::Cpu => "millicores",
        }
    }
}

/// One amount per resource: memory and state store in MiB, CPU in millicores.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Amounts {
    pub memory: f64,
    pub state: f64,
    pub cpu: f64,
}

impl Amounts {
    pub fn new(memory: f64, state: f64, cpu: f64) -> Self {
        Amounts { memory, state, cpu }
    }
    pub fn get(&self, r: Resource) -> f64 {
        match r {
            Resource::Memory => self.memory,
            Resource::State => self.state,
            Resource::Cpu => self.cpu,
        }
    }
    pub fn set(&mut self, r: Resource, v: f64) {
        match r {
            Resource::Memory => self.memory = v,
            Resource::State => self.state = v,
            Resource::Cpu => self.cpu = v,
        }
    }
    pub fn map(&self, f: impl Fn(Resource, f64) -> f64) -> Amounts {
        let mut o = Amounts::default();
        for r in RESOURCES {
            o.set(r, f(r, self.get(r)));
        }
        o
    }
    pub fn add(&self, o: &Amounts) -> Amounts {
        self.map(|r, v| v + o.get(r))
    }
    pub fn scale(&self, k: f64) -> Amounts {
        self.map(|_, v| v * k)
    }
    /// Component-wise max(0, self - o).
    pub fn growth_over(&self, cur: &Amounts) -> Amounts {
        self.map(|r, v| (v - cur.get(r)).max(0.0))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CapacityConfig {
    /// Off: the older admission (memory floor, PSI, state free space now) is the only check.
    pub enabled: bool,
    /// Fraction of each resource's capacity never promised to envs.
    pub headroom: Amounts,
    /// The estimate for a template with fewer than `min_samples` ended envs (and the floor before then).
    pub default_est: Amounts,
    /// Envs per template whose peaks the p95 is taken over.
    pub window: usize,
    pub min_samples: usize,
    /// EWMA weight of each new window p95 (0..1).
    pub ewma_alpha: f64,
    /// CPU is compressible: capacity is host millicores x this factor.
    pub cpu_overcommit: f64,
    /// A fork's captured state, as a fraction of one env's state estimate (the capture copies the writable layer;
    /// the measured FreeCAD capture is ~3.1 GB of an ~8 GB env).
    pub capture_state_frac: f64,
    /// Seconds between usage samples of the live envs.
    pub sample_interval_s: f64,
    /// Before a template has `min_samples` ended envs, its state estimate is at least this many times the writable
    /// layer each new env copies from its source (measured: a FreeCAD env peaks at ~8.2 GB of state from a 3.1 GB
    /// layer, 2.6x: its own copy, the restore's working copy, files it writes). Without this an unmeasured template
    /// is charged the default and a cold burst of forks overfills the store (see the D-P2-5 trace test).
    pub layer_growth_factor: f64,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        CapacityConfig {
            enabled: true,
            headroom: Amounts::new(0.10, 0.15, 0.10),
            // conservative: a desktop env with a modest app, measured on the OSWorld image (~1.4 GiB RSS, ~0.9 GiB
            // upper after an episode, ~1 core while acting) and rounded up
            default_est: Amounts::new(2048.0, 2048.0, 1000.0),
            window: 50,
            min_samples: 10,
            ewma_alpha: 0.3,
            cpu_overcommit: 2.0,
            capture_state_frac: 0.5,
            sample_interval_s: 15.0,
            layer_growth_factor: 2.5,
        }
    }
}

/// Footprint estimate of one template.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct TemplateEst {
    /// Peak usage of the last `window` envs that ended, oldest first.
    pub peaks: VecDeque<Amounts>,
    /// Envs that ended, all time.
    pub ended: u64,
    /// The smoothed estimate (meaningful once `ended >= min_samples`).
    pub ewma: Option<Amounts>,
    /// Highest current usage of a live env of this template, refreshed by each sample pass.
    pub live_max: Amounts,
    /// Floor while unmeasured: from the size of the writable layer its envs copy (set by `note_layer`).
    #[serde(default)]
    pub prior: Amounts,
}

fn p95(xs: &[f64]) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    let mut s = xs.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let rank = ((0.95 * s.len() as f64).ceil() as usize).clamp(1, s.len());
    s[rank - 1]
}

impl TemplateEst {
    pub fn window_p95(&self) -> Amounts {
        let v: Vec<Amounts> = self.peaks.iter().copied().collect();
        Amounts::default().map(|r, _| p95(&v.iter().map(|a| a.get(r)).collect::<Vec<_>>()))
    }

    /// An env of this template ended with these peaks.
    pub fn record_end(&mut self, c: &CapacityConfig, peak: Amounts) {
        self.peaks.push_back(peak);
        while self.peaks.len() > c.window.max(1) {
            self.peaks.pop_front();
        }
        self.ended += 1;
        let p = self.window_p95();
        self.ewma = Some(match self.ewma {
            // the first smoothed value starts at the window p95 (not at 0 or the default)
            None => p,
            Some(e) => e.map(|r, v| c.ewma_alpha * p.get(r) + (1.0 - c.ewma_alpha) * v),
        });
    }

    /// The estimate admission uses.
    pub fn est(&self, c: &CapacityConfig) -> Amounts {
        let measured = if (self.ended as usize) < c.min_samples {
            // too few samples: never below the conservative default or anything seen
            let p = self.window_p95();
            c.default_est.map(|r, d| d.max(p.get(r)).max(self.prior.get(r)))
        } else {
            self.ewma.unwrap_or(c.default_est)
        };
        measured.map(|r, v| v.max(self.live_max.get(r)))
    }

    pub fn source(&self, c: &CapacityConfig) -> &'static str {
        if (self.ended as usize) < c.min_samples {
            "default"
        } else {
            "measured"
        }
    }
}

/// Per-template estimates of one host.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Estimator {
    pub templates: BTreeMap<String, TemplateEst>,
}

impl Estimator {
    pub fn est(&self, c: &CapacityConfig, template: &str) -> Amounts {
        self.templates.get(template).map(|t| t.est(c)).unwrap_or(c.default_est)
    }
    pub fn record_end(&mut self, c: &CapacityConfig, template: &str, peak: Amounts) {
        self.templates.entry(template.to_string()).or_default().record_end(c, peak);
    }
    /// The writable layer a new env of `template` copies is `layer_mib`: raise its unmeasured floor accordingly.
    pub fn note_layer(&mut self, c: &CapacityConfig, template: &str, layer_mib: f64) {
        let t = self.templates.entry(template.to_string()).or_default();
        t.prior.state = t.prior.state.max(layer_mib * c.layer_growth_factor);
    }
    /// Replace the live maxima from one pass over the live envs: (template, current usage).
    pub fn set_live(&mut self, live: &[(String, Amounts)]) {
        for t in self.templates.values_mut() {
            t.live_max = Amounts::default();
        }
        for (tpl, cur) in live {
            let t = self.templates.entry(tpl.clone()).or_default();
            t.live_max = t.live_max.map(|r, v| v.max(cur.get(r)));
        }
    }
}

/// One admitted env as admission sees it: its template and what it uses now (zero while it is being built).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Tracked {
    pub template: String,
    pub current: Amounts,
}

/// The host's capacity and measured use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostCap {
    pub cap: Amounts,
    pub used: Amounts,
    /// The state store is RAM-backed (tmpfs): every byte of state is also a byte of memory. `used.memory` already
    /// includes the store's pages (MemAvailable excludes them); state an env will still write must be charged to
    /// memory as well (the D-P2-5 replay host peaked at 469 of 495 GiB of memory with a full 440 GB store).
    #[serde(default)]
    pub state_in_memory: bool,
}

/// What an amount of new growth costs on this host: on a RAM-backed store, state growth is memory growth too.
pub fn charged(h: &HostCap, a: &Amounts) -> Amounts {
    let mut o = *a;
    if h.state_in_memory {
        o.memory += a.state;
    }
    o
}

/// Growth promised to the tracked envs: sum of max(0, est(template) - current).
pub fn reserved(c: &CapacityConfig, e: &Estimator, envs: &[Tracked]) -> Amounts {
    envs.iter().fold(Amounts::default(), |acc, t| acc.add(&e.est(c, &t.template).growth_over(&t.current)))
}

/// What a request for `k` envs (and `captures` captures, a fork's) of a template with estimate `est` needs.
pub fn need(c: &CapacityConfig, est: &Amounts, k: u64, captures: u64) -> Amounts {
    let mut n = est.scale(k as f64);
    n.state += captures as f64 * est.state * c.capture_state_frac;
    n
}

/// The most each resource may hold: cap x (1 - headroom).
pub fn limit(c: &CapacityConfig, h: &HostCap) -> Amounts {
    h.cap.map(|r, v| v * (1.0 - c.headroom.get(r).clamp(0.0, 0.95)))
}

/// What is left for new envs: limit - used - reserved (may be negative).
pub fn free(c: &CapacityConfig, h: &HostCap, reserved: &Amounts) -> Amounts {
    limit(c, h).map(|r, l| l - h.used.get(r) - reserved.get(r))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapRefusal {
    /// Always "insufficient_capacity".
    pub code: String,
    /// The binding resource (the one short by the largest fraction of its capacity).
    pub resource: Resource,
    pub unit: String,
    pub need: f64,
    pub free: f64,
    pub shortfall: f64,
    pub k: u64,
    pub template: String,
    pub est: Amounts,
    pub used: Amounts,
    pub reserved: Amounts,
    pub limit: Amounts,
    /// How many envs of this template the host could admit now (0..k-1).
    pub admit_able: u64,
    pub message: String,
}

/// Admit `k` envs (+ `captures`) of `template`.
pub fn decide(c: &CapacityConfig, e: &Estimator, h: &HostCap, reserved: &Amounts, template: &str, k: u64, captures: u64) -> Result<(), Box<CapRefusal>> {
    if !c.enabled || (k == 0 && captures == 0) {
        return Ok(());
    }
    let est = e.est(c, template);
    let nd = charged(h, &need(c, &est, k, captures));
    let fr = free(c, h, &charged(h, reserved));
    let mut worst: Option<(f64, Resource)> = None;
    for r in RESOURCES {
        let short = nd.get(r) - fr.get(r);
        if short > 0.0 {
            let frac = short / h.cap.get(r).max(1.0);
            if worst.is_none_or(|(w, _)| frac > w) {
                worst = Some((frac, r));
            }
        }
    }
    let Some((_, r)) = worst else { return Ok(()) };
    let able = admit_able(c, e, h, reserved, template);
    Err(Box::new(CapRefusal {
        code: "insufficient_capacity".into(),
        resource: r,
        unit: r.unit().into(),
        need: nd.get(r),
        free: fr.get(r),
        shortfall: nd.get(r) - fr.get(r),
        k,
        template: template.into(),
        est,
        used: h.used,
        reserved: *reserved,
        limit: limit(c, h),
        admit_able: able,
        message: format!(
            "insufficient {}: {} env(s) of '{}' need {:.0} {} ({:.0} each), {:.0} {} free after headroom and growth promised to admitted envs; short {:.0} {}; {} env(s) would fit now",
            r.name(),
            k,
            template,
            nd.get(r),
            r.unit(),
            est.get(r),
            fr.get(r).max(0.0),
            r.unit(),
            nd.get(r) - fr.get(r),
            r.unit(),
            able
        ),
    }))
}

/// Envs of `template` the host could admit now (creates; a fork also needs its capture).
pub fn admit_able(c: &CapacityConfig, e: &Estimator, h: &HostCap, reserved: &Amounts, template: &str) -> u64 {
    let est = charged(h, &e.est(c, template));
    let fr = free(c, h, &charged(h, reserved));
    RESOURCES.iter().map(|&r| if est.get(r) <= 0.0 { u64::MAX } else { (fr.get(r) / est.get(r)).floor().max(0.0) as u64 }).min().unwrap_or(0)
}

/// min over resources of free/limit after placing `k` envs of `template` (None: does not admit). The pool routes to
/// the host with the largest value.
pub fn min_headroom_after(c: &CapacityConfig, e: &Estimator, h: &HostCap, reserved: &Amounts, template: &str, k: u64) -> Option<f64> {
    decide(c, e, h, reserved, template, k, 0).ok()?;
    let est = charged(h, &e.est(c, template));
    let fr = free(c, h, &charged(h, reserved));
    let lim = limit(c, h);
    RESOURCES.iter().map(|&r| (fr.get(r) - k as f64 * est.get(r)) / lim.get(r).max(1.0)).reduce(f64::min)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: f64 = 1024.0;

    fn host(mem_gib: f64, state_gib: f64, cores: f64) -> HostCap {
        HostCap { cap: Amounts::new(mem_gib * GIB, state_gib * GIB, cores * 1000.0), used: Amounts::default(), state_in_memory: false }
    }

    #[test]
    fn default_until_enough_samples_then_measured_p95() {
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        assert_eq!(e.est(&c, "osworld-ubuntu"), c.default_est);
        // small envs: the default stays the floor while fewer than min_samples ended
        for _ in 0..9 {
            e.record_end(&c, "osworld-ubuntu", Amounts::new(1200.0, 700.0, 400.0));
        }
        assert_eq!(e.est(&c, "osworld-ubuntu"), c.default_est);
        assert_eq!(e.templates["osworld-ubuntu"].source(&c), "default");
        e.record_end(&c, "osworld-ubuntu", Amounts::new(1200.0, 700.0, 400.0));
        let est = e.est(&c, "osworld-ubuntu");
        assert_eq!(est, Amounts::new(1200.0, 700.0, 400.0), "10 samples: measured, below the default");
        assert_eq!(e.templates["osworld-ubuntu"].source(&c), "measured");
    }

    #[test]
    fn an_unmeasured_template_is_charged_from_its_layer_until_measured() {
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        e.note_layer(&c, "cad", 3174.0);
        assert_eq!(e.est(&c, "cad").state, 3174.0 * 2.5);
        for _ in 0..10 {
            e.record_end(&c, "cad", Amounts::new(3000.0, 8400.0, 800.0));
        }
        assert_eq!(e.est(&c, "cad").state, 8400.0, "measured replaces the prior");
        // a small layer never lowers the default
        e.note_layer(&c, "osw", 100.0);
        assert_eq!(e.est(&c, "osw"), c.default_est);
    }

    #[test]
    fn a_big_template_is_never_held_to_the_default() {
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        e.record_end(&c, "cad", Amounts::new(3000.0, 8200.0, 900.0));
        assert_eq!(e.est(&c, "cad").state, 8200.0, "one ended env above the default raises it");
        // no env ended yet, but a live one is already at 7.9 GiB of state
        let mut e2 = Estimator::default();
        e2.set_live(&[("cad".into(), Amounts::new(2500.0, 7900.0, 800.0))]);
        assert_eq!(e2.est(&c, "cad").state, 7900.0);
    }

    #[test]
    fn p95_ignores_a_single_outlier_and_ewma_smooths() {
        let c = CapacityConfig { window: 40, ..Default::default() };
        let mut e = Estimator::default();
        for i in 0..39 {
            e.record_end(&c, "t", Amounts::new(1000.0 + i as f64, 1000.0, 500.0));
        }
        e.record_end(&c, "t", Amounts::new(90_000.0, 1000.0, 500.0));
        let est = e.est(&c, "t");
        assert!(est.memory < 1100.0, "p95 of 40 with one outlier stays near the bulk: {}", est.memory);
        // the template's envs get bigger: the estimate moves toward the new p95 over a few envs, not at once
        let before = e.est(&c, "t").state;
        e.record_end(&c, "t", Amounts::new(1000.0, 5000.0, 500.0));
        e.record_end(&c, "t", Amounts::new(1000.0, 5000.0, 500.0));
        e.record_end(&c, "t", Amounts::new(1000.0, 5000.0, 500.0));
        let after = e.est(&c, "t").state;
        assert!(after > before && after <= 5000.0);
    }

    #[test]
    fn admits_within_limit_and_refuses_with_resource_and_shortfall() {
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        e.record_end(&c, "cad", Amounts::new(3000.0, 8192.0, 800.0));
        let h = host(495.0, 440.0, 64.0);
        // state limit 440 x 0.85 = 374 GiB; a fork(8) needs 8 x 8 + 0.5 x 8 = 68 GiB
        assert!(decide(&c, &e, &h, &Amounts::default(), "cad", 8, 1).is_ok());
        let res = Amounts::new(0.0, 330.0 * GIB, 0.0);
        let r = decide(&c, &e, &h, &res, "cad", 8, 1).unwrap_err();
        assert_eq!(r.code, "insufficient_capacity");
        assert_eq!(r.resource, Resource::State);
        assert!((r.shortfall - (68.0 - 44.0) * GIB).abs() < 1.0, "shortfall {}", r.shortfall);
        assert_eq!(r.admit_able, 5, "44 GiB free fits 5 envs of 8 GiB");
    }

    #[test]
    fn reservation_lasts_as_long_as_the_env() {
        // the D-P2-5 shape: envs admitted when nearly empty still count for what they will grow to
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        for _ in 0..10 {
            e.record_end(&c, "cad", Amounts::new(3000.0, 8192.0, 800.0));
        }
        let envs: Vec<Tracked> = (0..40).map(|_| Tracked { template: "cad".into(), current: Amounts::new(500.0, 1024.0, 100.0) }).collect();
        let r = reserved(&c, &e, &envs);
        assert_eq!(r.state, 40.0 * 7168.0);
        assert_eq!(reserved(&c, &e, &[Tracked { template: "cad".into(), current: Amounts::new(9000.0, 9000.0, 900.0) }]), Amounts::default());
    }

    #[test]
    fn a_ram_backed_store_charges_state_growth_to_memory() {
        // 495 GiB RAM, 440 GB tmpfs store: 40 envs of 8 GiB state + 3 GiB RSS fit the store's limit (374 GiB) but
        // not memory (445 GiB limit): 40 x 11 = 440 GiB of growth
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        for _ in 0..10 {
            e.record_end(&c, "cad", Amounts::new(3072.0, 8192.0, 800.0));
        }
        let mut h = host(495.0, 440.0, 64.0);
        h.used.memory = 20.0 * GIB;
        assert!(decide(&c, &e, &h, &Amounts::default(), "cad", 40, 0).is_ok(), "disk-backed store: memory sees RSS only");
        h.state_in_memory = true;
        let r = decide(&c, &e, &h, &Amounts::default(), "cad", 40, 0).unwrap_err();
        assert_eq!(r.resource, Resource::Memory);
        assert_eq!(admit_able(&c, &e, &h, &Amounts::default(), "cad"), 38);
    }

    #[test]
    fn binding_resource_is_the_tightest_and_cpu_counts() {
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        for _ in 0..10 {
            e.record_end(&c, "busy", Amounts::new(512.0, 256.0, 4000.0));
        }
        let h = host(495.0, 440.0, 16.0);
        let r = decide(&c, &e, &h, &Amounts::default(), "busy", 8, 0).unwrap_err();
        assert_eq!(r.resource, Resource::Cpu);
    }

    /// The D-P2-5 shape as a trace: a 440 GB state store, groups of a FreeCAD template (trunk create, then a fork into
    /// 7 + its capture) arriving together, each env growing from ~0.5 GB at admission to ~8 GB over its first
    /// minutes. `free_now_only` is the older check (state free space at admission time, children charged at the fixed
    /// 256 MiB); the new one charges each env its template's estimate for as long as it lives. Returns (peak state
    /// used GiB, envs refused at least once, envs that ran).
    fn churn(free_now_only: bool, groups: usize) -> (f64, u64, u64) {
        let c = CapacityConfig::default();
        let mut e = Estimator::default();
        if !free_now_only {
            e.note_layer(&c, "cad", 3.1 * GIB);
        }
        let cap_gib = 440.0;
        let grow = |age_s: f64| (0.5 + 7.5 * (age_s / 300.0).min(1.0)) * GIB; // MiB of state at this age
        let life_s = 1500.0;
        // queue of groups waiting for admission; live envs: (template, admitted at)
        let mut waiting: Vec<usize> = (0..groups).collect();
        let mut live: Vec<f64> = vec![];
        let mut captures: Vec<(f64, f64)> = vec![]; // (at, MiB)
        let (mut peak, mut refused, mut ran) = (0.0f64, 0u64, 0u64);
        let mut seen_refused = std::collections::BTreeSet::new();
        let mut t = 0.0;
        while t < 4.0 * life_s && (!waiting.is_empty() || !live.is_empty()) {
            // envs end
            let ended: Vec<f64> = live.iter().copied().filter(|a| t - a >= life_s).collect();
            for a in &ended {
                e.record_end(&c, "cad", Amounts::new(3000.0, grow(t - a), 800.0));
            }
            live.retain(|a| t - a < life_s);
            captures.retain(|(a, _)| t - a < life_s);
            let used_state: f64 = live.iter().map(|a| grow(t - a)).sum::<f64>() + captures.iter().map(|(_, m)| m).sum::<f64>();
            peak = peak.max(used_state / GIB);
            e.set_live(&live.iter().map(|a| ("cad".to_string(), Amounts::new(3000.0, grow(t - a), 800.0))).collect::<Vec<_>>());
            let h = HostCap {
                cap: Amounts::new(495.0 * GIB, cap_gib * GIB, 64_000.0),
                used: Amounts::new(live.len() as f64 * 3000.0 + used_state, used_state, 0.0),
                state_in_memory: true,
            };
            let tracked: Vec<Tracked> = live.iter().map(|a| Tracked { template: "cad".into(), current: Amounts::new(3000.0, grow(t - a), 800.0) }).collect();
            let mut still = vec![];
            // admissions in this tick are pending reservations for the next decision (drumsd: CapState.pending); the
            // older check had the same in-flight accounting for its fixed charge
            let mut pend = Amounts::default();
            let mut pend_old = 0.0;
            for g in waiting.drain(..) {
                // one group = 8 envs + 1 capture
                let ok = if free_now_only {
                    let free = h.cap.state - used_state - pend_old;
                    let n = 8.0 * 256.0 + 2048.0;
                    let ok = free - n >= 8192.0;
                    if ok {
                        pend_old += n;
                    }
                    ok
                } else {
                    let res = reserved(&c, &e, &tracked).add(&pend);
                    let ok = decide(&c, &e, &h, &res, "cad", 8, 1).is_ok();
                    if ok {
                        pend = pend.add(&need(&c, &e.est(&c, "cad"), 8, 1));
                    }
                    ok
                };
                if ok {
                    for _ in 0..8 {
                        live.push(t);
                    }
                    captures.push((t, 3.1 * GIB));
                    ran += 8;
                } else {
                    if seen_refused.insert(g) {
                        refused += 8;
                    }
                    still.push(g);
                }
            }
            waiting = still;
            t += 5.0;
        }
        (peak, refused, ran)
    }

    #[test]
    fn d_p2_5_replay_trace_never_overfills_the_state_store() {
        // the older check admits all 6 groups at once (each env is ~0.5 GB at admission) and the store overflows as
        // they grow: 48 x 8 GB + 6 x 3.1 GB = 403 GB... plus the second step's groups admitted while the first's grow
        let (peak_old, refused_old, _) = churn(true, 12);
        assert!(peak_old > 440.0, "the older check overfills: peak {peak_old:.0} GiB");
        assert_eq!(refused_old, 0);
        let (peak_new, refused_new, ran_new) = churn(false, 12);
        eprintln!("D-P2-5 trace: older check peak {peak_old:.0} GiB of 440 (refused {refused_old}); capacity control peak {peak_new:.0} GiB, {refused_new} envs waited, {ran_new} ran");
        assert!(peak_new <= 440.0 * 0.85 + 1.0, "capacity control keeps the store under its limit: peak {peak_new:.0} GiB");
        assert!(refused_new > 0, "some groups wait instead of failing");
        assert_eq!(ran_new, 96, "every group runs eventually");
    }

    #[test]
    fn disabled_admits_everything_and_min_headroom_ranks_hosts() {
        let mut c = CapacityConfig::default();
        let e = Estimator::default();
        let tiny = host(4.0, 4.0, 1.0);
        c.enabled = false;
        assert!(decide(&c, &e, &tiny, &Amounts::default(), "x", 100, 1).is_ok());
        c.enabled = true;
        let big = host(495.0, 440.0, 64.0);
        let mut busy = big;
        busy.used = Amounts::new(300.0 * GIB, 100.0 * GIB, 0.0);
        let a = min_headroom_after(&c, &e, &big, &Amounts::default(), "x", 1).unwrap();
        let b = min_headroom_after(&c, &e, &busy, &Amounts::default(), "x", 1).unwrap();
        assert!(a > b);
        assert!(min_headroom_after(&c, &e, &tiny, &Amounts::default(), "x", 8).is_none());
    }
}
