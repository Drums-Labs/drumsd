//! Pool-level capacity: route each new env to the host with the most headroom that still admits it (from each host's
//! own capacity model, drumsd /v1/capacity, carried in its /v1/health), and decide when to add or remove hosts.
//!
//! Scaling rules (all inputs are fleet totals per resource: memory, state store, CPU):
//!
//! * projected utilization `u_r = (used_r + reserved_r + queued_envs x est_r) / cap_r`, where `cap_r` counts only
//!   hosts that take new envs (healthy, not draining) and `est_r` is the queued template's estimate (the fleet's
//!   largest for that template, the default if no host knows it).
//! * Scale up when max_r(u_r) > `up_util` (0.8) for `up_sustain_s` (120 s), or at once on an `insufficient_capacity`
//!   refusal by a host that the pool could not place elsewhere, or early when the queue is growing so fast that
//!   `u + growth_per_s x boot_lead_s x est / cap` would cross 1.0 before a new host could boot. Hosts still booting
//!   count as capacity already (one average host each) so a burst does not order a host per tick.
//! * Scale down (drain the host with the fewest envs, then release it once it is empty) when max_r(u_r) <
//!   `down_util` (0.4) for `down_sustain_s` (900 s) and nothing is queued.
//! * Never above `max_hosts` (booting hosts included) or above `budget_usd_per_hour`; never below `min_hosts`.
//!
//! Every decision (including holds that a limit forced) is returned with its inputs for the event log.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const RES: [&str; 3] = ["memory", "state", "cpu"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ScaleConfig {
    pub enabled: bool,
    pub up_util: f64,
    pub up_sustain_s: f64,
    pub down_util: f64,
    pub down_sustain_s: f64,
    /// Seconds from ordering a host to it taking envs (boot, install, image restore).
    pub boot_lead_s: f64,
    pub min_hosts: u32,
    pub max_hosts: u32,
    pub host_usd_per_hour: f64,
    /// 0 = no budget cap.
    pub budget_usd_per_hour: f64,
    /// Seconds after a scale action before the next one of the same direction.
    pub cooldown_s: f64,
    /// Run to add hosts (env DRUMS_POOL_SCALE_UP_N): it launches hosts and registers them with POST /pool/v1/hosts.
    /// None: decisions are logged only (an operator or an outside controller acts on them).
    pub up_command: Option<String>,
    /// Run after a drained host was removed (env DRUMS_POOL_HOST): release the machine.
    pub down_command: Option<String>,
}

impl Default for ScaleConfig {
    fn default() -> Self {
        ScaleConfig {
            enabled: false,
            up_util: 0.8,
            up_sustain_s: 120.0,
            down_util: 0.4,
            down_sustain_s: 900.0,
            boot_lead_s: 600.0,
            min_hosts: 1,
            max_hosts: 8,
            host_usd_per_hour: 0.0,
            budget_usd_per_hour: 0.0,
            cooldown_s: 120.0,
            up_command: None,
            down_command: None,
        }
    }
}

fn f(v: &Value, r: &str) -> f64 {
    v.get(r).and_then(|x| x.as_f64()).unwrap_or(0.0)
}

/// A host's capacity view (`capacity` in its /v1/health), if it has capacity control on.
pub fn view(raw: &Value) -> Option<&Value> {
    let c = raw.get("capacity")?;
    c.get("enabled").and_then(|e| e.as_bool()).filter(|e| *e).map(|_| c)
}

/// One env's estimate on this host: its template's, else the host's default.
pub fn est_of(cap: &Value, template: &str) -> Value {
    cap["templates"].get(template).map(|t| t["est"].clone()).unwrap_or_else(|| cap["config"]["default_est"].clone())
}

/// min over resources of (free - (k + placed) x est) / limit, or None if the host would not admit k more envs of
/// `template`. `placed`: envs the pool placed there that the host has not reported yet.
pub fn score(cap: &Value, template: &str, k: u64, placed: u64) -> Option<f64> {
    let est = est_of(cap, template);
    let mut worst = f64::INFINITY;
    for r in RES {
        let lim = f(&cap["limit"], r).max(1.0);
        let left = f(&cap["free"], r) - (k + placed) as f64 * f(&est, r);
        if left < 0.0 {
            return None;
        }
        worst = worst.min(left / lim);
    }
    Some(worst)
}

/// Fleet totals over hosts that take new envs.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Fleet {
    pub hosts: u32,
    pub cap: [f64; 3],
    pub committed: [f64; 3],
    /// Largest per-env estimate of the queued template(s) seen on any host.
    pub queued_est: [f64; 3],
}

pub fn fleet(views: &[&Value], queued_templates: &[String]) -> Fleet {
    let mut fl = Fleet { hosts: views.len() as u32, ..Default::default() };
    for v in views {
        for (i, r) in RES.iter().enumerate() {
            fl.cap[i] += f(&v["cap"], r);
            fl.committed[i] += f(&v["used"], r) + f(&v["reserved"], r);
        }
        for t in queued_templates {
            let e = est_of(v, t);
            for (i, r) in RES.iter().enumerate() {
                fl.queued_est[i] = fl.queued_est[i].max(f(&e, r));
            }
        }
    }
    fl
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Decision {
    Hold { reason: String },
    Up { n: u32, reason: String },
    Down { host: String, reason: String },
}

/// What the scaler remembers between ticks.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ScaleState {
    pub above_since: Option<f64>,
    pub below_since: Option<f64>,
    pub last_up: Option<f64>,
    pub last_down: Option<f64>,
    /// Hosts ordered and not yet joined: (ordered at epoch).
    pub booting: Vec<f64>,
    /// (epoch, queued envs) for the growth rate, last few minutes.
    pub queue_hist: Vec<(f64, f64)>,
}

/// One tick's inputs.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Tick {
    pub now: f64,
    pub fleet: Fleet,
    pub queued_envs: f64,
    /// insufficient_capacity refusals since the last tick that the pool could not place elsewhere.
    pub unplaced_refusals: u64,
    /// Hosts that take new envs, with their env counts (scale-down picks the emptiest).
    pub hosts: Vec<(String, u64)>,
}

impl ScaleState {
    /// Projected utilization per resource (booting hosts count as one average host each).
    pub fn projected(&self, t: &Tick) -> [f64; 3] {
        let n = t.fleet.hosts.max(1) as f64;
        let mut u = [0.0; 3];
        for i in 0..3 {
            let cap = t.fleet.cap[i] * (1.0 + self.booting.len() as f64 / n);
            u[i] = (t.fleet.committed[i] + t.queued_envs * t.fleet.queued_est[i]) / cap.max(1.0);
        }
        u
    }

    fn growth_per_s(&self) -> f64 {
        match (self.queue_hist.first(), self.queue_hist.last()) {
            (Some(a), Some(b)) if b.0 - a.0 >= 10.0 => ((b.1 - a.1) / (b.0 - a.0)).max(0.0),
            _ => 0.0,
        }
    }

    /// A host joined: one fewer booting.
    pub fn joined(&mut self) {
        if !self.booting.is_empty() {
            self.booting.remove(0);
        }
    }

    pub fn tick(&mut self, c: &ScaleConfig, t: &Tick) -> (Decision, Value) {
        // boots that never joined stop counting after 3 lead times
        self.booting.retain(|at| t.now - at < 3.0 * c.boot_lead_s.max(60.0));
        self.queue_hist.push((t.now, t.queued_envs));
        self.queue_hist.retain(|(at, _)| t.now - at <= 300.0);
        let u = self.projected(t);
        let umax = u.iter().cloned().fold(0.0, f64::max);
        let bind = RES[u.iter().enumerate().max_by(|a, b| a.1.partial_cmp(b.1).unwrap()).map(|x| x.0).unwrap_or(0)];
        let growth = self.growth_per_s();
        let lead_add = (0..3)
            .map(|i| {
                growth * c.boot_lead_s * t.fleet.queued_est[i] / (t.fleet.cap[i] * (1.0 + self.booting.len() as f64 / t.fleet.hosts.max(1) as f64)).max(1.0)
            })
            .fold(0.0, f64::max);
        let inputs = json!({"utilization": {"memory": u[0], "state": u[1], "cpu": u[2]}, "binding": bind, "queued_envs": t.queued_envs,
                            "queue_growth_per_s": growth, "lead_time_add": lead_add, "hosts": t.fleet.hosts, "booting": self.booting.len(),
                            "unplaced_refusals": t.unplaced_refusals});
        if umax > c.up_util {
            self.above_since.get_or_insert(t.now);
        } else {
            self.above_since = None;
        }
        if umax < c.down_util && t.queued_envs == 0.0 {
            self.below_since.get_or_insert(t.now);
        } else {
            self.below_since = None;
        }
        let sustained_up = self.above_since.is_some_and(|s| t.now - s >= c.up_sustain_s);
        let early = umax + lead_add >= 1.0 && growth > 0.0;
        let refused = t.unplaced_refusals > 0;
        let why_up = if refused {
            Some(format!("{} insufficient_capacity refusal(s) the pool could not place elsewhere", t.unplaced_refusals))
        } else if sustained_up {
            Some(format!("projected {bind} utilization {:.0}% > {:.0}% for {:.0} s", umax * 100.0, c.up_util * 100.0, c.up_sustain_s))
        } else if early {
            Some(format!(
                "queue growing {growth:.2} env/s: {bind} would reach {:.0}% within the {:.0} s boot lead time",
                (umax + lead_add) * 100.0,
                c.boot_lead_s
            ))
        } else {
            None
        };
        if let Some(why) = why_up {
            let total = t.fleet.hosts + self.booting.len() as u32;
            if self.last_up.is_some_and(|l| t.now - l < c.cooldown_s) && !self.booting.is_empty() {
                return (
                    Decision::Hold {
                        reason: format!("scale-up wanted ({why}) but a host ordered {:.0} s ago is still booting", t.now - self.last_up.unwrap()),
                    },
                    inputs,
                );
            }
            if total >= c.max_hosts {
                return (Decision::Hold { reason: format!("scale-up wanted ({why}) but at max_hosts {}", c.max_hosts) }, inputs);
            }
            if c.budget_usd_per_hour > 0.0 && (total + 1) as f64 * c.host_usd_per_hour > c.budget_usd_per_hour {
                return (
                    Decision::Hold {
                        reason: format!("scale-up wanted ({why}) but {} hosts would exceed the {:.2} USD/h budget", total + 1, c.budget_usd_per_hour),
                    },
                    inputs,
                );
            }
            self.last_up = Some(t.now);
            self.booting.push(t.now);
            self.above_since = None;
            return (Decision::Up { n: 1, reason: why }, inputs);
        }
        if self.below_since.is_some_and(|s| t.now - s >= c.down_sustain_s) {
            if t.fleet.hosts <= c.min_hosts || !self.booting.is_empty() {
                return (
                    Decision::Hold { reason: format!("below {:.0}% but at min_hosts {} (or a host is booting)", c.down_util * 100.0, c.min_hosts) },
                    inputs,
                );
            }
            if self.last_down.is_some_and(|l| t.now - l < c.cooldown_s) {
                return (Decision::Hold { reason: "scale-down cooldown".into() }, inputs);
            }
            if let Some((h, _)) = t.hosts.iter().min_by_key(|(_, n)| *n) {
                self.last_down = Some(t.now);
                self.below_since = None;
                return (
                    Decision::Down {
                        host: h.clone(),
                        reason: format!("projected utilization {:.0}% < {:.0}% for {:.0} s", umax * 100.0, c.down_util * 100.0, c.down_sustain_s),
                    },
                    inputs,
                );
            }
        }
        (Decision::Hold { reason: "within band".into() }, inputs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_view(cap_state: f64, used_state: f64, reserved_state: f64, est_state: f64) -> Value {
        let lim = cap_state * 0.85;
        json!({"enabled": true, "cap": {"memory": 500_000.0, "state": cap_state, "cpu": 128_000.0},
               "used": {"memory": 0.0, "state": used_state, "cpu": 0.0}, "reserved": {"memory": 0.0, "state": reserved_state, "cpu": 0.0},
               "limit": {"memory": 450_000.0, "state": lim, "cpu": 115_200.0},
               "free": {"memory": 450_000.0, "state": lim - used_state - reserved_state, "cpu": 115_200.0},
               "config": {"default_est": {"memory": 2048.0, "state": 2048.0, "cpu": 1000.0}},
               "templates": {"cad": {"est": {"memory": 3000.0, "state": est_state, "cpu": 800.0}}}})
    }

    #[test]
    fn routes_to_most_min_headroom_and_skips_hosts_that_would_refuse() {
        let a = host_view(450_000.0, 300_000.0, 0.0, 8192.0);
        let b = host_view(450_000.0, 100_000.0, 0.0, 8192.0);
        let sa = score(&a, "cad", 8, 0).unwrap();
        let sb = score(&b, "cad", 8, 0).unwrap();
        assert!(sb > sa);
        // a: 382 500 - 300 000 = 82 500 MiB free -> 10 envs of 8 GiB fit, not 11
        assert!(score(&a, "cad", 10, 0).is_some());
        assert!(score(&a, "cad", 11, 0).is_none());
        assert!(score(&a, "cad", 8, 3).is_none(), "envs placed but not yet reported count");
        assert!(view(&json!({"capacity": a})).is_some());
        assert!(view(&json!({"capacity": {"enabled": false}})).is_none());
    }

    fn tick(now: f64, committed_frac: f64, queued: f64, refusals: u64) -> Tick {
        let cap = 450_000.0;
        Tick {
            now,
            fleet: Fleet { hosts: 1, cap: [500_000.0, cap, 128_000.0], committed: [0.0, cap * committed_frac, 0.0], queued_est: [3000.0, 8192.0, 800.0] },
            queued_envs: queued,
            unplaced_refusals: refusals,
            hosts: vec![("h1".into(), 40)],
        }
    }

    #[test]
    fn scales_up_after_sustained_high_utilization_not_before() {
        let c = ScaleConfig { enabled: true, max_hosts: 4, ..Default::default() };
        let mut s = ScaleState::default();
        assert!(matches!(s.tick(&c, &tick(0.0, 0.85, 0.0, 0)).0, Decision::Hold { .. }));
        assert!(matches!(s.tick(&c, &tick(60.0, 0.85, 0.0, 0)).0, Decision::Hold { .. }));
        assert!(matches!(s.tick(&c, &tick(121.0, 0.85, 0.0, 0)).0, Decision::Up { n: 1, .. }));
        // the ordered host counts as capacity while it boots: no second order next tick
        assert!(matches!(s.tick(&c, &tick(130.0, 0.85, 0.0, 0)).0, Decision::Hold { .. }));
    }

    #[test]
    fn refusal_scales_up_at_once_and_limits_hold() {
        let c = ScaleConfig { enabled: true, max_hosts: 1, ..Default::default() };
        let mut s = ScaleState::default();
        let (d, _) = s.tick(&c, &tick(0.0, 0.5, 0.0, 2));
        assert!(matches!(d, Decision::Hold { ref reason } if reason.contains("max_hosts")), "{d:?}");
        let c2 = ScaleConfig { enabled: true, max_hosts: 4, host_usd_per_hour: 4.445, budget_usd_per_hour: 8.0, ..Default::default() };
        let mut s2 = ScaleState::default();
        let (d2, _) = s2.tick(&c2, &tick(0.0, 0.5, 0.0, 1));
        assert!(matches!(d2, Decision::Hold { ref reason } if reason.contains("budget")), "{d2:?}");
        let c3 = ScaleConfig { enabled: true, max_hosts: 4, ..Default::default() };
        let mut s3 = ScaleState::default();
        assert!(matches!(s3.tick(&c3, &tick(0.0, 0.5, 0.0, 1)).0, Decision::Up { .. }));
    }

    #[test]
    fn growing_queue_scales_up_early_for_boot_lead_time() {
        // 60 % committed, queue growing 0.2 env/s: in a 600 s boot that is 120 envs x 8 GiB = ~983 GB > the 40 % left
        let c = ScaleConfig { enabled: true, max_hosts: 4, ..Default::default() };
        let mut s = ScaleState::default();
        assert!(matches!(s.tick(&c, &tick(0.0, 0.6, 0.0, 0)).0, Decision::Hold { .. }));
        let (d, inp) = s.tick(&c, &tick(20.0, 0.6, 4.0, 0));
        assert!(matches!(d, Decision::Up { ref reason, .. } if reason.contains("boot lead")), "{d:?} {inp}");
    }

    #[test]
    fn scales_down_only_after_sustained_low_and_empty_queue() {
        let c = ScaleConfig { enabled: true, min_hosts: 1, max_hosts: 4, ..Default::default() };
        let mut s = ScaleState::default();
        let mut t = tick(0.0, 0.2, 0.0, 0);
        t.fleet.hosts = 2;
        t.fleet.cap = [1_000_000.0, 900_000.0, 256_000.0];
        t.hosts = vec![("h1".into(), 30), ("h2".into(), 3)];
        assert!(matches!(s.tick(&c, &t).0, Decision::Hold { .. }));
        t.now = 600.0;
        t.queued_envs = 1.0;
        assert!(matches!(s.tick(&c, &t).0, Decision::Hold { .. }), "queued work resets the low timer");
        t.queued_envs = 0.0;
        t.now = 700.0;
        s.tick(&c, &t);
        t.now = 1601.0;
        assert_eq!(s.tick(&c, &t).0, Decision::Down { host: "h2".into(), reason: "projected utilization 10% < 40% for 900 s".into() });
    }
}
