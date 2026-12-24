//! Pure CPU IEEE-754 f64 ATG Geometric & Spectral Pre-Inference Core.
//! Zero external dependencies, `#![forbid(unsafe_code)]`, OpenCL f32 excluded.
//! Default production API returns `TripCode` only (F-05 metric leakage prevention).
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripCode {
    Closed,
    TripGeomQCube,
    TripGeomKDop,
    TripGeomCorrelation,
    TripGeomOccupancyGap,
    TripGeomDegenerate,
    TripInvalidInput,
    TripCapExceeded,
    HoldUncertain,
    HoldUnverified,
    TripStallWindow,
}

impl TripCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TripCode::Closed => "CLOSED",
            TripCode::TripGeomQCube => "TRIP_GEOM_Q_CUBE",
            TripCode::TripGeomKDop => "TRIP_GEOM_K_DOP",
            TripCode::TripGeomCorrelation => "TRIP_GEOM_CORRELATION",
            TripCode::TripGeomOccupancyGap => "TRIP_GEOM_OCCUPANCY_GAP",
            TripCode::TripGeomDegenerate => "TRIP_GEOM_DEGENERATE",
            TripCode::TripInvalidInput => "TRIP_INVALID_INPUT",
            TripCode::TripCapExceeded => "TRIP_CAP_EXCEEDED",
            TripCode::HoldUncertain => "HOLD_UNCERTAIN",
            TripCode::HoldUnverified => "HOLD_UNVERIFIED",
            TripCode::TripStallWindow => "TRIP_STALL_WINDOW",
        }
    }

    pub fn is_closed(&self) -> bool {
        matches!(self, TripCode::Closed)
    }

    pub fn is_trip(&self) -> bool {
        matches!(
            self,
            TripCode::TripGeomQCube
                | TripCode::TripGeomKDop
                | TripCode::TripGeomCorrelation
                | TripCode::TripGeomOccupancyGap
                | TripCode::TripGeomDegenerate
                | TripCode::TripInvalidInput
                | TripCode::TripCapExceeded
                | TripCode::TripStallWindow
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Caps {
    pub d_max: usize,
    pub n_max: usize,
    pub floor_eps: f64,
    pub q_cube_max: f64,
    pub q_dop_max: f64,
    pub corr_anisotropy_max: f64,
    pub gap_ratio_max: f64,
    pub max_iter: usize,
    pub early_eps: f64,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            d_max: 256,
            n_max: 100_000,
            floor_eps: 1e-12,
            q_cube_max: 1.10,
            q_dop_max: 1.10,
            corr_anisotropy_max: 3.0,
            gap_ratio_max: 0.30,
            max_iter: 40,
            early_eps: 1e-12,
        }
    }
}

/// Diagnostic metrics kept strictly `pub(crate)` by default (F-05).
#[derive(Debug, Clone, Copy)]
pub struct AuditMetrics {
    pub q_cube: f64,
    pub q_dop: f64,
    pub corr_anisotropy: f64,
    pub gap_ratio: f64,
    pub d_eff: usize,
    pub degenerate_axes: usize,
    pub iterations_used: usize,
}

fn gm_over_hm(values: &[f64], floor_eps: f64) -> (f64, usize) {
    let mut sum_ln = 0.0f64;
    let mut sum_inv = 0.0f64;
    let mut count = 0usize;
    for &v in values {
        if v > floor_eps && v.is_finite() {
            sum_ln += v.ln();
            sum_inv += 1.0 / v;
            count += 1;
        }
    }
    if count == 0 {
        return (f64::NAN, 0);
    }
    let c = count as f64;
    let gm = (sum_ln / c).exp();
    let hm = c / sum_inv;
    (gm / hm, count)
}

fn hadamard_widths(flat: &[f64], n: usize, d: usize) -> Vec<f64> {
    let scale = 1.0 / (d as f64).sqrt();
    let mut mins = vec![f64::INFINITY; d];
    let mut maxs = vec![f64::NEG_INFINITY; d];
    if d.is_power_of_two() {
        let mut buf = vec![0.0f64; d];
        for i in 0..n {
            buf.copy_from_slice(&flat[i * d..(i + 1) * d]);
            let mut len = 1usize;
            while len < d {
                let mut base = 0usize;
                while base < d {
                    for j in 0..len {
                        let a = buf[base + j];
                        let b = buf[base + j + len];
                        buf[base + j] = a + b;
                        buf[base + j + len] = a - b;
                    }
                    base += 2 * len;
                }
                len *= 2;
            }
            for j in 0..d {
                let p = buf[j] * scale;
                if p < mins[j] {
                    mins[j] = p;
                }
                if p > maxs[j] {
                    maxs[j] = p;
                }
            }
        }
    } else {
        // Deterministic SplitMix64 sign patterns matching R007 reference.py exactly.
        for dir in 0..d {
            let mut signs = vec![0.0f64; d];
            let mut state = 0x9E3779B97F4A7C15u64 ^ (dir as u64).wrapping_mul(0xBF58476D1CE4E5B9);
            for s in signs.iter_mut() {
                state = state.wrapping_add(0x9E3779B97F4A7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
                z ^= z >> 31;
                *s = if z & 1 == 0 { scale } else { -scale };
            }
            if dir == 0 {
                for s in signs.iter_mut() {
                    *s = scale;
                }
            }
            for i in 0..n {
                let mut p = 0.0f64;
                for j in 0..d {
                    p += flat[i * d + j] * signs[j];
                }
                if p < mins[dir] {
                    mins[dir] = p;
                }
                if p > maxs[dir] {
                    maxs[dir] = p;
                }
            }
        }
    }
    (0..d).map(|j| maxs[j] - mins[j]).collect()
}

pub fn corr_sd(n: usize) -> f64 {
    if n == 0 {
        return f64::INFINITY;
    }
    0.11 * (1000.0f64 / n as f64).sqrt()
}

fn compute_metrics_internal(flat: &[f64], n: usize, d: usize, caps: &Caps) -> Result<AuditMetrics, TripCode> {
    if d == 0 || n <= 1 {
        return Err(TripCode::TripInvalidInput);
    }
    if d > caps.d_max || n > caps.n_max {
        return Err(TripCode::TripCapExceeded);
    }
    let expected = n.checked_mul(d).ok_or(TripCode::TripCapExceeded)?;
    if flat.len() != expected {
        return Err(TripCode::TripInvalidInput);
    }
    for &x in flat {
        if !x.is_finite() {
            return Err(TripCode::TripInvalidInput);
        }
    }

    let mut mins = vec![f64::INFINITY; d];
    let mut maxs = vec![f64::NEG_INFINITY; d];
    let mut means = vec![0.0f64; d];
    for i in 0..n {
        for j in 0..d {
            let x = flat[i * d + j];
            if x < mins[j] {
                mins[j] = x;
            }
            if x > maxs[j] {
                maxs[j] = x;
            }
            means[j] += x;
        }
    }
    for m in means.iter_mut() {
        *m /= n as f64;
    }
    let sides: Vec<f64> = (0..d).map(|j| maxs[j] - mins[j]).collect();
    let (q_cube, d_eff) = gm_over_hm(&sides, caps.floor_eps);
    let degenerate_axes = d - d_eff;
    if d_eff == 0 {
        // Uniform / black / fully occluded frame -> fail-closed invalid input.
        return Err(TripCode::TripInvalidInput);
    }

    let widths = hadamard_widths(flat, n, d);
    let (q_dop, _) = gm_over_hm(&widths, caps.floor_eps);

    let mut vars = vec![0.0f64; d];
    for i in 0..n {
        for j in 0..d {
            let dx = flat[i * d + j] - means[j];
            vars[j] += dx * dx;
        }
    }
    let trace: f64 = vars.iter().sum::<f64>() / n as f64;
    if !trace.is_finite() || trace <= caps.floor_eps {
        return Err(TripCode::TripInvalidInput);
    }

    let mut j_max = 0usize;
    for j in 1..d {
        if vars[j] > vars[j_max] {
            j_max = j;
        }
    }
    let mut v = vec![0.0f64; d];
    v[j_max] = 1.0;
    let mut proj = vec![0.0f64; n];

    let cov: Option<Vec<f64>> = if d <= 64 {
        let mut c = vec![0.0f64; d * d];
        for i in 0..n {
            for a in 0..d {
                let da = flat[i * d + a] - means[a];
                for b in a..d {
                    c[a * d + b] += da * (flat[i * d + b] - means[b]);
                }
            }
        }
        for a in 0..d {
            for b in a..d {
                c[a * d + b] /= n as f64;
                c[b * d + a] = c[a * d + b];
            }
        }
        Some(c)
    } else {
        None
    };

    let mut iterations_used = 0usize;
    for _ in 0..caps.max_iter {
        iterations_used += 1;
        let mut w = vec![0.0f64; d];
        if let Some(c) = &cov {
            for a in 0..d {
                let mut acc = 0.0f64;
                for b in 0..d {
                    acc += c[a * d + b] * v[b];
                }
                w[a] = acc;
            }
        } else {
            for i in 0..n {
                let mut p = 0.0f64;
                for j in 0..d {
                    p += (flat[i * d + j] - means[j]) * v[j];
                }
                proj[i] = p;
            }
            for i in 0..n {
                for j in 0..d {
                    w[j] += (flat[i * d + j] - means[j]) * proj[i];
                }
            }
            for x in w.iter_mut() {
                *x /= n as f64;
            }
        }
        let norm = w.iter().map(|x| x * x).sum::<f64>().sqrt();
        if !norm.is_finite() || norm <= 0.0 {
            return Err(TripCode::TripInvalidInput);
        }
        let mut dot = 0.0f64;
        for j in 0..d {
            dot += v[j] * (w[j] / norm);
        }
        for j in 0..d {
            v[j] = w[j] / norm;
        }
        if dot > 1.0 - caps.early_eps {
            break;
        }
    }

    for i in 0..n {
        let mut p = 0.0f64;
        for j in 0..d {
            p += (flat[i * d + j] - means[j]) * v[j];
        }
        proj[i] = p;
    }
    let lambda_max = proj.iter().map(|p| p * p).sum::<f64>() / n as f64;
    let corr_anisotropy = lambda_max / (trace / d as f64);

    let mut sorted = proj;
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let range = sorted[n - 1] - sorted[0];
    let mut max_gap = 0.0f64;
    for i in 1..n {
        let g = sorted[i] - sorted[i - 1];
        if g > max_gap {
            max_gap = g;
        }
    }
    let gap_ratio = if range > caps.floor_eps {
        max_gap / range
    } else {
        // Complete collapse along PC1 (e.g., solid/occluded patch) -> fail-closed via caller/invalid.
        return Err(TripCode::TripInvalidInput);
    };

    let m = AuditMetrics {
        q_cube,
        q_dop,
        corr_anisotropy,
        gap_ratio,
        d_eff,
        degenerate_axes,
        iterations_used,
    };
    if !m.q_cube.is_finite()
        || !m.q_dop.is_finite()
        || !m.corr_anisotropy.is_finite()
        || !m.gap_ratio.is_finite()
    {
        return Err(TripCode::TripInvalidInput);
    }
    Ok(m)
}

fn verdict_from_metrics(m: &AuditMetrics, caps: &Caps, n: usize, d: usize, subsampled: bool) -> TripCode {
    let base = if m.degenerate_axes > 0 {
        TripCode::TripGeomDegenerate
    } else if m.q_cube > caps.q_cube_max {
        TripCode::TripGeomQCube
    } else if m.q_dop > caps.q_dop_max {
        TripCode::TripGeomKDop
    } else {
        let cap = caps.corr_anisotropy_max.min(0.75 * d as f64);
        let mut corr_hold = false;
        if d >= 2 {
            let band = 2.0 * corr_sd(n);
            if m.corr_anisotropy > cap + band {
                return TripCode::TripGeomCorrelation;
            }
            if (m.corr_anisotropy - cap).abs() <= band {
                corr_hold = true;
            }
        }
        if m.gap_ratio > caps.gap_ratio_max {
            TripCode::TripGeomOccupancyGap
        } else if corr_hold {
            TripCode::HoldUncertain
        } else {
            TripCode::Closed
        }
    };
    if subsampled && matches!(base, TripCode::Closed | TripCode::HoldUncertain) {
        TripCode::HoldUnverified
    } else {
        base
    }
}

/// Production public gate API (F-05: returns `TripCode` only, never raw metrics).
pub fn evaluate_gate(flat: &[f64], n: usize, d: usize, caps: &Caps, subsampled: bool) -> TripCode {
    match compute_metrics_internal(flat, n, d, caps) {
        Ok(m) => verdict_from_metrics(&m, caps, n, d, subsampled),
        Err(code) => code,
    }
}

/// Explicit audit-only API gated by `--features audit_metrics`.
#[cfg(feature = "audit_metrics")]
pub fn evaluate_with_audit_metrics(
    flat: &[f64],
    n: usize,
    d: usize,
    caps: &Caps,
    subsampled: bool,
) -> (TripCode, Option<AuditMetrics>) {
    match compute_metrics_internal(flat, n, d, caps) {
        Ok(m) => (verdict_from_metrics(&m, caps, n, d, subsampled), Some(m)),
        Err(code) => (code, None),
    }
}

/// Per-stream B07 sliding-window stall detector (independent per `stream_id`).
#[derive(Debug, Clone)]
pub struct StallWindow {
    ring: [bool; 100],
    pos: usize,
    len: usize,
    ones: usize,
    consec: usize,
}

impl Default for StallWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl StallWindow {
    pub fn new() -> Self {
        Self {
            ring: [false; 100],
            pos: 0,
            len: 0,
            ones: 0,
            consec: 0,
        }
    }

    /// Record whether current frame is stalled/frozen/redundant.
    /// Trips `TripStallWindow` if consecutive > 50 or >= 80 of last 100 frames.
    pub fn record(&mut self, stalled: bool) -> TripCode {
        if stalled {
            self.consec += 1;
        } else {
            self.consec = 0;
        }
        if self.len == 100 {
            if self.ring[self.pos] {
                self.ones -= 1;
            }
        } else {
            self.len += 1;
        }
        self.ring[self.pos] = stalled;
        if stalled {
            self.ones += 1;
        }
        self.pos = (self.pos + 1) % 100;

        if self.consec > 50 || (self.len == 100 && self.ones >= 80) {
            TripCode::TripStallWindow
        } else {
            TripCode::Closed
        }
    }
}
