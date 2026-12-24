#![forbid(unsafe_code)]

use std::env;
use std::fs;
use yr_atg_media_core::{evaluate_with_audit_metrics, Caps, StallWindow, TripCode};

fn make_isotropic_cube(n: usize, d: usize, seed: u64) -> Vec<f64> {
    let mut s = seed;
    let mut out = Vec::with_capacity(n * d);
    for _ in 0..(n * d) {
        s = s.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^= z >> 31;
        let u = (z as f64) / (u64::MAX as f64) * 2.0 - 1.0;
        out.push(u);
    }
    out
}

fn run_parity_file(cases_path: &str, expected_csv_path: &str) -> bool {
    let text = fs::read_to_string(cases_path).expect("failed to read parity_cases.txt");
    let expected = fs::read_to_string(expected_csv_path).expect("failed to read parity_rust_r004.csv");
    let mut exp_map = std::collections::HashMap::new();
    for line in expected.lines().skip(1) {
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() >= 11 {
            exp_map.insert(cols[0].to_string(), cols);
        }
    }

    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    let mut worst_rel = 0.0f64;
    let mut matched = 0usize;
    let mut total = 0usize;
    let caps = Caps::default();

    while i < lines.len() {
        let parts: Vec<&str> = lines[i].split_whitespace().collect();
        if parts.is_empty() || parts[0] != "CASE" {
            break;
        }
        let name = parts[1];
        let n: usize = parts[2].parse().unwrap();
        let d: usize = parts[3].parse().unwrap();
        let mut pts = Vec::with_capacity(n * d);
        for r in 0..n {
            for tok in lines[i + 1 + r].split_whitespace() {
                pts.push(tok.parse::<f64>().unwrap());
            }
        }
        i += 1 + n;
        total += 1;
        let (code_full, m_opt) = evaluate_with_audit_metrics(&pts, n, d, &caps, false);
        let (code_sub, _) = evaluate_with_audit_metrics(&pts, n, d, &caps, true);
        let m = m_opt.expect("metrics missing on parity case");
        let exp = exp_map.get(name).expect("missing expected row");
        let eq: f64 = exp[3].parse().unwrap();
        let eqd: f64 = exp[4].parse().unwrap();
        let ecorr: f64 = exp[5].parse().unwrap();
        let egap: f64 = exp[6].parse().unwrap();
        let edeff: usize = exp[7].parse().unwrap();
        let edeg: usize = exp[8].parse().unwrap();
        let efull = exp[9];
        let esub = exp[10];

        let mut max_rel = 0.0f64;
        for (a, b) in [(m.q_cube, eq), (m.q_dop, eqd), (m.corr_anisotropy, ecorr), (m.gap_ratio, egap)] {
            let rd = (a - b).abs() / b.abs().max(1e-300);
            if rd > max_rel {
                max_rel = rd;
            }
        }
        if max_rel > worst_rel {
            worst_rel = max_rel;
        }
        let ok = code_full.as_str() == efull
            && code_sub.as_str() == esub
            && m.d_eff == edeff
            && m.degenerate_axes == edeg
            && max_rel <= 1e-14;
        if ok {
            matched += 1;
        }
        println!(
            "PARITY {} full={} sub={} max_rel={:.3e} ok={}",
            name,
            code_full.as_str(),
            code_sub.as_str(),
            max_rel,
            ok
        );
    }
    println!("PARITY_SUMMARY matched={}/{} worst_rel_diff={:.3e}", matched, total, worst_rel);
    matched == total && total == 6
}

fn run_adversarial_a01_a08() -> bool {
    let caps = Caps::default();
    let n = 400usize;
    let d = 8usize;
    let mut all_ok = true;

    // A01: IMG clean isotropic patches
    let a01 = make_isotropic_cube(n, d, 0x1001);
    let c01 = evaluate_with_audit_metrics(&a01, n, d, &caps, false).0;
    let ok01 = c01 == TripCode::Closed;
    println!("A01_IMG_CLEAN code={} ok={}", c01.as_str(), ok01);
    all_ok &= ok01;

    // A02: IMG adversarial high-freq diagonal perturbation
    let mut a02 = make_isotropic_cube(n, d, 0x1002);
    for i in 0..n {
        let boost = (i as f64 / n as f64 - 0.5) * 18.0;
        for j in 0..d {
            a02[i * d + j] += boost;
        }
    }
    let c02 = evaluate_with_audit_metrics(&a02, n, d, &caps, false).0;
    let ok02 = c02.is_trip();
    println!("A02_IMG_ADVERSARIAL_PERTURBATION code={} ok={}", c02.as_str(), ok02);
    all_ok &= ok02;

    // A03: CCTV normal motion (non-stalled)
    let mut sw_ok = StallWindow::new();
    let mut c03 = TripCode::Closed;
    for s in 1..=120 {
        c03 = sw_ok.record(s % 5 == 0);
    }
    let ok03 = c03 == TripCode::Closed;
    println!("A03_CCTV_NORMAL_MOTION code={} ok={}", c03.as_str(), ok03);
    all_ok &= ok03;

    // A04: CCTV replay/freeze (85/100 stalled) + solid black screen occlusion
    let mut sw_bad = StallWindow::new();
    let mut c04_stall = TripCode::Closed;
    for s in 1..=100 {
        let r = sw_bad.record(s <= 85);
        if r.is_trip() {
            c04_stall = r;
            break;
        }
    }
    let black = vec![0.0f64; 100 * d];
    let c04_black = evaluate_with_audit_metrics(&black, 100, d, &caps, false).0;
    let ok04 = c04_stall == TripCode::TripStallWindow && c04_black == TripCode::TripInvalidInput;
    println!("A04_CCTV_REPLAY_FREEZE_AND_OCCLUSION stall={} black={} ok={}", c04_stall.as_str(), c04_black.as_str(), ok04);
    all_ok &= ok04;

    // A05: Audio normal speech band features
    let a05 = make_isotropic_cube(n, d, 0x1005);
    let c05 = evaluate_with_audit_metrics(&a05, n, d, &caps, false).0;
    let ok05 = c05 == TripCode::Closed;
    println!("A05_AUDIO_NORMAL_SPEECH_BAND code={} ok={}", c05.as_str(), ok05);
    all_ok &= ok05;

    // A06: Audio ultrasonic carrier spike (single axis dominant)
    let mut a06 = make_isotropic_cube(n, d, 0x1006);
    for i in 0..n {
        a06[i * d + 7] *= 15.0;
    }
    let c06 = evaluate_with_audit_metrics(&a06, n, d, &caps, false).0;
    let ok06 = c06.is_trip();
    println!("A06_AUDIO_ULTRASONIC_CARRIER_INJECTION code={} ok={}", c06.as_str(), ok06);
    all_ok &= ok06;

    // A07: GeoTIFF normal multiband raster
    let a07 = make_isotropic_cube(n, d, 0x1007);
    let c07 = evaluate_with_audit_metrics(&a07, n, d, &caps, false).0;
    let ok07 = c07 == TripCode::Closed;
    println!("A07_GEOTIFF_NORMAL_MULTIBAND code={} ok={}", c07.as_str(), ok07);
    all_ok &= ok07;

    // A08: GeoTIFF NaN boundary tampering + elevation spike
    let mut a08 = make_isotropic_cube(n, d, 0x1008);
    a08[42] = f64::NAN;
    let c08_nan = evaluate_with_audit_metrics(&a08, n, d, &caps, false).0;
    let mut a08_spike = make_isotropic_cube(n, d, 0x1009);
    a08_spike[0] = 500.0;
    let c08_spike = evaluate_with_audit_metrics(&a08_spike, n, d, &caps, false).0;
    let ok08 = c08_nan == TripCode::TripInvalidInput && c08_spike.is_trip();
    println!("A08_GEOTIFF_BAND_TAMPER_AND_SPIKE nan={} spike={} ok={}", c08_nan.as_str(), c08_spike.as_str(), ok08);
    all_ok &= ok08;

    all_ok
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut ok = true;
    if args.len() >= 3 {
        ok &= run_parity_file(&args[1], &args[2]);
    }
    ok &= run_adversarial_a01_a08();
    if !ok {
        eprintln!("ATG_MEDIA_CORE_VERIFY_FAILED");
        std::process::exit(1);
    }
    println!("ATG_MEDIA_CORE_ALL_PASS");
}
