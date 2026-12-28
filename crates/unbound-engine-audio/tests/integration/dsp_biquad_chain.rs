use std::f32::consts::TAU;

use unbound_engine_audio::{
    BiquadFilter, BiquadKind, DEFAULT_BIQUAD_Q, DEFAULT_DSP_SAMPLE_RATE_HZ, DspChain, MAX_BIQUAD_Q,
    MIN_BIQUAD_Q, SoftLimiter,
};

fn generate_sine_wave(freq_hz: f32, sample_rate_hz: f32, len: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let t = i as f32 / sample_rate_hz;
        out.push((TAU * freq_hz * t).sin());
    }
    out
}

fn steady_state_peak(samples: &[f32], settle_samples: usize) -> f32 {
    samples
        .iter()
        .skip(settle_samples)
        .fold(0.0_f32, |acc, &s| acc.max(s.abs()))
}

fn steady_state_sine_amplitude(samples: &[f32], settle_samples: usize) -> f32 {
    let slice = &samples[settle_samples..];
    let energy: f64 = slice.iter().map(|&s| f64::from(s) * f64::from(s)).sum();
    let mean_sq = energy / slice.len() as f64;
    (2.0 * mean_sq).sqrt() as f32
}

fn measure_biquad_gain(filter_template: BiquadFilter, freq_hz: f32, sr: f32) -> f32 {
    let mut filter = filter_template;
    let mut buffer = generate_sine_wave(freq_hz, sr, 4_096);
    filter.process_block(&mut buffer);
    assert!(buffer.iter().all(|s| s.is_finite()));
    steady_state_sine_amplitude(&buffer, 1_024)
}

#[test]
fn biquad_lowpass_highpass_bandpass_frequency_response_on_150hz_1khz_8khz() {
    let sr = 48_000.0_f32;

    let lp = BiquadFilter::low_pass(1_000.0, sr, DEFAULT_BIQUAD_Q);
    let lp_150 = measure_biquad_gain(lp, 150.0, sr);
    let lp_1k = measure_biquad_gain(lp, 1_000.0, sr);
    let lp_8k = measure_biquad_gain(lp, 8_000.0, sr);
    assert!(lp_150 > 0.95, "LPF should pass 150 Hz: got {lp_150}");
    assert!(
        (lp_1k - DEFAULT_BIQUAD_Q).abs() < 0.05,
        "LPF should be ~-3 dB at 1 kHz cutoff: got {lp_1k}"
    );
    assert!(
        lp_8k < 0.03,
        "LPF should strongly attenuate 8 kHz: got {lp_8k}"
    );

    let hp = BiquadFilter::high_pass(1_000.0, sr, DEFAULT_BIQUAD_Q);
    let hp_150 = measure_biquad_gain(hp, 150.0, sr);
    let hp_1k = measure_biquad_gain(hp, 1_000.0, sr);
    let hp_8k = measure_biquad_gain(hp, 8_000.0, sr);
    assert!(
        hp_150 < 0.04,
        "HPF should strongly attenuate 150 Hz: got {hp_150}"
    );
    assert!(
        (hp_1k - DEFAULT_BIQUAD_Q).abs() < 0.05,
        "HPF should be ~-3 dB at 1 kHz cutoff: got {hp_1k}"
    );
    assert!(hp_8k > 0.95, "HPF should pass 8 kHz: got {hp_8k}");

    let bp = BiquadFilter::band_pass(1_000.0, sr, 2.0);
    let bp_150 = measure_biquad_gain(bp, 150.0, sr);
    let bp_1k = measure_biquad_gain(bp, 1_000.0, sr);
    let bp_8k = measure_biquad_gain(bp, 8_000.0, sr);
    assert!(bp_1k > 0.95, "BPF should pass 1 kHz center: got {bp_1k}");
    assert!(bp_150 < 0.15, "BPF should attenuate 150 Hz: got {bp_150}");
    assert!(bp_8k < 0.15, "BPF should attenuate 8 kHz: got {bp_8k}");

    let low_shelf_boost = BiquadFilter::low_shelf(500.0, sr, DEFAULT_BIQUAD_Q, 6.0);
    let ls_150 = measure_biquad_gain(low_shelf_boost, 150.0, sr);
    let ls_8k = measure_biquad_gain(low_shelf_boost, 8_000.0, sr);
    assert!(
        ls_150 > 1.75,
        "LowShelf +6 dB should boost 150 Hz: got {ls_150}"
    );
    assert!(
        (ls_8k - 1.0).abs() < 0.05,
        "LowShelf should leave 8 kHz near unity: got {ls_8k}"
    );

    let high_shelf_cut = BiquadFilter::high_shelf(3_000.0, sr, DEFAULT_BIQUAD_Q, -6.0);
    let hs_150 = measure_biquad_gain(high_shelf_cut, 150.0, sr);
    let hs_8k = measure_biquad_gain(high_shelf_cut, 8_000.0, sr);
    assert!(
        (hs_150 - 1.0).abs() < 0.05,
        "HighShelf should leave 150 Hz near unity: got {hs_150}"
    );
    assert!(hs_8k < 0.6, "HighShelf -6 dB should cut 8 kHz: got {hs_8k}");

    let peak_boost = BiquadFilter::peaking_eq(1_000.0, sr, 2.0, 6.0);
    let pk_150 = measure_biquad_gain(peak_boost, 150.0, sr);
    let pk_1k = measure_biquad_gain(peak_boost, 1_000.0, sr);
    let pk_8k = measure_biquad_gain(peak_boost, 8_000.0, sr);
    assert!(
        pk_1k > 1.85,
        "PeakingEq +6 dB should boost 1 kHz: got {pk_1k}"
    );
    assert!(
        (pk_150 - 1.0).abs() < 0.08,
        "PeakingEq should leave 150 Hz near unity: got {pk_150}"
    );
    assert!(
        (pk_8k - 1.0).abs() < 0.08,
        "PeakingEq should leave 8 kHz near unity: got {pk_8k}"
    );
}

#[test]
fn biquad_extreme_and_malformed_parameters_sanitize_without_divergence() {
    let extreme_cases = [
        (BiquadKind::LowPass, f32::NAN, -48_000.0, -1.0, f32::NAN),
        (BiquadKind::HighPass, 999_999.0, 8_000.0, 0.0, f32::INFINITY),
        (
            BiquadKind::BandPass,
            -500.0,
            f32::NAN,
            f32::NEG_INFINITY,
            -999.0,
        ),
        (BiquadKind::LowShelf, f32::INFINITY, 0.0, 1_000.0, 200.0),
        (
            BiquadKind::HighShelf,
            0.0,
            f32::NEG_INFINITY,
            f32::NAN,
            f32::NEG_INFINITY,
        ),
        (BiquadKind::PeakingEq, 24_000.0, 48_000.0, -0.0001, 48.0),
    ];

    for (kind, cutoff, sr, q, gain_db) in extreme_cases {
        let mut filter = BiquadFilter::with_gain_db(kind, cutoff, sr, q, gain_db);
        assert!(filter.sample_rate_hz().is_finite() && filter.sample_rate_hz() > 0.0);
        assert!(filter.cutoff_hz().is_finite());
        assert!(filter.cutoff_hz() < filter.sample_rate_hz() * 0.5);
        assert!(filter.q().is_finite());
        assert!((MIN_BIQUAD_Q..=MAX_BIQUAD_Q).contains(&filter.q()));
        assert!(filter.coefficients().is_finite());

        let mut samples = generate_sine_wave(1_000.0, DEFAULT_DSP_SAMPLE_RATE_HZ, 2_048);
        samples[0] = f32::NAN;
        samples[1] = f32::INFINITY;
        samples[2] = f32::NEG_INFINITY;
        filter.process_block(&mut samples);

        for &s in &samples {
            assert!(s.is_finite(), "non-finite output for {kind:?}");
            assert!(s.abs() < 1_000.0, "divergent output {s} for {kind:?}");
        }
    }
}

#[test]
fn dsp_chain_series_processing_bypass_zero_alloc_and_bit_exact_determinism() {
    let sr = 48_000.0_f32;
    let build_chain = || {
        let mut chain = DspChain::<8>::new();
        assert_eq!(
            chain.push_biquad(BiquadFilter::high_pass(250.0, sr, DEFAULT_BIQUAD_Q)),
            Some(0)
        );
        assert_eq!(
            chain.push_biquad(BiquadFilter::low_pass(3_000.0, sr, DEFAULT_BIQUAD_Q)),
            Some(1)
        );
        assert_eq!(
            chain.push_biquad(BiquadFilter::peaking_eq(1_000.0, sr, 1.5, 4.0)),
            Some(2)
        );
        assert_eq!(chain.push_gain(1.5), Some(3));
        assert_eq!(
            chain.push_soft_limiter(SoftLimiter::new(0.7, 0.95)),
            Some(4)
        );
        chain
    };

    let mut input = Vec::with_capacity(2_048);
    for i in 0..2_048 {
        let t = i as f32 / sr;
        let sample = 0.6 * (TAU * 150.0 * t).sin()
            + 0.7 * (TAU * 1_000.0 * t).sin()
            + 0.6 * (TAU * 8_000.0 * t).sin();
        input.push(sample);
    }

    let mut chain_a = build_chain();
    let mut chain_b = build_chain();
    assert_eq!(chain_a.state_hash(), chain_b.state_hash());

    let mut out_a = input.clone();
    let mut out_b = input.clone();
    let allocs = crate::measure_thread_allocations(|| {
        chain_a.process_block(&mut out_a);
    });
    assert_eq!(
        allocs, 0,
        "DspChain::process_block must perform zero heap allocations"
    );
    chain_b.process_block(&mut out_b);

    assert_eq!(chain_a.state_hash(), chain_b.state_hash());
    for (idx, (&a, &b)) in out_a.iter().zip(out_b.iter()).enumerate() {
        assert_eq!(
            a.to_bits(),
            b.to_bits(),
            "bit mismatch at sample {idx}: {a} vs {b}"
        );
        assert!(a.is_finite());
        assert!(
            a.abs() <= 0.95 + 1e-6,
            "SoftLimiter ceiling breached at {idx}: {a}"
        );
    }

    let mut bypassed_chain = build_chain();
    bypassed_chain.set_bypassed(true);
    let hash_before_bypass = bypassed_chain.state_hash();
    let mut bypass_buf = input.clone();
    bypassed_chain.process_block(&mut bypass_buf);
    assert_eq!(bypassed_chain.state_hash(), hash_before_bypass);
    for (&raw, &out) in input.iter().zip(bypass_buf.iter()) {
        assert_eq!(raw.to_bits(), out.to_bits());
    }

    let mut stage_bypass_chain = build_chain();
    assert!(stage_bypass_chain.set_stage_bypassed(4, true));
    assert_eq!(stage_bypass_chain.is_stage_bypassed(4), Some(true));
    assert_ne!(stage_bypass_chain.state_hash(), build_chain().state_hash());
    let mut unlimited_buf = input.clone();
    stage_bypass_chain.process_block(&mut unlimited_buf);
    let unlimited_peak = steady_state_peak(&unlimited_buf, 512);
    assert!(
        unlimited_peak > 0.95,
        "bypassing SoftLimiter stage should allow boosted signal above 0.95: got {unlimited_peak}"
    );
}
