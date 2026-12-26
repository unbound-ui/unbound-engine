use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

static PROBE_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn collect_macro_candidates(
    dir: &Path,
    prefix: &str,
    ext: &str,
    best: &mut Option<(SystemTime, PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(file_ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if file_ext != ext {
            continue;
        }
        let matches_prefix =
            file_name == format!("{prefix}.{ext}") || file_name.starts_with(&format!("{prefix}-"));
        if !matches_prefix {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if best.as_ref().is_none_or(|(best_ts, _)| modified > *best_ts) {
            *best = Some((modified, path));
        }
    }
}

fn search_build_pkg_dir(
    pkg_dir: &Path,
    prefix: &str,
    ext: &str,
    best: &mut Option<(SystemTime, PathBuf)>,
) {
    let Ok(entries) = fs::read_dir(pkg_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let unit_dir = entry.path();
        if !unit_dir.is_dir() {
            continue;
        }
        collect_macro_candidates(&unit_dir, prefix, ext, best);
        collect_macro_candidates(&unit_dir.join("out"), prefix, ext, best);
    }
}

fn locate_proc_macro_artifact() -> PathBuf {
    let current_exe = std::env::current_exe().expect("current_exe should be available");
    let exe_dir = current_exe
        .parent()
        .expect("integration test binary should reside inside Cargo target directory");

    #[cfg(target_os = "windows")]
    let (prefix, ext) = ("unbound_engine_macros", "dll");
    #[cfg(target_os = "macos")]
    let (prefix, ext) = ("libunbound_engine_macros", "dylib");
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let (prefix, ext) = ("libunbound_engine_macros", "so");

    let mut best: Option<(SystemTime, PathBuf)> = None;
    for ancestor in exe_dir.ancestors().take(6) {
        collect_macro_candidates(ancestor, prefix, ext, &mut best);
        collect_macro_candidates(&ancestor.join("deps"), prefix, ext, &mut best);
        if ancestor.file_name() == Some(OsStr::new("unbound-engine-macros")) {
            search_build_pkg_dir(ancestor, prefix, ext, &mut best);
        }
        let pkg_dir = ancestor.join("build").join("unbound-engine-macros");
        search_build_pkg_dir(&pkg_dir, prefix, ext, &mut best);
    }

    if let Some((_, found)) = best {
        return found;
    }

    panic!(
        "failed to locate compiled proc-macro artifact ({prefix}*.{ext}) near {}",
        exe_dir.display()
    );
}

fn compile_fail_diagnostics(case_name: &str, source: &str) -> Vec<String> {
    let dylib = locate_proc_macro_artifact();
    let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir();
    let src_path = temp_dir.join(format!("unbound_macros_diag_{pid}_{seq}_{case_name}.rs"));
    let out_path = temp_dir.join(format!("unbound_macros_diag_{pid}_{seq}_{case_name}.rmeta"));

    fs::write(&src_path, source).expect("failed to write diagnostic probe source file");

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let output = Command::new(rustc)
        .arg("--edition=2024")
        .arg("--crate-type=lib")
        .arg("--crate-name=unbound_macro_diag_probe")
        .arg("--emit=metadata")
        .arg("--error-format=short")
        .arg("-o")
        .arg(&out_path)
        .arg("--extern")
        .arg(format!("unbound_engine_macros={}", dylib.display()))
        .arg(&src_path)
        .output()
        .expect("failed to invoke rustc for macro diagnostic probe");

    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&out_path);

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "case `{case_name}` unexpectedly compiled without errors"
    );

    let errors: Vec<String> = stderr
        .lines()
        .filter(|line| line.contains(": error: "))
        .map(str::to_string)
        .collect();
    assert!(
        !errors.is_empty(),
        "case `{case_name}` failed without structured rustc errors:\n{stderr}"
    );
    errors
}

#[test]
fn struct_skip_combined_with_ui_meta_reports_all_errors_in_single_pass() {
    let source = r#"
#![allow(dead_code, non_camel_case_types)]
use unbound_engine_macros::Inspectable;

#[derive(Inspectable)]
struct BadSkipUiMatrix {
    #[inspect(skip, label = "Hidden")]
    inline_label: i32,
    #[inspect(skip, group = "HiddenGrp")]
    inline_group: f32,
    #[inspect(skip, tooltip = "HiddenTip")]
    inline_tooltip: String,
    #[inspect(skip)]
    #[inspect(label = "SplitLabel")]
    split_label: u64,
    #[inspect(group = "SplitGrp")]
    #[inspect(skip)]
    split_group: bool,
    #[inspect(tooltip = "SplitTip")]
    #[inspect(skip)]
    r#type: i32,
}
"#;

    let errors = compile_fail_diagnostics("struct_skip_ui_matrix", source);
    assert_eq!(errors.len(), 6, "expected 6 aggregated errors: {errors:?}");
    assert!(errors[0].contains("`skip` cannot be combined with `label`"));
    assert!(errors[1].contains("`skip` cannot be combined with `group`"));
    assert!(errors[2].contains("`skip` cannot be combined with `tooltip`"));
    assert!(errors[3].contains("`skip` cannot be combined with `label`"));
    assert!(errors[4].contains("`skip` cannot be combined with `group`"));
    assert!(errors[5].contains("`skip` cannot be combined with `tooltip`"));
}

#[test]
fn struct_multi_field_error_aggregation_interleaves_valid_and_invalid_fields() {
    let source = r#"
#![allow(dead_code, non_camel_case_types)]
use unbound_engine_macros::Inspectable;

#[derive(Inspectable)]
struct MixedValidAndInvalid {
    #[inspect(label = "Valid Type", group = "Core", tooltip = "Raw ident ok")]
    r#type: String,
    #[inspect(min = 10.0, max = 2.0)]
    inverted: f32,
    #[inspect(skip)]
    valid_skip: u64,
    #[inspect(step = 0.0)]
    zero_step: f32,
    #[inspect(lable = "Typo")]
    typo_label: i32,
    #[inspect(min = 0.0, max = 5.0, step = 0.5)]
    valid_range: f32,
    #[inspect(label = "   ")]
    blank_label: bool,
    #[inspect(skip, group = "Conflict")]
    skip_group: i32,
    #[inspect(min = 1.0, min = 2.0)]
    dup_min: f32,
}
"#;

    let errors = compile_fail_diagnostics("struct_interleaved_errors", source);
    assert_eq!(errors.len(), 6, "expected 6 aggregated errors: {errors:?}");
    assert!(errors[0].contains("must not exceed"));
    assert!(errors[1].contains("finite positive number"));
    assert!(errors[2].contains("did you mean `label`?"));
    assert!(errors[3].contains("`label` in #[inspect(...)] must not be empty"));
    assert!(errors[4].contains("`skip` cannot be combined with `group`"));
    assert!(errors[5].contains("duplicate `min`"));
}

#[test]
fn single_field_precedence_and_short_circuit_boundaries_are_deterministic() {
    let cases: [(&str, &str, &str); 4] = [
        (
            "range_before_skip",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
struct S {
    #[inspect(skip, min = 10.0, max = 5.0)]
    x: f32,
}
"#,
            "must not exceed",
        ),
        (
            "skip_label_before_group_and_tooltip",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
struct S {
    #[inspect(skip, tooltip = "T", group = "G", label = "L")]
    x: f32,
}
"#,
            "`skip` cannot be combined with `label`",
        ),
        (
            "skip_group_before_tooltip",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
struct S {
    #[inspect(skip, tooltip = "T", group = "G")]
    x: f32,
}
"#,
            "`skip` cannot be combined with `group`",
        ),
        (
            "skip_read_only_before_label",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
struct S {
    #[inspect(skip, label = "L", read_only)]
    x: f32,
}
"#,
            "`skip` cannot be combined with `read_only`",
        ),
    ];

    for (name, source, expected) in cases {
        let errors = compile_fail_diagnostics(name, source);
        assert_eq!(
            errors.len(),
            1,
            "case `{name}` should short-circuit to 1 field error, got: {errors:?}"
        );
        assert!(
            errors[0].contains(expected),
            "case `{name}` expected `{expected}`, got `{}`",
            errors[0]
        );
    }
}

#[test]
fn enum_multi_variant_and_same_variant_errors_aggregate_in_single_pass() {
    let source = r#"
#![allow(dead_code, non_camel_case_types)]
use unbound_engine_macros::Inspectable;

#[derive(Inspectable)]
enum BadEnumAggregation {
    #[inspect(skip)]
    #[inspect(read_only)]
    DoubleVariantAttr,
    #[inspect(skip)]
    MixedVariantAndTupleFields(
        #[inspect(skip, label = "BadTupleLabel")] f32,
        #[inspect(step = -0.5)] f32,
    ),
    NamedVariant {
        #[inspect(label = "Valid", group = "Ok")]
        r#type: i32,
        #[inspect(skip, group = "BadNamedGroup")]
        bad_group: f32,
        #[inspect(skip, tooltip = "BadNamedTip")]
        bad_tip: String,
        #[inspect(min = 9.0, max = 1.0)]
        bad_range: f32,
    },
}
"#;

    let errors = compile_fail_diagnostics("enum_multi_variant_aggregation", source);
    assert_eq!(errors.len(), 8, "expected 8 aggregated errors: {errors:?}");
    assert!(errors[0].contains("not supported on enum variants"));
    assert!(errors[1].contains("not supported on enum variants"));
    assert!(errors[2].contains("not supported on enum variants"));
    assert!(errors[3].contains("`skip` cannot be combined with `label`"));
    assert!(errors[4].contains("finite positive number"));
    assert!(errors[5].contains("`skip` cannot be combined with `group`"));
    assert!(errors[6].contains("`skip` cannot be combined with `tooltip`"));
    assert!(errors[7].contains("must not exceed"));
}

#[test]
fn container_error_short_circuits_before_field_variant_and_item_errors() {
    let cases: [(&str, &str, &str); 4] = [
        (
            "container_typo_blocks_struct_fields",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
#[inspect(crat = "crate::core")]
struct S {
    #[inspect(min = 10.0, max = 1.0)]
    a: f32,
    #[inspect(skip, label = "X")]
    b: i32,
    #[inspect(step = 0.0)]
    c: f32,
}
"#,
            "did you mean `crate`?",
        ),
        (
            "container_empty_blocks_enum_variants",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
#[inspect()]
enum E {
    #[inspect(skip)]
    A(#[inspect(step = -1.0)] f32),
}
"#,
            "empty container #[inspect()] attribute",
        ),
        (
            "container_field_attr_blocks_union_check",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
#[inspect(skip)]
union U {
    a: i32,
    b: f32,
}
"#,
            "is a field attribute",
        ),
        (
            "valid_container_reaches_tuple_struct_error",
            r#"
#![allow(dead_code)]
use unbound_engine_macros::Inspectable;
#[derive(Inspectable)]
#[inspect(crate = "crate::core")]
struct T(i32, f32);
"#,
            "only supports structs with named fields or unit structs",
        ),
    ];

    for (name, source, expected) in cases {
        let errors = compile_fail_diagnostics(name, source);
        assert_eq!(
            errors.len(),
            1,
            "case `{name}` should emit exactly 1 error, got: {errors:?}"
        );
        assert!(
            errors[0].contains(expected),
            "case `{name}` expected `{expected}`, got `{}`",
            errors[0]
        );
    }
}
