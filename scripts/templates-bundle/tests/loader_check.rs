// SPDX-License-Identifier: Apache-2.0

//! Pins what the model-loader check of H2 §11.5 rests on (`docs/security/model-loader-check.md`).
//!
//! The check read, at the pinned versions, the code that loads model files in the two template images. It found no
//! path that runs code from a model file. It also found code that the images load from somewhere else:
//!
//! - ggml opens every `libggml-<backend>-*.so` in the directory of the executable and in the working directory, and
//!   the file named by `GGML_BACKEND_PATH` (whisper.cpp's `whisper-cli` and Ollama's `llama-server`);
//! - Ollama looks for `llama-server` and for its MLX library below the working directory when the packaged ones are
//!   missing or do not load.
//!
//! So the verdict holds for these images, started with this command, this environment and these mounts, and for a
//! `transcribe.sh` that starts whisper the way the check read it. Each test pins one of those. A failure does not say
//! that a change is wrong. It says that the check must be read again for the new value, and that the document and
//! the lists below change in the same commit.

// Helpers unwrap freely: a panic is the failure message of a test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::shipped_dir;
use data_encoding::BASE64;
use p2pc_proto::api::{ParamTarget, ParamType, Template, TemplateParam};
use templates_bundle::source::load_dir;

/// What the check reviewed for one template.
struct Reviewed {
    id: &'static str,
    /// The image whose loader source was read: a new digest is new code.
    image: &'static str,
    /// The argv: fixed, with no shell that could change directory first.
    command: &'static [&'static str],
    /// Every variable of `spec.env`, sorted.
    env: &'static [&'static str],
    /// The variables a launch parameter may set, sorted.
    env_params: &'static [&'static str],
    /// Where the volumes are mounted: never a directory a loader searches.
    mounts: &'static [&'static str],
    /// The values of the `model` parameter: the model files the template declares.
    models: &'static [&'static str],
}

const REVIEWED: [Reviewed; 2] = [
    Reviewed {
        id: "private-chat",
        // Ollama 0.40.16, with llama.cpp `b12177`.
        image: "docker.io/ollama/ollama@sha256:910d0d8107b538fb0894e63163eb195de0cc7aefcbc666dc62d3b18f71124592",
        command: &["/bin/ollama", "serve"],
        env: &["OLLAMA_HOST", "OLLAMA_MODELS", "OLLAMA_NOPRUNE"],
        env_params: &[],
        mounts: &["/volumes/models/blobs"],
        models: &["qwen3:4b-instruct", "qwen3:1.7b"],
    },
    Reviewed {
        id: "transcribe",
        // whisper.cpp's CPU image, built from commit `d2c6f05`.
        image: "ghcr.io/ggml-org/whisper.cpp@sha256:5a7c4d82e5101a4fbbb047139c11638854a6452d1f4363fe3dff64bb758add32",
        command: &["/bin/sh", "/inputs/.template/transcribe.sh"],
        env: &["LANGUAGE", "MODEL"],
        env_params: &["LANGUAGE", "MODEL"],
        mounts: &["/volumes/models"],
        models: &["base", "small", "medium"],
    },
];

/// The one line of `transcribe.sh` that starts whisper, as the check read it: the model is the file whose SHA-256
/// the script has just checked, and no option names another file to load.
const WHISPER_LINE: &str =
    r#""$whisper" -m "$model_file" -f "$work/audio.wav" -l "$language" -otxt -osrt -ovtt -of "$out/transcript""#;

/// Every line of `transcribe.sh` that finds or starts whisper, in order: found on `PATH`, which the image sets, or
/// at the image's build directory, and started once.
const WHISPER_LINES: [&str; 4] = [
    r#"whisper="$(command -v whisper-cli || true)""#,
    r#"if [ -z "$whisper" ]; then"#,
    "whisper=/app/build/bin/whisper-cli",
    WHISPER_LINE,
];

/// Variables that tell the dynamic linker or ggml which code to load.
const LOADER_VARIABLES: [&str; 4] = ["GGML_BACKEND_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"];

/// How `t` differs from what the check reviewed. Empty when it does not. Environment values are never printed.
fn drift(t: &Template) -> Vec<String> {
    let Some(r) = REVIEWED.iter().find(|r| r.id == t.info.id) else {
        return vec![format!("template `{}` was not part of the check", t.info.id)];
    };
    let mut found = Vec::new();
    if t.spec.image != r.image {
        found.push(format!("image: `{}`, the check read `{}`", t.spec.image, r.image));
    }
    if !t.spec.command.iter().map(String::as_str).eq(r.command.iter().copied()) {
        found.push(format!("command: {:?}, the check read {:?}", t.spec.command, r.command));
    }
    // A `BTreeMap`: the names come sorted.
    let env: Vec<&str> = t.spec.env.keys().map(String::as_str).collect();
    if env != r.env {
        found.push(format!("env: {env:?}, the check read {:?}", r.env));
    }
    let mut env_params = Vec::new();
    let mut models: Option<&[String]> = None;
    for p in &t.info.params {
        match &p.target {
            ParamTarget::Env(name) => env_params.push(name.as_str()),
            ParamTarget::Argv(i) => found.push(format!(
                "parameter `{}` sets argv[{i}], the check read a fixed command",
                p.name
            )),
            // A JobSpec number, a read-only file under `/inputs` and the model the hub pulls.
            ParamTarget::Field(_) | ParamTarget::Input(_) | ParamTarget::Pull => {}
        }
        if p.name == "model"
            && let ParamType::Enum { values } = &p.ty
        {
            models = Some(values);
        }
    }
    env_params.sort_unstable();
    if env_params != r.env_params {
        found.push(format!(
            "parameters set the variables {env_params:?}, the check read {:?}",
            r.env_params
        ));
    }
    let mounts: Vec<&str> = t.spec.volumes.iter().map(|v| v.mount.as_str()).collect();
    if mounts != r.mounts {
        found.push(format!("mounts: {mounts:?}, the check read {:?}", r.mounts));
    }
    if !models.is_some_and(|m| m.iter().map(String::as_str).eq(r.models.iter().copied())) {
        found.push(format!("models: {models:?}, the check read {:?}", r.models));
    }
    found
}

/// How a `transcribe.sh` differs from what the check reviewed. Empty when it does not.
fn script_drift(script: &str) -> Vec<String> {
    let mut found = Vec::new();
    // Only code counts: a comment may say "never cd".
    let code: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .collect();
    for line in &code {
        // Shell words, roughly: enough to tell `cd` from `-d` and `PATH=` from `LD_LIBRARY_PATH=`.
        let mut words = line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '=')));
        if words.clone().any(|w| matches!(w, "cd" | "pushd" | "popd" | "chdir")) {
            found.push(format!("the script changes the working directory: `{line}`"));
        }
        if words.any(|w| w.starts_with("PATH=")) {
            found.push(format!(
                "the script sets PATH, where it looks its programs up: `{line}`"
            ));
        }
        for variable in LOADER_VARIABLES {
            if line.contains(variable) {
                found.push(format!("the script names {variable}: `{line}`"));
            }
        }
    }
    let whisper: Vec<&str> = code
        .iter()
        .copied()
        .filter(|line| line.contains("$whisper") || line.contains("whisper-cli") || line.starts_with("whisper="))
        .collect();
    if whisper != WHISPER_LINES {
        found.push(format!(
            "the script finds or starts whisper with {whisper:#?}, the check read {WHISPER_LINES:#?}"
        ));
    }
    found
}

fn shipped(id: &str) -> Template {
    load_dir(&shipped_dir())
        .expect("templates/ loads")
        .templates
        .into_iter()
        .find(|t| t.info.id == id)
        .unwrap_or_else(|| panic!("no template {id}"))
}

/// The script as the bundle ships it: the template's one inline file.
fn shipped_script() -> String {
    let t = shipped("transcribe");
    assert_eq!(t.spec.files.len(), 1, "the check read one inline file");
    let file = &t.spec.files[0];
    assert_eq!(file.path, "/inputs/.template/transcribe.sh");
    let bytes = BASE64.decode(file.content_b64.as_bytes()).expect("base64");
    String::from_utf8(bytes).expect("the script is UTF-8")
}

#[track_caller]
fn assert_reported(found: &[String], needle: &str) {
    assert!(
        found.iter().any(|p| p.contains(needle)),
        "expected a difference mentioning {needle:?}, got {found:#?}"
    );
}

// ---- the shipped bundle -------------------------------------------------------------------------------------

#[test]
fn the_shipped_templates_are_the_ones_the_check_read() {
    let loaded = load_dir(&shipped_dir()).expect("templates/ loads");
    let ids: Vec<&str> = loaded.templates.iter().map(|t| t.info.id.as_str()).collect();
    let reviewed: Vec<&str> = REVIEWED.iter().map(|r| r.id).collect();
    assert_eq!(
        ids, reviewed,
        "a template the check did not read ships, or one it read does not"
    );
    for t in &loaded.templates {
        let found = drift(t);
        assert!(
            found.is_empty(),
            "`{}` differs from what the model-loader check read; read the check again for the new value, then \
             update docs/security/model-loader-check.md and this test: {found:#?}",
            t.info.id
        );
    }
}

#[test]
fn only_transcribe_ships_a_file_and_it_is_the_script_the_check_read() {
    assert!(
        shipped("private-chat").spec.files.is_empty(),
        "the check read no inline file for private-chat"
    );
    let found = script_drift(&shipped_script());
    assert!(
        found.is_empty(),
        "transcribe.sh differs from what the model-loader check read; read the check again, then update \
         docs/security/model-loader-check.md and this test: {found:#?}"
    );
}

// ---- each condition, broken once ----------------------------------------------------------------------------

#[test]
fn a_template_the_check_did_not_read_is_reported() {
    let mut t = shipped("transcribe");
    t.info.id = "summarize".to_string();
    assert_reported(&drift(&t), "was not part of the check");
}

#[test]
fn another_image_digest_is_reported() {
    let mut t = shipped("private-chat");
    t.spec.image = format!("docker.io/ollama/ollama@sha256:{}", "1".repeat(64));
    assert_reported(&drift(&t), "image");
}

#[test]
fn another_command_is_reported() {
    // A shell in front could change directory before the loader starts.
    let mut t = shipped("private-chat");
    t.spec.command = ["/bin/sh", "-c", "cd /volumes/models && exec /bin/ollama serve"]
        .map(String::from)
        .to_vec();
    assert_reported(&drift(&t), "command");
}

#[test]
fn a_new_environment_variable_is_reported() {
    // With this one, ggml would load a library from the model volume.
    let mut t = shipped("transcribe");
    t.spec.env.insert(
        "GGML_BACKEND_PATH".to_string(),
        "/volumes/models/libggml-x.so".to_string(),
    );
    assert_reported(&drift(&t), "GGML_BACKEND_PATH");
}

#[test]
fn a_parameter_that_sets_another_variable_is_reported() {
    let mut t = shipped("transcribe");
    t.info.params.push(TemplateParam {
        name: "threads".to_string(),
        label: None,
        ty: ParamType::Int { min: 1, max: 8 },
        default: None,
        target: ParamTarget::Env("THREADS".to_string()),
    });
    assert_reported(&drift(&t), "THREADS");
}

#[test]
fn a_parameter_that_sets_an_argv_element_is_reported() {
    let mut t = shipped("transcribe");
    t.info.params.push(TemplateParam {
        name: "script".to_string(),
        label: None,
        ty: ParamType::Enum {
            values: vec!["/inputs/.template/transcribe.sh".to_string()],
        },
        default: None,
        target: ParamTarget::Argv(1),
    });
    assert_reported(&drift(&t), "argv[1]");
}

#[test]
fn another_mount_is_reported() {
    let mut t = shipped("private-chat");
    t.spec.volumes[0].mount = "/volumes/models".to_string();
    assert_reported(&drift(&t), "mounts");
}

#[test]
fn another_model_is_reported() {
    // The check holds for any GGUF file. Whether a new model *is* one is what must be looked at again.
    let mut t = shipped("private-chat");
    let model = t.info.params.iter_mut().find(|p| p.name == "model").expect("model");
    let ParamType::Enum { values } = &mut model.ty else {
        panic!("`model` is an enum");
    };
    values.push("example:1b".to_string());
    assert_reported(&drift(&t), "models");
}

#[test]
fn a_script_that_changes_directory_is_reported() {
    // In the model volume, ggml would find a `libggml-cpu-x.so` that an earlier run left there.
    let script = shipped_script().replace(WHISPER_LINE, &format!("cd \"$models\"\n{WHISPER_LINE}"));
    assert_ne!(script, shipped_script(), "the fixture must change the script");
    assert_reported(&script_drift(&script), "working directory");
}

#[test]
fn a_script_that_starts_whisper_another_way_is_reported() {
    let other = WHISPER_LINE.replace("-otxt", "--grammar \"$models/g.gbnf\" -otxt");
    let script = shipped_script().replace(WHISPER_LINE, &other);
    assert_ne!(script, shipped_script(), "the fixture must change the script");
    assert_reported(&script_drift(&script), "whisper");
}

#[test]
fn a_script_that_starts_whisper_twice_is_reported() {
    let script = format!("{}\n{WHISPER_LINE}\n", shipped_script());
    assert_reported(&script_drift(&script), "whisper");
}

#[test]
fn a_script_that_names_code_to_load_is_reported() {
    for variable in LOADER_VARIABLES {
        let line = format!("export {variable}=\"$models/x.so\"\n{WHISPER_LINE}");
        let script = shipped_script().replace(WHISPER_LINE, &line);
        assert_reported(&script_drift(&script), variable);
    }
    let script = shipped_script().replace(WHISPER_LINE, &format!("PATH=\"$models:$PATH\"\n{WHISPER_LINE}"));
    assert_reported(&script_drift(&script), "PATH");
}

#[test]
fn a_comment_is_not_a_difference() {
    let script = shipped_script().replace(
        WHISPER_LINE,
        &format!("# Do not cd anywhere, and leave PATH= and LD_PRELOAD alone.\n{WHISPER_LINE}"),
    );
    assert_ne!(script, shipped_script(), "the fixture must change the script");
    assert_eq!(script_drift(&script), Vec::<String>::new());
}
