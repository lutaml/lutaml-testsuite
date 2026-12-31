use lutaml_rs::lml::{format_canonical, from_json, parse_lml, to_json};
use lutaml_rs::portable::{MaterializeOptions, PortableDeclaration, PortableRuntime};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Default)]
struct Runner {
    results: Vec<Value>,
    failures: Vec<String>,
}

impl Runner {
    fn check(&mut self, id: &str, ok: bool, message: &str) {
        let status = if ok { "PASS" } else { "FAIL" };
        self.results.push(json!({ "id": id, "status": status }));
        if !ok {
            self.failures.push(format!("{id}: {message}"));
        }
    }
}

fn env_option(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn dependency_version(lock: &str, name: &str) -> String {
    let lines: Vec<&str> = lock.lines().collect();
    let needle = format!("name = \"{name}\"");
    for (index, line) in lines.iter().enumerate() {
        if line.trim() != needle {
            continue;
        }
        for next in lines.iter().skip(index + 1) {
            let trimmed = next.trim();
            if trimmed == "[[package]]" {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("version = \"") {
                if let Some(version) = rest.strip_suffix('"') {
                    return version.to_string();
                }
            }
        }
    }
    "unknown".to_string()
}

fn rustc_version() -> String {
    match Command::new("rustc").arg("--version").output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            text.split_whitespace()
                .nth(1)
                .unwrap_or("unknown")
                .to_string()
        }
        _ => "unknown".to_string(),
    }
}

fn normalize_os(os: &str) -> &str {
    match os {
        "linux" | "macos" | "windows" => os,
        _ => "other",
    }
}

fn normalize_arch(arch: &str) -> &str {
    match arch {
        "aarch64" => "arm64",
        other => other,
    }
}

fn run(root: &Path, runner: &mut Runner) -> Result<(), Box<dyn std::error::Error>> {
    let shop = fs::read_to_string(root.join("corpus/lml/shop/shop.lml"))?;
    let expected_json = fs::read_to_string(root.join("corpus/lml/shop/expected.json"))?
        .replace("\r\n", "\n");
    let expected_lml = fs::read_to_string(root.join("corpus/lml/shop/expected.lml"))?
        .replace("\r\n", "\n");
    let document = parse_lml(&shop)?;
    let actual_json = to_json(&document)?;
    runner.check("lml.shop.json", actual_json == expected_json, "shop JSON transfer");
    runner.check(
        "lml.shop.canonical",
        format_canonical(&document) == expected_lml,
        "shop canonical LML",
    );
    let reloaded = from_json(&expected_json)?;
    runner.check(
        "lml.shop.reload",
        to_json(&reloaded)? == expected_json,
        "shop JSON reload",
    );

    let interop: Value = serde_json::from_str(&fs::read_to_string(
        root.join("corpus/lml_conformance/ruby_portable_interop.json"),
    )?)?;
    let bundle = serde_json::to_string(&interop["bundle"])?;
    let declaration = PortableDeclaration::load_json(&bundle)?;
    runner.check(
        "portable_interop.checksum",
        declaration.checksum()
            == "sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32",
        "interop bundle checksum",
    );
    let runtime = PortableRuntime::new(declaration, MaterializeOptions::default())?;
    for (index, output) in interop["outputs"]
        .as_array()
        .expect("outputs array")
        .iter()
        .enumerate()
    {
        let text = output.as_str().expect("output string");
        let round_tripped = runtime.round_trip_json("Interop::Rec@default", text)?;
        runner.check(
            &format!("portable_interop.round_trip.{index}"),
            round_tripped == text,
            "portable interop round trip",
        );
    }
    Ok(())
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut runner = Runner::default();
    if let Err(error) = run(&root, &mut runner) {
        runner.failures.push(format!("runner error: {error}"));
    }
    let package_version = fs::read_to_string(root.join("runners/rust/Cargo.lock"))
        .map(|lock| dependency_version(&lock, "lutaml-rs"))
        .unwrap_or_else(|_| "unknown".to_string());
    let platform = json!({
        "os": normalize_os(std::env::consts::OS),
        "arch": normalize_arch(std::env::consts::ARCH),
        "os_version": env_option("ImageOS"),
        "label": env_option("LUTAML_PLATFORM_LABEL"),
    });
    let status = if runner.failures.is_empty() { "PASS" } else { "FAIL" };
    let checks = runner.results.len();
    let payload = json!({
        "runner_schema": "lutaml-runner-result-v1",
        "schema_version": 1,
        "runtime": "rust",
        "runtime_version": rustc_version(),
        "package": "lutaml-rs",
        "package_version": package_version,
        "platform": platform,
        "suite": {
            "manifest_suite": 1,
            "source_revision": env_option("GITHUB_SHA"),
        },
        "profiles": Vec::<String>::new(),
        "status": status,
        "checks": checks,
        "results": runner.results,
        "cases": Vec::<Value>::new(),
        "errors": runner.failures,
    });
    let text = serde_json::to_string(&payload).expect("runner result serializes");
    if let Some(path) = env_option("LUTAML_RUNNER_RESULT") {
        if let Some(parent) = Path::new(&path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let pretty = serde_json::to_string_pretty(&payload).expect("runner result serializes");
        let _ = fs::write(path, format!("{pretty}\n"));
    }
    println!("{text}");
    if status == "FAIL" {
        std::process::exit(1);
    }
}
