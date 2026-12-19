use lutaml_rs::lml::{format_canonical, from_json, parse_lml, to_json};
use lutaml_rs::portable::{MaterializeOptions, PortableDeclaration, PortableRuntime};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut checks = 0usize;

    let shop = fs::read_to_string(root.join("corpus/lml/shop/shop.lml"))?;
    let expected_json = fs::read_to_string(root.join("corpus/lml/shop/expected.json"))?
        .replace("\r\n", "\n");
    let expected_lml = fs::read_to_string(root.join("corpus/lml/shop/expected.lml"))?
        .replace("\r\n", "\n");
    let document = parse_lml(&shop)?;
    assert_eq!(to_json(&document)?, expected_json, "shop JSON transfer");
    checks += 1;
    assert_eq!(
        format_canonical(&document),
        expected_lml,
        "shop canonical LML"
    );
    checks += 1;
    let reloaded = from_json(&expected_json)?;
    assert_eq!(to_json(&reloaded)?, expected_json, "shop JSON reload");
    checks += 1;

    let interop: Value = serde_json::from_str(&fs::read_to_string(
        root.join("corpus/lml_conformance/ruby_portable_interop.json"),
    )?)?;
    let bundle = serde_json::to_string(&interop["bundle"])?;
    let declaration = PortableDeclaration::load_json(&bundle)?;
    assert_eq!(
        declaration.checksum(),
        "sha256:cca9fd7d46fb033b11b761bd930acf1186572d58bab3d3bdc91311c9cb13ea32",
        "interop bundle checksum"
    );
    checks += 1;
    let runtime = PortableRuntime::new(declaration, MaterializeOptions::default())?;
    for output in interop["outputs"].as_array().expect("outputs array") {
        let text = output.as_str().expect("output string");
        assert_eq!(
            runtime.round_trip_json("Interop::Rec@default", text)?,
            text,
            "portable interop round trip"
        );
        checks += 1;
    }

    println!(
        "{{\"runtime\":\"rust\",\"version\":\"{}\",\"checks\":{},\"status\":\"PASS\"}}",
        env!("CARGO_PKG_VERSION"),
        checks
    );
    Ok(())
}
