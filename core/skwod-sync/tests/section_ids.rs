//! Engine-state and backup sections share one tag space (`accounts::write_section`): two
//! sections with the same tag would read each other's bytes. Every `const SECTION_…: u8` in the
//! crate's sources must have a tag of its own.

use std::collections::BTreeMap;
use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("source dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((path.display().to_string(), std::fs::read_to_string(&path).expect("source")));
        }
    }
}

#[test]
fn every_state_section_has_a_tag_of_its_own() {
    let mut files = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let mut tags: BTreeMap<u8, Vec<String>> = BTreeMap::new();
    for (file, text) in &files {
        for line in text.lines() {
            let line = line.trim();
            let Some(rest) = line.split("const SECTION_").nth(1) else { continue };
            let Some((name, value)) = rest.split_once(": u8 = ") else { continue };
            let value = value.trim_end_matches(';').trim();
            // Tags are written in hex; a decimal `SECTION_V1: u8 = 1` is a layout version.
            let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) else { continue };
            let tag = u8::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("{file}: SECTION_{name} = {value} is not a hex byte"));
            tags.entry(tag).or_default().push(format!("SECTION_{name} ({file})"));
        }
    }
    assert!(tags.len() >= 20, "the scan found the sections: {tags:?}");
    let shared: Vec<String> = tags.iter().filter(|(_, names)| names.len() > 1).map(|(tag, names)| format!("{tag:#04X}: {}", names.join(", "))).collect();
    assert!(shared.is_empty(), "section tags used twice:\n{}", shared.join("\n"));
}
