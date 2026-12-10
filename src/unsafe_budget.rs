const BUDGET: &[(&str, usize)] = &[("aes.rs", 2), ("keccak.rs", 2)];

fn unsafe_sites(text: &str) -> usize {
    ["unsafe {", "unsafe fn", "unsafe impl", "allow(unsafe_code)"]
        .iter()
        .map(|pattern| text.matches(pattern).count())
        .sum()
}

#[test]
fn unsafe_code_stays_within_budget() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name == "unsafe_budget.rs" {
            continue;
        }
        let allowed = BUDGET
            .iter()
            .find(|(file, _)| *file == name)
            .map_or(0, |(_, count)| *count);
        let found = unsafe_sites(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(found, allowed, "unsafe sites in src/{name}");
        seen += 1;
    }
    assert!(seen > 10, "scanned {seen} files");
}
