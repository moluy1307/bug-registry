"""Extract the desktop signing function into a small offline Rust crate."""
from pathlib import Path
import sys

source = Path(sys.argv[1]).read_text(encoding="utf-8")
start = source.index("fn sign_event_json(")
end = source.index("\n#[tauri::command]", start)
out = Path(sys.argv[2])
(out / "src").mkdir(parents=True, exist_ok=True)
(out / "Cargo.toml").write_text('[package]\nname = "desktop-signing-fixture"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nnostr = "=0.44.7"\n')
main = '''
use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag, Timestamp};
fn main() {
    let keys = Keys::parse("0000000000000000000000000000000000000000000000000000000000000003").unwrap();
    let tags = vec![vec!["u", "https://example.test/bug-registry/item"], vec!["method", "POST"], vec!["payload", "230d8358dc8e8890b4c58deeb62912ee2f20357ae92a5cc861b98e68fe31acb5"]]
        .into_iter().map(|tag| tag.into_iter().map(str::to_owned).collect()).collect();
    println!("{}", sign_event_json(&keys, 27235, String::new(), Some(1700000000), tags, false).unwrap());
}
'''
(out / "src" / "main.rs").write_text(main + "\n" + source[start:end] + "\n")
