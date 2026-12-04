//! Regenerate the checked-in JSON Schemas for `txmanifest.json`: the core's, the full
//! one, and one per extension.
//!
//! ```sh
//! cargo run -p txmanifest-core --example gen_schema
//! ```
//!
//! `tests/schema.rs` fails when a checked-in file differs from what this produces,
//! so run this after any change to the model types in `manifest.rs`.

use std::path::Path;

use txmanifest_core::schema::all_schema_files;

fn main() -> anyhow::Result<()> {
    // Examples run with the crate root as CWD; the schemas live under the workspace root.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for (path, rendered) in all_schema_files() {
        let out = root.join(&path);
        if let Some(dir) = out.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let unchanged = std::fs::read_to_string(&out).is_ok_and(|existing| existing == rendered);
        std::fs::write(&out, &rendered)?;
        println!(
            "{} {path} ({} bytes)",
            if unchanged { "unchanged:" } else { "wrote:" },
            rendered.len()
        );
    }
    Ok(())
}
