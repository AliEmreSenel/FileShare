//! Which web app to put into the server: static/app, or none if
//! apps/desktop/scripts/build-web.sh hasn't made it.

use std::{env, fs, path::PathBuf};

fn main() {
    let made = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("static/app");
    println!("cargo:rerun-if-changed={}", made.display());
    let app = if made.is_dir() {
        made
    } else {
        let none = PathBuf::from(env::var("OUT_DIR").unwrap()).join("no-app");
        fs::create_dir_all(&none).unwrap();
        none
    };
    println!("cargo:rustc-env=WEB_APP={}", app.display());
}
