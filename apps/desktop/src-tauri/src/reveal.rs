//! Open a received file, or show it in the file manager, with what the
//! system provides for that. Computers only.

use std::path::Path;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use std::process::{Command, Stdio};

/// Run `cmd` without waiting for it, reaping it when it ends.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn launch(mut cmd: Command) -> Result<(), String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not start {:?}: {e}", cmd.get_program()))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Open `path` with its default app.
pub fn open(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("open");
        cmd.arg(path);
        launch(cmd)
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("explorer.exe");
        cmd.arg(path);
        launch(cmd)
    }
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    {
        let mut cmd = Command::new("xdg-open");
        cmd.arg(path);
        launch(cmd)
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = path;
        Err("Open it from the Files app.".into())
    }
}

/// Show `path` selected in the file manager.
pub fn reveal(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("open");
        cmd.arg("-R").arg(path);
        launch(cmd)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Explorer wants the path quoted after the comma, not the whole argument.
        let mut cmd = Command::new("explorer.exe");
        cmd.raw_arg(format!("/select,\"{}\"", path.display()));
        launch(cmd)
    }
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    {
        // The freedesktop file-manager interface selects the file (Files,
        // Dolphin, Nemo, Thunar...). Without one, open the folder.
        let uri = url::Url::from_file_path(path)
            .map_err(|_| format!("{} is not an absolute path", path.display()))?;
        let items = format!("[{}]", gvariant_string(uri.as_str()));
        let dir = path.parent().unwrap_or(path).to_path_buf();
        std::thread::spawn(move || {
            let shown = Command::new("gdbus")
                .args([
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.FileManager1",
                ])
                .args(["--object-path", "/org/freedesktop/FileManager1"])
                .args([
                    "--method",
                    "org.freedesktop.FileManager1.ShowItems",
                    &items,
                    "\"\"",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !shown {
                let mut cmd = Command::new("xdg-open");
                cmd.arg(dir);
                if let Err(e) = launch(cmd) {
                    tracing::warn!("cannot show the file: {e}");
                }
            }
        });
        Ok(())
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        let _ = path;
        Err("Find it in the Files app.".into())
    }
}

/// `s` as a GVariant text-format string literal.
#[cfg_attr(
    not(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )),
    allow(dead_code)
)]
fn gvariant_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn gvariant_strings_escape_quotes_and_backslashes() {
        assert_eq!(
            super::gvariant_string(r#"file:///a "b"\c"#),
            r#""file:///a \"b\"\\c""#
        );
    }
}
