//! Optional Explorer integration. Only a separate, affirmative click inside
//! Options may reach apply(). No registry changes on startup, Cancel, restore,
//! smoke, developer captures, or tests. Only HKCU's entries are addressed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    pub available: bool,
    pub menu: bool,
    pub path: bool,
}

#[cfg(any(test, windows))]
fn contains(path: &str, folder: &str) -> bool {
    path.split(';').any(|p| {
        p.trim()
            .trim_matches('"')
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(folder.trim_end_matches('\\'))
    })
}
#[cfg(any(test, windows))]
fn amend(path: &str, folder: &str, enabled: bool) -> Result<String, String> {
    if folder.is_empty()
        || folder.contains([';', '"', '%', '\n', '\r'])
        || !folder.is_ascii()
        || !path.is_ascii()
        || path.contains(['\n', '\r'])
    {
        return Err("The user PATH cannot be edited without risking a change to its encoding. Edit it manually in Windows.".into());
    }
    let mut result = path.to_owned();
    if enabled && !contains(path, folder) {
        if !result.is_empty() && !result.ends_with(';') {
            result.push(';');
        }
        result.push_str(folder);
    } else if !enabled && contains(path, folder) {
        // Keep all other entries, order and %variable% references intact.
        result = path
            .split(';')
            .filter(|p| !contains(p, folder))
            .collect::<Vec<_>>()
            .join(";");
    }
    if result.len() > 30000 {
        return Err("The resulting user PATH is too long.".into());
    }
    Ok(result)
}
#[cfg(all(windows, not(test)))]
mod windows {
    use super::*;
    use std::{os::windows::process::CommandExt, path::PathBuf, process::Command};
    const KEY: &str = r"HKCU\Software\Classes\*\shell\BinaryFacet";
    const COMMAND_KEY: &str = r"HKCU\Software\Classes\*\shell\BinaryFacet\command";
    const ENV: &str = r"HKCU\Environment";
    fn reg(args: &[&str]) -> Result<Option<Vec<u8>>, String> {
        let dir =
            PathBuf::from(std::env::var_os("SystemRoot").ok_or("Windows folder is unavailable.")?);
        if !dir.is_absolute() || dir.to_string_lossy().starts_with("\\\\") {
            return Err("Unsupported Windows folder.".into());
        }
        let output = Command::new(dir.join("System32").join("reg.exe"))
            .args(args)
            .creation_flags(0x08000000)
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            Ok(Some(output.stdout))
        } else if args.first() == Some(&"query") {
            Ok(None)
        } else {
            Err("Windows did not accept the requested current-user change.".into())
        }
    }
    fn value(args: &[&str]) -> Result<Option<(String, String)>, String> {
        let Some(bytes) = reg(args)? else {
            return Ok(None);
        };
        let raw = std::str::from_utf8(&bytes)
            .map_err(|_| "Windows returned a registry value that cannot be read losslessly.")?;
        for key in ["REG_EXPAND_SZ", "REG_SZ"] {
            if let Some((_, tail)) = raw.split_once(key) {
                let value = tail.trim_start_matches(' ').trim_end_matches(['\r', '\n']);
                if value.contains(['\r', '\n']) {
                    return Err("Unexpected registry response.".into());
                }
                return Ok(Some((key.into(), value.into())));
            }
        }
        Err("Unsupported Windows registry value.".into())
    }
    fn paths() -> Result<(String, String), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let folder = exe
            .parent()
            .and_then(|p| p.to_str())
            .ok_or("Missing application folder.")?;
        let path = exe.to_str().ok_or("Unusable application filename.")?;
        if !exe.is_absolute() || path.starts_with("\\\\") || path.contains(['"', '\r', '\n', '%']) {
            return Err("Only a local native installation can be registered.".into());
        }
        Ok((path.to_owned(), folder.to_owned()))
    }
    fn command(exe: &str) -> String {
        format!("\"{exe}\" \"%1\"")
    }
    fn snapshot() -> Result<Settings, String> {
        let (exe, folder) = paths()?;
        let menu = value(&["query", COMMAND_KEY, "/ve"])?;
        let env = value(&["query", ENV, "/v", "Path"])?;
        Ok(Settings {
            available: true,
            menu: menu.is_some_and(|(_, v)| v.eq_ignore_ascii_case(&command(&exe))),
            path: env.is_some_and(|(_, v)| contains(&v, &folder)),
        })
    }
    pub(super) fn read() -> Settings {
        snapshot().unwrap_or_default()
    }
    fn menu_change(enabled: bool, exe: &str) -> Result<(), String> {
        let cmd = command(exe);
        let icon = format!("\"{exe}\"");
        if enabled {
            if reg(&["query", COMMAND_KEY, "/ve"])?.is_some()
                || reg(&["query", KEY, "/v", "Icon"])?.is_some()
            {
                return Err(
                    "An Explorer entry named BinaryFacet already exists. It was not replaced."
                        .into(),
                );
            }
            reg(&["add", COMMAND_KEY, "/ve", "/t", "REG_SZ", "/d", &cmd, "/f"])?;
            reg(&["add", KEY, "/v", "Icon", "/t", "REG_SZ", "/d", &icon, "/f"])?;
        } else {
            // Remove only this app's two exact values, never an unrelated
            // shell key, third-party registration or another installation.
            let (_, registered) = value(&["query", COMMAND_KEY, "/ve"])?
                .ok_or("The menu entry is no longer present.")?;
            if !registered.eq_ignore_ascii_case(&cmd) {
                return Err("The Explorer association has changed. Nothing was removed.".into());
            }
            let current_icon = value(&["query", KEY, "/v", "Icon"])?;
            if current_icon.is_some_and(|(_, i)| i.eq_ignore_ascii_case(&icon)) {
                reg(&["delete", KEY, "/v", "Icon", "/f"])?;
            }
            reg(&["delete", COMMAND_KEY, "/ve", "/f"])?;
        }
        Ok(())
    }
    pub(super) fn apply(previous: Settings, desired: Settings) -> Result<(), String> {
        if !previous.available || !desired.available || snapshot()? != previous {
            return Err("Windows integration has changed. Reopen Options.".into());
        }
        let (exe, folder) = paths()?;
        if previous.path != desired.path {
            let (kind, old) = value(&["query", ENV, "/v", "Path"])?
                .ok_or("No existing user PATH was found. Set the directory manually in Windows.")?;
            let next = amend(&old, &folder, desired.path)?;
            if value(&["query", ENV, "/v", "Path"])?.as_ref() != Some(&(kind.clone(), old.clone()))
            {
                return Err("The user PATH changed. Nothing was written.".into());
            }
            reg(&["add", ENV, "/v", "Path", "/t", &kind, "/d", &next, "/f"])?;
        }
        if previous.menu != desired.menu {
            menu_change(desired.menu, &exe)?;
        }
        if snapshot()? != desired {
            return Err(
                "Windows did not confirm the requested settings. Reopen Options to check them."
                    .into(),
            );
        }
        Ok(())
    }
}
pub(crate) fn read() -> Settings {
    #[cfg(all(windows, not(test)))]
    if std::env::var_os("BINARYFACET_GUI_CAPTURE").is_none() {
        return windows::read();
    }
    Settings {
        available: cfg!(windows),
        ..Default::default()
    }
}
pub(crate) fn apply(previous: Settings, desired: Settings) -> Result<(), String> {
    if previous == desired {
        return Ok(());
    }
    #[cfg(all(windows, not(test)))]
    if std::env::var_os("BINARYFACET_GUI_CAPTURE").is_none() {
        return windows::apply(previous, desired);
    }
    Err("Windows integration is not available in a test or capture session.".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pure_user_path_transform_preserves_unrelated_values() {
        let old = r"%LocalAppData%\bin;C:\Program Files\Other";
        let new = amend(old, r"C:\BinaryFacet", true).unwrap();
        assert_eq!(
            new,
            r"%LocalAppData%\bin;C:\Program Files\Other;C:\BinaryFacet"
        );
        assert_eq!(amend(&new, r"c:\binaryfacet", true).unwrap(), new);
        assert_eq!(amend(&new, r"C:\BinaryFacet", false).unwrap(), old);
        assert!(amend(old, r"C:\bad;second", true).is_err());
        assert!(
            apply(
                Settings::default(),
                Settings {
                    menu: true,
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
}
