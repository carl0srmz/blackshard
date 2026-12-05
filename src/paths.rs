use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub fn data_root() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("blackshard")
}

pub fn state_dir() -> PathBuf {
    data_root().join("State")
}

pub const FILES_MOVED_TO_STATE: [&str; 4] = [
    "settings.json",
    "history.jsonl",
    "history.jsonl.1",
    "shards.json",
];

pub fn migrate_into_state(
    old_root: &Path,
    state: &Path,
    names: &[&str],
) -> io::Result<Vec<String>> {
    fs::create_dir_all(state)?;
    let mut moved = Vec::new();
    for name in names {
        let old = old_root.join(name);
        match fs::symlink_metadata(&old) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
        let new = state.join(name);
        if new.exists() {
            fs::remove_file(&old)?;
        } else {
            fs::rename(&old, &new)?;
            moved.push((*name).to_owned());
        }
    }
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readable_files_move_into_state_once() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let state = root.join("State");
        fs::write(root.join("settings.json"), b"old settings").unwrap();
        fs::write(root.join("history.jsonl"), b"old history").unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("history.jsonl"), b"current history").unwrap();

        let moved = migrate_into_state(root, &state, &FILES_MOVED_TO_STATE).unwrap();

        assert_eq!(moved, ["settings.json"]);
        assert_eq!(
            fs::read(state.join("settings.json")).unwrap(),
            b"old settings"
        );
        assert_eq!(
            fs::read(state.join("history.jsonl")).unwrap(),
            b"current history"
        );
        assert!(!root.join("settings.json").exists());
        assert!(!root.join("history.jsonl").exists());

        assert!(migrate_into_state(root, &state, &FILES_MOVED_TO_STATE)
            .unwrap()
            .is_empty());
    }
}
