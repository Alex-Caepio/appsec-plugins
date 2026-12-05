//! Process environment abstraction enabling deterministic unit tests.

use std::{env, ffi::OsString, path::PathBuf};

pub trait Env {
    fn var_os(&self, key: &str) -> Option<OsString>;
    fn current_dir(&self) -> Result<PathBuf, String>;
    fn current_exe(&self) -> Result<PathBuf, String>;

    fn temp_dir(&self) -> PathBuf {
        env::temp_dir()
    }

    fn non_empty(&self, key: &str) -> Option<String> {
        self.var_os(key)
            .and_then(|v| v.into_string().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Return a non-empty `OsString` value, preserving non-UTF-8 OS strings and exact
    /// path bytes while treating empty or whitespace-only UTF-8 strings as unset.
    fn non_empty_os(&self, key: &str) -> Option<OsString> {
        let val = self.var_os(key)?;
        if val.is_empty() {
            return None;
        }
        if let Some(s) = val.to_str() {
            if s.trim().is_empty() { None } else { Some(val) }
        } else {
            Some(val)
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemEnv;

impl Env for SystemEnv {
    fn var_os(&self, key: &str) -> Option<OsString> {
        env::var_os(key)
    }

    fn current_dir(&self) -> Result<PathBuf, String> {
        env::current_dir().map_err(|e| format!("Failed reading working directory: {e}"))
    }

    fn current_exe(&self) -> Result<PathBuf, String> {
        env::current_exe().map_err(|e| format!("Failed reading executable path: {e}"))
    }
}

#[cfg(test)]
pub mod mock {
    use super::Env;
    use std::{
        collections::BTreeMap,
        ffi::{OsStr, OsString},
        path::{Path, PathBuf},
        sync::Arc,
    };

    #[derive(Clone, Debug)]
    pub struct MockEnv {
        pub vars: BTreeMap<String, OsString>,
        pub cwd: PathBuf,
        pub exe: PathBuf,
        temp_dir_override: Option<PathBuf>,
        _temp_dir: Option<Arc<tempfile::TempDir>>,
    }

    impl MockEnv {
        pub fn new(cwd: &Path, exe: &Path) -> Self {
            Self {
                vars: BTreeMap::new(),
                cwd: cwd.to_path_buf(),
                exe: exe.to_path_buf(),
                temp_dir_override: None,
                _temp_dir: tempfile::TempDir::new().ok().map(Arc::new),
            }
        }

        pub fn set(&mut self, key: &str, val: impl AsRef<OsStr>) {
            self.vars
                .insert(key.to_string(), val.as_ref().to_os_string());
        }

        pub fn set_temp_dir(&mut self, dir: &Path) {
            self.temp_dir_override = Some(dir.to_path_buf());
        }
    }

    impl Env for MockEnv {
        fn var_os(&self, key: &str) -> Option<OsString> {
            self.vars.get(key).cloned()
        }

        fn current_dir(&self) -> Result<PathBuf, String> {
            Ok(self.cwd.clone())
        }

        fn current_exe(&self) -> Result<PathBuf, String> {
            Ok(self.exe.clone())
        }

        fn temp_dir(&self) -> PathBuf {
            self.temp_dir_override
                .clone()
                .or_else(|| self._temp_dir.as_ref().map(|t| t.path().to_path_buf()))
                .unwrap_or_else(std::env::temp_dir)
        }
    }

    #[test]
    fn non_empty_os_filters_whitespace_and_preserves_non_utf8() {
        let mut env = MockEnv::new(Path::new("/tmp"), Path::new("/tmp/bin"));
        env.set("EMPTY", "   ");
        env.set("VALID", " /tmp/a ");
        assert!(env.non_empty_os("EMPTY").is_none());
        assert_eq!(
            env.non_empty_os("VALID").as_deref(),
            Some(OsStr::new(" /tmp/a "))
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"/tmp/bad-\xff");
            env.set("RAW", raw);
            assert!(env.non_empty("RAW").is_none());
            assert_eq!(env.non_empty_os("RAW").as_deref(), Some(raw));
        }
        assert!(env.temp_dir().is_dir());
    }
}
