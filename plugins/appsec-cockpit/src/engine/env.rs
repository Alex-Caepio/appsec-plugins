//! Process environment abstraction enabling deterministic unit tests.

use std::{
    env,
    ffi::OsString,
    path::PathBuf,
};

pub trait Env {
    fn var_os(&self, key: &str) -> Option<OsString>;
    fn current_dir(&self) -> Result<PathBuf, String>;
    fn current_exe(&self) -> Result<PathBuf, String>;

    fn non_empty(&self, key: &str) -> Option<String> {
        self.var_os(key)
            .and_then(|v| v.into_string().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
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
    };

    #[derive(Clone, Debug)]
    pub struct MockEnv {
        pub vars: BTreeMap<String, OsString>,
        pub cwd: PathBuf,
        pub exe: PathBuf,
    }

    impl MockEnv {
        pub fn new(cwd: &Path, exe: &Path) -> Self {
            Self {
                vars: BTreeMap::new(),
                cwd: cwd.to_path_buf(),
                exe: exe.to_path_buf(),
            }
        }

        pub fn set(&mut self, key: &str, val: impl AsRef<OsStr>) {
            self.vars
                .insert(key.to_string(), val.as_ref().to_os_string());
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
    }
}
