//! Native stdio JSON-RPC 2.0 MCP server exposing the 14 model-visible `appsec_*` tools, 4 app-only UI helpers, and Antigravity MCP App UI.

mod budget;
mod cockpit;
pub mod handlers;
pub mod schema;
pub mod transport;
pub mod ui;

pub use handlers::call_tool;
pub use schema::{
    DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, UI_HISTORY_TOOL_NAME, UI_PAGE_TOOL_NAME,
    UI_STATE_GET_TOOL_NAME, UI_STATE_SET_TOOL_NAME, tools_list,
};
pub use transport::{serve, serve_stdio};
pub use ui::{UI_MIME_TYPE, UI_RESOURCE_URI, read_resource, resources_list};

use crate::engine::{self, env::Env};
use std::path::{Path, PathBuf};

pub(crate) fn validate_cli_out_path_with_env(
    raw_out: &str,
    projects: &[PathBuf],
    state_dirs: &[String],
    env: &dyn Env,
) -> Result<PathBuf, String> {
    let first_proj = projects.first().map(PathBuf::as_path);
    let canon = handlers::validate_external_out_path_with_env(raw_out, first_proj, env)?;
    let trimmed = raw_out.trim();
    if !Path::new(trimmed).is_absolute()
        && let Ok(cwd) = env.current_dir()
    {
        let cwd_cand = cwd.join(trimmed);
        let cwd_str = cwd_cand
            .to_str()
            .ok_or_else(|| "Invalid non-UTF-8 `out` path.".to_string())?;
        let cwd_canon = handlers::validate_external_out_path_with_env(cwd_str, first_proj, env)?;
        for proj in projects {
            if engine::state::inside_dir_with_env(&cwd_canon, proj, env) {
                return Err(format!(
                    "Refusing `out` path `{}` inside target repository `{}`; write exports outside the repository.",
                    cwd_canon.display(),
                    proj.display()
                ));
            }
        }
    }
    for proj in projects {
        if engine::state::inside_dir_with_env(&canon, proj, env) {
            return Err(format!(
                "Refusing `out` path `{}` inside target repository `{}`; write exports outside the repository.",
                canon.display(),
                proj.display()
            ));
        }
    }
    for sd in state_dirs {
        let sd_path = Path::new(sd);
        let abs_sd = if sd_path.is_absolute() {
            sd_path.to_path_buf()
        } else {
            env.current_dir()?.join(sd_path)
        };
        let canon_sd = engine::state::canonical_or_missing_with_env(&abs_sd, env)?;
        if engine::state::inside_dir_with_env(&canon, &canon_sd, env) {
            let artifacts_dir = canon_sd.join("artifacts");
            let in_artifacts = engine::state::inside_dir_with_env(&canon, &artifacts_dir, env)
                && canon != artifacts_dir;
            if !in_artifacts {
                return Err(format!(
                    "Refusing `out` path `{}` inside Cockpit state directory `{}`.",
                    canon.display(),
                    canon_sd.display()
                ));
            }
        }
    }
    Ok(canon)
}

pub(crate) fn validate_cli_out_path(
    raw_out: &str,
    projects: &[PathBuf],
    state_dirs: &[String],
) -> Result<PathBuf, String> {
    validate_cli_out_path_with_env(raw_out, projects, state_dirs, &engine::env::SystemEnv)
}
