//! Engine locator, verified Release auto-provisioning, and external state isolation.

pub mod env;
pub mod http;
pub mod locator;
pub mod sha256;
pub mod state;

pub use http::{CockpitHealth, probe_cockpit_health};

pub use locator::{
    ChildProgressCallback, CommandOutput, EngineSource, INFRA_ENGINE_RELEASE_URL,
    INFRA_ENGINE_SHA256, RELEASE_MANIFEST, ReleaseSpec, ResolvedEngine, VERSION, cache_bin_dir,
    cache_engine_path, check_engine_version_hint, current_release_spec, default_release_url,
    default_tool_timeout, ensure_engine, is_executable_file, locate_engine_local, offline_mode,
    resolve_cockpit_source, run_command_with_control, run_infra_appsec,
    run_infra_appsec_with_control, run_infra_appsec_with_progress, sidecar_sha256_path,
    supports_appsec, target_release_spec, verify_sha256sum_subprocess,
};
pub use sha256::{Sha256, sha256_file_hex, sha256_hex, sha256_prefix16, verify_file_sha256};
pub use state::{
    canonical_or_missing, create_private_log_file, home_dir, inside_dir, inside_dir_with_env,
    is_pid_alive, is_plugin_dir, normalize_lexical, peek_existing_state_dir,
    resolve_portfolio_state_dir, resolve_state_dir, resolve_threat_intel_state_dir,
    validate_project_dir, write_private_file,
};
