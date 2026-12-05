//! Engine locator, verified Release auto-provisioning, and external state isolation.

pub mod env;
pub mod locator;
pub mod sha256;
pub mod state;

pub use locator::{
    ChildProgressCallback, CommandOutput, EngineSource, INFRA_ENGINE_RELEASE_URL,
    INFRA_ENGINE_SHA256, RELEASE_MANIFEST, ReleaseSpec, ResolvedEngine, VERSION, cache_bin_dir,
    cache_bin_dir_with_env, cache_engine_path, cache_engine_path_with_env,
    check_engine_version_hint, current_release_spec, default_release_url, default_tool_timeout,
    default_tool_timeout_with_env, ensure_engine, ensure_engine_with_env,
    ensure_engine_with_env_and_control, is_executable_file, locate_engine_local,
    locate_engine_local_with_env, locate_engine_local_with_env_and_control, offline_mode,
    offline_mode_with_env, run_command_with_control, run_infra_appsec,
    run_infra_appsec_with_control, run_infra_appsec_with_progress, sibling_candidates_with_env,
    sidecar_sha256_path, supports_appsec, supports_appsec_with_control, target_release_spec,
    verify_sha256sum_subprocess,
};
pub use sha256::{Sha256, sha256_file_hex, sha256_hex, sha256_prefix16, verify_file_sha256};
pub use state::{
    canonical_or_missing, canonical_or_missing_with_env, create_private_log_file, home_dir,
    home_dir_with_env, inside_dir, inside_dir_with_env, is_pid_alive, is_plugin_dir,
    is_plugin_dir_with_env, normalize_lexical, peek_existing_state_dir,
    peek_existing_state_dir_with_env, resolve_portfolio_state_dir,
    resolve_portfolio_state_dir_with_env, resolve_state_dir, resolve_state_dir_with_env,
    resolve_threat_intel_state_dir, resolve_threat_intel_state_dir_with_env,
    validate_external_state_candidate, validate_external_state_candidate_with_env,
    validate_portfolio_state_dir, validate_portfolio_state_dir_with_env, validate_project_dir,
    validate_project_dir_with_env, write_private_file,
};
