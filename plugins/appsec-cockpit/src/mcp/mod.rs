//! Native stdio JSON-RPC 2.0 MCP server exposing the 15 `appsec_*` tools, UI-only paging helper, and Antigravity MCP App UI.

mod budget;
mod cockpit;
pub mod handlers;
pub mod schema;
pub mod transport;
pub mod ui;

pub use handlers::call_tool;
pub use schema::{
    DEFAULT_COCKPIT_PORT, DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, UI_PAGE_TOOL_NAME,
    tools_list,
};
pub use transport::{serve, serve_stdio};
pub use ui::{UI_MIME_TYPE, UI_RESOURCE_URI, read_resource, resources_list};
