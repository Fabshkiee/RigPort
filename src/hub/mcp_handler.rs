use axum::http::request::Parts;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Map, Value};

use crate::db::repo::PermissionProfile;
use crate::spokes::ExecutionContext;
use crate::state::AppState;

/// Authenticated OAuth 2.1 principal injected into `/mcp` HTTP request extensions.
#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    pub client_id: String,
    pub token_id: String,
    pub profile: PermissionProfile,
}

/// `rmcp::ServerHandler` bridging Streamable HTTP MCP requests to RigPort's `SpokeManager`.
#[derive(Clone)]
pub struct RigPortMcpServer {
    state: AppState,
}

impl RigPortMcpServer {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    fn extract_principal(ctx: &RequestContext<RoleServer>) -> Result<AuthPrincipal, McpError> {
        let parts = ctx
            .extensions
            .get::<Parts>()
            .ok_or_else(|| McpError::internal_error("missing HTTP request parts", None))?;
        parts
            .extensions
            .get::<AuthPrincipal>()
            .cloned()
            .ok_or_else(|| McpError::invalid_request("unauthenticated MCP request", None))
    }
}

impl ServerHandler for RigPortMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_tool_list_changed()
                .build(),
        )
        .with_server_info(Implementation::new("rigport", env!("CARGO_PKG_VERSION")))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let principal = Self::extract_principal(&context)?;
        let specs = self
            .state
            .spokes
            .list_tools_for_profile(&principal.profile)
            .await;
        let tools = specs.into_iter().map(|s| s.to_rmcp_tool()).collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if self.state.is_kill_switch_active() {
            return Err(McpError::invalid_request(
                "RigPort Global Kill Switch is active",
                None,
            ));
        }

        let principal = Self::extract_principal(&context)?;
        let exec_ctx = ExecutionContext {
            client_id: principal.client_id,
            profile: principal.profile,
        };
        let args: Map<String, Value> = request.arguments.unwrap_or_default();

        match self
            .state
            .spokes
            .dispatch_tool(&request.name, args, &exec_ctx)
            .await
        {
            Ok(val) => {
                let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                Ok(CallToolResponse::from(CallToolResult::success(vec![
                    ContentBlock::text(pretty),
                ])))
            }
            Err(err) => Ok(CallToolResponse::from(CallToolResult::error(vec![
                ContentBlock::text(err.to_string()),
            ]))),
        }
    }
}
