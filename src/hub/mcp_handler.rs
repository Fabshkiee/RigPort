use std::collections::HashSet;
use std::sync::Arc;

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
        let tools = specs
            .into_iter()
            .map(|s| {
                let mut tool = s.to_rmcp_tool();
                let sanitized = sanitize_schema_for_gemini(&tool.input_schema);
                tool.input_schema = Arc::new(sanitized);
                tool.output_schema = None;
                tool
            })
            .collect();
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
                if let Some(img) = val.get("__rigport_image")
                    && let (Some(data), Some(mime)) = (
                        img.get("data").and_then(|v| v.as_str()),
                        img.get("mime_type").and_then(|v| v.as_str()),
                    )
                {
                    return Ok(CallToolResponse::from(CallToolResult::success(vec![
                        ContentBlock::image(data, mime),
                    ])));
                }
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

const RUST_INT_FORMATS: &[&str] = &[
    "uint", "uint8", "uint16", "uint32", "uint64", "int32", "int64",
];

/// Normalizes a JSON Schema object for Gemini's OpenAPI/FunctionDeclaration validator:
/// - Removes `$schema`, `$defs`, `definitions`, `additionalProperties`, `examples`, `title`
/// - Recursively inlines `$ref` pointers
/// - Converts `const` to single-value `enum` (with inferred `type` if absent)
/// - Flattens nullable `type` arrays (`["string", "null"]` -> `"string"`)
/// - Flattens 2-element `anyOf` / `oneOf` with a `{"type": "null"}` branch
/// - Strips Rust-specific integer `format` values and `> 1_000_000` / auto `0` numeric bounds
/// - Strips null `default` values
/// - Ensures root schema always has `"type": "object"` and `"properties": {...}`
pub fn sanitize_schema_for_gemini(schema: &Map<String, Value>) -> Map<String, Value> {
    let mut defs = Map::new();
    if let Some(Value::Object(d)) = schema.get("$defs") {
        for (k, v) in d {
            defs.insert(k.clone(), v.clone());
        }
    }
    if let Some(Value::Object(d)) = schema.get("definitions") {
        for (k, v) in d {
            defs.insert(k.clone(), v.clone());
        }
    }

    let mut visited = HashSet::new();
    let mut root = match sanitize_value(&Value::Object(schema.clone()), &defs, &mut visited) {
        Value::Object(map) => map,
        _ => Map::new(),
    };

    root.entry("type".to_string())
        .or_insert_with(|| Value::String("object".to_string()));
    if !matches!(root.get("properties"), Some(Value::Object(_))) {
        root.insert("properties".to_string(), Value::Object(Map::new()));
    }
    root
}

fn is_null_branch(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.get("type").and_then(|t| t.as_str()) == Some("null"),
        _ => false,
    }
}

fn is_disallowed_numeric_bound(v: &Value) -> bool {
    if let Some(u) = v.as_u64() {
        return u == 0 || u >= 1_000_000;
    }
    if let Some(i) = v.as_i64() {
        return i == 0 || i.unsigned_abs() >= 1_000_000;
    }
    if let Some(f) = v.as_f64() {
        return !f.is_finite() || f == 0.0 || f.abs() >= 1_000_000.0;
    }
    true
}

fn infer_json_type(v: &Value) -> Option<&'static str> {
    match v {
        Value::String(_) => Some("string"),
        Value::Bool(_) => Some("boolean"),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                Some("integer")
            } else {
                Some("number")
            }
        }
        Value::Array(_) => Some("array"),
        Value::Object(_) => Some("object"),
        Value::Null => None,
    }
}

fn sanitize_value(val: &Value, defs: &Map<String, Value>, visited: &mut HashSet<String>) -> Value {
    match val {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| sanitize_value(item, defs, visited))
                .collect(),
        ),
        Value::Object(orig) => {
            // Inline `$ref` if present
            if let Some(Value::String(ref_str)) = orig.get("$ref") {
                let target_name = ref_str
                    .strip_prefix("#/$defs/")
                    .or_else(|| ref_str.strip_prefix("#/definitions/"));
                if let Some(name) = target_name
                    && visited.insert(name.to_string())
                    && let Some(def_val) = defs.get(name)
                {
                    let mut inlined = sanitize_value(def_val, defs, visited);
                    visited.remove(name);
                    if let Value::Object(ref mut inlined_map) = inlined {
                        // Preserve sibling annotations (like description) from the ref site
                        for (k, v) in orig {
                            if !matches!(
                                k.as_str(),
                                "$ref"
                                    | "$schema"
                                    | "$defs"
                                    | "definitions"
                                    | "additionalProperties"
                                    | "examples"
                                    | "title"
                            ) && !inlined_map.contains_key(k)
                            {
                                inlined_map.insert(k.clone(), sanitize_value(v, defs, visited));
                            }
                        }
                    }
                    return inlined;
                }
            }

            let mut out = Map::new();
            for (k, v) in orig {
                if matches!(
                    k.as_str(),
                    "$schema"
                        | "$defs"
                        | "definitions"
                        | "$ref"
                        | "additionalProperties"
                        | "examples"
                        | "title"
                ) {
                    continue;
                }

                // Strip null `default`
                if k == "default" && v.is_null() {
                    continue;
                }

                // Convert `const` to single-element `enum`
                if k == "const" {
                    out.insert("enum".to_string(), Value::Array(vec![v.clone()]));
                    if !orig.contains_key("type")
                        && !out.contains_key("type")
                        && let Some(inferred) = infer_json_type(v)
                    {
                        out.insert("type".to_string(), Value::String(inferred.to_string()));
                    }
                    continue;
                }

                // Strip auto-generated / >32-bit numeric bounds
                if matches!(
                    k.as_str(),
                    "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum"
                ) && is_disallowed_numeric_bound(v)
                {
                    continue;
                }

                // Strip Rust-specific integer format hints
                if k == "format"
                    && let Value::String(fmt_str) = v
                    && RUST_INT_FORMATS.contains(&fmt_str.as_str())
                {
                    continue;
                }

                // Convert nullable type arrays `["string", "null"]` -> `"string"`
                if k == "type"
                    && let Value::Array(types) = v
                {
                    if let Some(concrete) = types
                        .iter()
                        .filter_map(|t| t.as_str())
                        .find(|t| *t != "null")
                    {
                        out.insert(k.clone(), Value::String(concrete.to_string()));
                    }
                    continue;
                }

                // Flatten 2-element `anyOf` / `oneOf` where one branch is `{"type": "null"}`
                if (k == "anyOf" || k == "oneOf")
                    && let Value::Array(branches) = v
                    && branches.len() == 2
                {
                    let non_null = if is_null_branch(&branches[0]) {
                        Some(&branches[1])
                    } else if is_null_branch(&branches[1]) {
                        Some(&branches[0])
                    } else {
                        None
                    };
                    if let Some(branch) = non_null {
                        let flattened = sanitize_value(branch, defs, visited);
                        if let Value::Object(branch_map) = flattened {
                            for (bk, bv) in branch_map {
                                out.insert(bk, bv);
                            }
                            continue;
                        }
                    }
                }

                out.insert(k.clone(), sanitize_value(v, defs, visited));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::sandbox::SandboxPool;
    use crate::spokes::Spoke;
    use crate::spokes::dev_spoke::DevSpoke;
    use crate::spokes::fs_spoke::FsSpoke;
    use crate::spokes::sys_spoke::SysSpoke;
    use serde_json::json;

    fn assert_gemini_clean(v: &Value) {
        match v {
            Value::Object(map) => {
                for forbidden in [
                    "$schema",
                    "$ref",
                    "$defs",
                    "definitions",
                    "additionalProperties",
                    "const",
                    "anyOf",
                    "oneOf",
                    "examples",
                    "title",
                ] {
                    assert!(
                        !map.contains_key(forbidden),
                        "found forbidden key '{forbidden}' in {map:?}"
                    );
                }
                if let Some(t) = map.get("type") {
                    assert!(!t.is_array(), "found array-typed 'type' in {map:?}");
                }
                if let Some(Value::String(fmt)) = map.get("format") {
                    assert!(
                        !RUST_INT_FORMATS.contains(&fmt.as_str()),
                        "found Rust integer format '{fmt}' in {map:?}"
                    );
                }
                for child in map.values() {
                    assert_gemini_clean(child);
                }
            }
            Value::Array(arr) => {
                for child in arr {
                    assert_gemini_clean(child);
                }
            }
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    assert!(u <= i32::MAX as u64, "found numeric value > i32::MAX: {u}");
                }
                if let Some(i) = n.as_i64() {
                    assert!(
                        i <= i32::MAX as i64 && i >= i32::MIN as i64,
                        "found numeric value outside i32 range: {i}"
                    );
                }
            }
            _ => {}
        }
    }

    #[test]
    fn sanitizes_schemars_v1_constructs_for_gemini() {
        let raw = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "$defs": {
                "LineLimit": {
                    "type": ["integer", "null"],
                    "format": "uint64",
                    "minimum": 1
                }
            },
            "properties": {
                "path": {
                    "anyOf": [
                        { "type": "string" },
                        { "type": "null" }
                    ],
                    "description": "Optional path"
                },
                "limit": {
                    "$ref": "#/$defs/LineLimit",
                    "description": "Max lines"
                }
            }
        });
        let map = raw.as_object().unwrap();
        let cleaned = sanitize_schema_for_gemini(map);
        let cleaned_val = Value::Object(cleaned.clone());
        assert_gemini_clean(&cleaned_val);
        assert_eq!(cleaned["properties"]["path"]["type"], "string");
        assert_eq!(
            cleaned["properties"]["path"]["description"],
            "Optional path"
        );
        assert_eq!(cleaned["properties"]["limit"]["type"], "integer");
        assert_eq!(cleaned["properties"]["limit"]["description"], "Max lines");
    }

    #[test]
    fn all_builtin_spoke_tools_pass_gemini_schema_validation() {
        let sandbox = SandboxPool::new(None);
        let spokes: Vec<Box<dyn Spoke>> = vec![
            Box::new(FsSpoke::new(sandbox.clone())),
            Box::new(DevSpoke::new(sandbox)),
            Box::new(SysSpoke::new()),
        ];

        for spoke in spokes {
            for spec in spoke.list_tools() {
                let mut tool = spec.to_rmcp_tool();
                let sanitized = sanitize_schema_for_gemini(&tool.input_schema);
                tool.input_schema = Arc::new(sanitized);
                tool.output_schema = None;

                assert!(tool.output_schema.is_none());
                assert_gemini_clean(&Value::Object((*tool.input_schema).clone()));
            }
        }
    }
}
