use serde_json::{Map, Value};
use std::collections::BTreeSet;

const SCHEMA_URI: &str = "https://ipp-spec.org/v0.3.0/schema.json";

#[derive(Debug, PartialEq, Eq)]
pub struct IppSummary {
    pub node_id: String,
    pub channels: usize,
    pub internal_edges: usize,
}

pub fn validate_ipp_document(source: &str) -> Result<IppSummary, String> {
    let document: Value =
        serde_json::from_str(source).map_err(|error| format!("IPP JSON is invalid: {error}"))?;
    let root = require_object(&document, "IPP document")?;

    if root.get("$schema").and_then(Value::as_str) != Some(SCHEMA_URI) {
        return Err(format!("$schema must be {SCHEMA_URI}"));
    }
    if root.get("ipp_version").and_then(Value::as_str) != Some("0.3.0") {
        return Err("ipp_version must be 0.3.0".to_string());
    }
    let node_id = nonempty_string(root.get("node_id"), "node_id")?.to_string();

    let channels = root
        .get("channels")
        .and_then(Value::as_array)
        .ok_or_else(|| "channels must be an array".to_string())?;
    if channels.is_empty() {
        return Err("channels must contain at least one channel".to_string());
    }

    let mut channel_ids = BTreeSet::new();
    for (index, channel) in channels.iter().enumerate() {
        let channel_path = format!("channels[{index}]");
        let channel = require_object(channel, &channel_path)?;
        let channel_id = nonempty_string(
            channel.get("channel_id"),
            &format!("{channel_path}.channel_id"),
        )?;
        if !channel_ids.insert(channel_id.to_string()) {
            return Err(format!("duplicate channel_id: {channel_id}"));
        }

        let object = require_object(
            channel
                .get("ipp_object")
                .ok_or_else(|| format!("{channel_path}.ipp_object is required"))?,
            &format!("{channel_path}.ipp_object"),
        )?;
        validate_port(
            object.get("input"),
            &format!("{channel_path}.ipp_object.input"),
        )?;
        validate_port(
            object.get("output"),
            &format!("{channel_path}.ipp_object.output"),
        )?;

        let process = require_object(
            object
                .get("process")
                .ok_or_else(|| format!("{channel_path}.ipp_object.process is required"))?,
            &format!("{channel_path}.ipp_object.process"),
        )?;
        nonempty_string(
            process.get("description"),
            &format!("{channel_path}.ipp_object.process.description"),
        )?;

        let executor = require_object(
            channel
                .get("ipp_executor")
                .ok_or_else(|| format!("{channel_path}.ipp_executor is required"))?,
            &format!("{channel_path}.ipp_executor"),
        )?;
        for field in [
            "integrity",
            "policy",
            "provenance",
            "error_handling",
            "edge_capabilities",
        ] {
            require_object(
                executor
                    .get(field)
                    .ok_or_else(|| format!("{channel_path}.ipp_executor.{field} is required"))?,
                &format!("{channel_path}.ipp_executor.{field}"),
            )?;
        }
        validate_capabilities(
            executor.get("edge_capabilities").expect("required above"),
            &format!("{channel_path}.ipp_executor.edge_capabilities"),
        )?;
    }

    let internal_edges = match root.get("internal_topology") {
        None => 0,
        Some(topology) => {
            let topology = require_object(topology, "internal_topology")?;
            let edges = topology
                .get("edges")
                .and_then(Value::as_array)
                .ok_or_else(|| "internal_topology.edges must be an array".to_string())?;
            let mut edge_ids = BTreeSet::new();
            for (index, edge) in edges.iter().enumerate() {
                validate_edge(edge, index, &channel_ids, &mut edge_ids)?;
            }
            edges.len()
        }
    };

    Ok(IppSummary {
        node_id,
        channels: channels.len(),
        internal_edges,
    })
}

fn validate_port(value: Option<&Value>, path: &str) -> Result<(), String> {
    let port = require_object(value.ok_or_else(|| format!("{path} is required"))?, path)?;
    nonempty_string(port.get("logical_type"), &format!("{path}.logical_type"))?;
    port.get("description")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}.description must be a string"))?;

    let core_flow = require_object(
        port.get("core_flow")
            .ok_or_else(|| format!("{path}.core_flow is required"))?,
        &format!("{path}.core_flow"),
    )?;
    for field in ["payload", "metadata", "control_status"] {
        require_object(
            core_flow
                .get(field)
                .ok_or_else(|| format!("{path}.core_flow.{field} is required"))?,
            &format!("{path}.core_flow.{field}"),
        )?;
    }

    let accommodation = require_object(
        port.get("accommodation")
            .ok_or_else(|| format!("{path}.accommodation is required"))?,
        &format!("{path}.accommodation"),
    )?;
    for field in ["routing", "policies_qos"] {
        require_object(
            accommodation
                .get(field)
                .ok_or_else(|| format!("{path}.accommodation.{field} is required"))?,
            &format!("{path}.accommodation.{field}"),
        )?;
    }

    let template = require_object(
        port.get("template")
            .ok_or_else(|| format!("{path}.template is required"))?,
        &format!("{path}.template"),
    )?;
    let schema = template
        .get("schema")
        .ok_or_else(|| format!("{path}.template.schema is required"))?;
    if !schema.is_object() && !schema.is_boolean() {
        return Err(format!(
            "{path}.template.schema must be an object or boolean"
        ));
    }
    Ok(())
}

fn validate_capabilities(value: &Value, path: &str) -> Result<(), String> {
    let capabilities = require_object(value, path)?;
    for field in ["upstream_compatible", "downstream_compatible"] {
        let entries = capabilities
            .get(field)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{path}.{field} must be an array"))?;
        for (index, entry) in entries.iter().enumerate() {
            let entry_path = format!("{path}.{field}[{index}]");
            let entry = require_object(entry, &entry_path)?;
            let range = require_object(
                entry
                    .get("edge_count_range")
                    .ok_or_else(|| format!("{entry_path}.edge_count_range is required"))?,
                &format!("{entry_path}.edge_count_range"),
            )?;
            if range.get("min").and_then(Value::as_u64) != Some(0) {
                return Err(format!(
                    "{entry_path}.edge_count_range.min must be zero in IPP v0.3.0"
                ));
            }
            range
                .get("max")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("{entry_path}.edge_count_range.max must be nonnegative"))?;
        }
    }
    Ok(())
}

fn validate_edge(
    value: &Value,
    index: usize,
    channel_ids: &BTreeSet<String>,
    edge_ids: &mut BTreeSet<String>,
) -> Result<(), String> {
    let path = format!("internal_topology.edges[{index}]");
    let edge = require_object(value, &path)?;
    let edge_id = nonempty_string(edge.get("edge_id"), &format!("{path}.edge_id"))?;
    if !edge_ids.insert(edge_id.to_string()) {
        return Err(format!("duplicate internal edge_id: {edge_id}"));
    }

    let from = endpoint(edge.get("from"), &format!("{path}.from"))?;
    let to = endpoint(edge.get("to"), &format!("{path}.to"))?;
    if from.1 != "output" || to.1 != "input" {
        return Err(format!("{path} must connect output to input"));
    }
    if from.0 == to.0 {
        return Err(format!("{path} must connect different channels"));
    }
    if !channel_ids.contains(from.0) || !channel_ids.contains(to.0) {
        return Err(format!("{path} references an undeclared channel"));
    }

    let mode = nonempty_string(edge.get("mode"), &format!("{path}.mode"))?;
    if !["blocking", "non_blocking", "callback", "request_scoped"].contains(&mode) {
        return Err(format!("{path}.mode is not supported"));
    }
    if let Some(timeout) = edge.get("timeout_ms") {
        if !timeout.is_null() && timeout.as_u64().unwrap_or(0) == 0 {
            return Err(format!("{path}.timeout_ms must be positive or null"));
        }
    }
    match (mode, edge.get("return_to")) {
        ("callback", Some(return_to)) => {
            let (return_channel, return_port) =
                endpoint(Some(return_to), &format!("{path}.return_to"))?;
            if return_channel != from.0 || return_port != "input" {
                return Err(format!(
                    "{path}.return_to must be the source channel's input endpoint"
                ));
            }
        }
        ("callback", None) => return Err(format!("{path}.return_to is required for callback")),
        (_, Some(_)) => return Err(format!("{path}.return_to is only valid for callback")),
        _ => {}
    }
    Ok(())
}

fn endpoint<'a>(value: Option<&'a Value>, path: &str) -> Result<(&'a str, &'a str), String> {
    let endpoint = require_object(value.ok_or_else(|| format!("{path} is required"))?, path)?;
    let channel = nonempty_string(endpoint.get("channel_id"), &format!("{path}.channel_id"))?;
    let port = nonempty_string(endpoint.get("port"), &format!("{path}.port"))?;
    Ok((channel, port))
}

fn nonempty_string<'a>(value: Option<&'a Value>, path: &str) -> Result<&'a str, String> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| format!("{path} must be a non-empty string"))
}

fn require_object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{path} must be an object"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_IPP;
    use serde_json::json;

    #[test]
    fn bundled_ipp_declaration_is_valid() {
        let summary = validate_ipp_document(DEFAULT_IPP).expect("bundled IPP should validate");
        assert_eq!(summary.node_id, "iws.cyber_security.local_defense");
        assert_eq!(summary.channels, 5);
        assert_eq!(summary.internal_edges, 0);
    }

    #[test]
    fn bundled_ipp_preserves_legacy_channels_and_declares_comprehensive_and_pe_reviews() {
        let document: Value = serde_json::from_str(DEFAULT_IPP).expect("bundled IPP should parse");
        let channel_ids: BTreeSet<_> = document["channels"]
            .as_array()
            .expect("channels should be an array")
            .iter()
            .filter_map(|channel| channel["channel_id"].as_str())
            .collect();
        assert_eq!(
            channel_ids,
            BTreeSet::from([
                "local_tree_audit",
                "baseline_compare",
                "host_snapshot_review",
                "comprehensive_local_snapshot_review",
                "local_pe_static_review",
            ])
        );

        let pe_channel = document["channels"]
            .as_array()
            .and_then(|channels| {
                channels
                    .iter()
                    .find(|channel| channel["channel_id"] == "local_pe_static_review")
            })
            .expect("PE review channel should be declared");
        assert_eq!(
            pe_channel["ipp_object"]["output"]["template"]["schema"]["properties"]["scope"]
                ["const"],
            "operator_selected_local_pe_file"
        );
        assert!(
            pe_channel["ipp_object"]["output"]["template"]["schema"]["properties"]
                .as_object()
                .is_some_and(|properties| properties.contains_key("suspicious_import_count"))
        );
    }

    #[test]
    fn rejects_nonzero_external_edge_minimum() {
        let mut document: Value =
            serde_json::from_str(DEFAULT_IPP).expect("bundled IPP should parse");
        document["channels"][0]["ipp_executor"]["edge_capabilities"]["upstream_compatible"] = json!([{
            "edge_count_range": { "min": 1, "max": 2 }
        }]);
        let error = validate_ipp_document(&document.to_string())
            .expect_err("positive edge minima must be rejected");
        assert!(error.contains("must be zero"));
    }
}
