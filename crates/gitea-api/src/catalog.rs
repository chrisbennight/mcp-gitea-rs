use std::{
    collections::HashMap,
    sync::{LazyLock, OnceLock},
};

use serde::Deserialize;
use serde_json::{Map, Value};

const CATALOG_JSON: &str = include_str!("../../../generated/gitea-operations.json");

#[derive(Debug, Deserialize)]
pub struct OperationCatalog {
    pub schema_version: u32,
    pub gitea_version: String,
    pub source_sha256: String,
    pub operation_count: usize,
    pub exposed_operation_count: usize,
    pub operations: Vec<OperationSpec>,
    pub compatibility_ledger: Vec<CompatibilityEntry>,
}

#[derive(Debug, Deserialize)]
pub struct CompatibilityEntry {
    pub operation_id: String,
    pub tool_name: String,
    pub state: String,
    pub replacement: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OperationSpec {
    pub tool_name: String,
    pub operation_id: String,
    pub tag: String,
    pub tags: Vec<String>,
    pub summary: String,
    pub agent_guidance: Option<String>,
    pub method: String,
    pub path: String,
    pub consumes: Vec<String>,
    pub produces: Vec<String>,
    pub parameters: Vec<ParameterSpec>,
    pub response_headers: Vec<String>,
    pub input_schema: Map<String, Value>,
    pub risk: OperationRisk,
    pub administrative: bool,
    pub open_world: OpenWorld,
    pub secret_result: bool,
    pub auth_lane: AuthLane,
    pub exposed: bool,
    /// The specification's own deprecation flag. Deprecated operations stay
    /// dispatchable but are not published as tools or served by discovery.
    pub deprecated: Deprecation,
    /// Whether a named person must approve calls of this operation before
    /// they are sent. Absent for the operations that never need approval.
    #[serde(default)]
    pub human_approval: Option<HumanApproval>,
}

/// When an operation needs a person's approval, from the reviewed lists in
/// the generator.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HumanApproval {
    /// Every call.
    Always,
    /// Only calls whose arguments ask for something dangerous; the server's
    /// code decides which.
    Conditional,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Deprecation(bool);

impl Deprecation {
    #[must_use]
    pub const fn is_deprecated(self) -> bool {
        self.0
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct OpenWorld(bool);

impl OpenWorld {
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.0
    }
}

#[derive(Debug, Deserialize)]
pub struct ParameterSpec {
    pub name: String,
    pub location: ParameterLocation,
    pub required: bool,
    #[serde(rename = "type")]
    pub value_type: Option<String>,
    pub format: Option<String>,
    pub collection_format: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationRisk {
    Read,
    Mutation,
    Update,
    Destructive,
}

impl OperationRisk {
    /// The name the class is published under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Mutation => "mutation",
            Self::Update => "update",
            Self::Destructive => "destructive",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ParameterLocation {
    Path,
    Query,
    Header,
    Body,
    FormData,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthLane {
    ServicePat,
    Basic,
}

#[must_use]
/// Return the checked-in Gitea operation catalog.
///
/// # Panics
///
/// Panics when the generated catalog is not valid JSON matching the catalog
/// model. Generator checks and catalog tests prevent an invalid artifact from
/// reaching a release build.
pub fn operation_catalog() -> &'static OperationCatalog {
    static CATALOG: OnceLock<OperationCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(CATALOG_JSON)
            .expect("checked-in generated Gitea operation catalog must be valid")
    })
}

#[must_use]
pub fn exposed_operation(tool_name: &str) -> Option<&'static OperationSpec> {
    static BY_NAME: LazyLock<HashMap<&str, &OperationSpec>> = LazyLock::new(|| {
        operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed)
            .map(|operation| (operation.tool_name.as_str(), operation))
            .collect()
    });
    BY_NAME.get(tool_name).copied()
}

#[must_use]
pub fn exposed_operation_by_id(operation_id: &str) -> Option<&'static OperationSpec> {
    static BY_ID: LazyLock<HashMap<&str, &OperationSpec>> = LazyLock::new(|| {
        operation_catalog()
            .operations
            .iter()
            .filter(|operation| operation.exposed)
            .map(|operation| (operation.operation_id.as_str(), operation))
            .collect()
    });
    BY_ID.get(operation_id).copied()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn catalog_is_complete_and_names_are_unique() {
        let catalog = operation_catalog();
        assert_eq!(catalog.schema_version, 2);
        assert_eq!(catalog.gitea_version, "28.5.0");
        assert_eq!(catalog.operation_count, 537);
        assert_eq!(catalog.operations.len(), catalog.operation_count);
        assert_eq!(
            catalog
                .operations
                .iter()
                .filter(|operation| operation.exposed)
                .count(),
            catalog.exposed_operation_count
        );
        let names: HashSet<_> = catalog
            .operations
            .iter()
            .map(|operation| &operation.tool_name)
            .collect();
        assert_eq!(names.len(), catalog.operation_count);
    }

    #[test]
    fn indexed_lookups_preserve_every_catalog_identity_and_exposure() {
        for operation in &operation_catalog().operations {
            for found in [
                exposed_operation(&operation.tool_name),
                exposed_operation_by_id(&operation.operation_id),
            ] {
                assert_eq!(found.is_some(), operation.exposed);
                if let Some(found) = found {
                    assert!(std::ptr::eq(found, operation));
                }
            }
        }
    }

    #[test]
    fn basic_auth_operations_are_explicitly_covered() {
        let catalog = operation_catalog();
        let covered: HashSet<_> = catalog
            .compatibility_ledger
            .iter()
            .filter(|entry| entry.state == "covered_basic_auth" && entry.replacement.is_some())
            .map(|entry| entry.operation_id.as_str())
            .collect();
        assert_eq!(
            covered,
            HashSet::from(["userCreateToken", "userDeleteAccessToken", "userGetTokens"])
        );
    }

    #[test]
    fn stable_operation_id_lookup_is_independent_of_curated_tool_names() {
        let operation = exposed_operation_by_id("repoCreateKey").expect("operation");
        assert_eq!(operation.tool_name, "repository.create_deploy_key");
    }
}
