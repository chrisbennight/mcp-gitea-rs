use std::collections::HashSet;

use gitea_api::{ApiError, GiteaClient, OperationResponse};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    BootstrapResult, Compensation, apply_operation, invoke, operation_property_schema, push_step,
    repository_arguments, repository_body_arguments, validate_operation, validate_path,
};

/// Entries asked for per page of an inventory. Gitea may return fewer.
const PAGE_SIZE: usize = 100;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Arguments {
    #[serde(default)]
    labels: Vec<Map<String, Value>>,
    #[serde(default)]
    hooks: Vec<Map<String, Value>>,
    #[serde(default)]
    deploy_keys: Vec<Map<String, Value>>,
    #[serde(default)]
    actions_variables: Vec<Variable>,
    #[serde(default)]
    actions_secrets: Vec<Secret>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Variable {
    name: String,
    value: String,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Secret {
    name: String,
    data: String,
    description: Option<String>,
}

pub(super) fn schema_properties() -> Map<String, Value> {
    Map::from_iter([
        ("labels".to_string(), array_schema(label_schema())),
        ("hooks".to_string(), array_schema(hook_schema())),
        (
            "deploy_keys".to_string(),
            array_schema(operation_property_schema("repoCreateKey", "body")),
        ),
        (
            "actions_variables".to_string(),
            array_schema(json!({
                "type": "object",
                "properties": {
                    "name": target_name_schema(),
                    "value": {"type": "string", "maxLength": 65536},
                    "description": {"type": "string"}
                },
                "required": ["name", "value"],
                "additionalProperties": false
            })),
        ),
        (
            "actions_secrets".to_string(),
            array_schema(json!({
                "type": "object",
                "properties": {
                    "name": target_name_schema(),
                    "data": {"type": "string", "minLength": 1, "maxLength": 65536},
                    "description": {"type": "string"}
                },
                "required": ["name", "data"],
                "additionalProperties": false
            })),
        ),
    ])
}

fn array_schema(items: Value) -> Value {
    Value::Object(Map::from_iter([
        ("type".to_string(), json!("array")),
        ("items".to_string(), items),
    ]))
}

fn target_name_schema() -> Value {
    json!({"type": "string", "minLength": 1, "maxLength": 255})
}

fn label_schema() -> Value {
    operation_property_schema("issueCreateLabel", "body")
}

fn hook_schema() -> Value {
    let mut schema = operation_property_schema("repoCreateHook", "body");
    let config = schema
        .pointer_mut("/properties/config")
        .and_then(Value::as_object_mut)
        .expect("resolved hook config schema");
    config.insert(
        "properties".to_string(),
        json!({
            "content_type": {
                "type": "string",
                "minLength": 1
            },
            "url": {
                "type": "string",
                "minLength": 1
            }
        }),
    );
    config.insert("required".to_string(), json!(["content_type", "url"]));
    schema
}

pub(super) fn validate(arguments: &Arguments, owner: &str, repository: &str) -> Result<(), String> {
    validate_inventory_operation("issueListLabels", owner, repository)?;
    validate_inventory_operation("repoListHooks", owner, repository)?;
    validate_inventory_operation("repoListKeys", owner, repository)?;

    validate_unique(
        arguments
            .labels
            .iter()
            .filter_map(|body| text(body, "name")),
    )?;
    for body in &arguments.labels {
        required_text(body, "name")?;
        validate_operation(
            "issueCreateLabel",
            repository_body_arguments(owner, repository, body.clone()),
        )?;
        validate_operation(
            "issueEditLabel",
            repository_id_body_arguments(owner, repository, 1, body.clone()),
        )?;
    }

    validate_unique(
        arguments
            .hooks
            .iter()
            .map(hook_identity)
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    for body in &arguments.hooks {
        validate_operation(
            "repoCreateHook",
            repository_body_arguments(owner, repository, body.clone()),
        )?;
        validate_operation(
            "repoEditHook",
            repository_id_body_arguments(owner, repository, 1, hook_edit_body(body)),
        )?;
    }

    validate_unique(
        arguments
            .deploy_keys
            .iter()
            .filter_map(|body| text(body, "title")),
    )?;
    for body in &arguments.deploy_keys {
        required_text(body, "title")?;
        validate_operation(
            "repoCreateKey",
            repository_body_arguments(owner, repository, body.clone()),
        )?;
    }

    validate_unique(
        arguments
            .actions_variables
            .iter()
            .map(|item| item.name.as_str()),
    )?;
    for variable in &arguments.actions_variables {
        validate_path("variable", &variable.name)?;
        let path = named_arguments(owner, repository, "variablename", &variable.name);
        validate_operation("getRepoVariable", path.clone())?;
        validate_operation(
            "createRepoVariable",
            with_body(path.clone(), variable.create_body()),
        )?;
        validate_operation(
            "updateRepoVariable",
            with_body(path.clone(), variable.update_body()),
        )?;
        validate_operation("deleteRepoVariable", path)?;
    }

    validate_unique(
        arguments
            .actions_secrets
            .iter()
            .map(|item| item.name.as_str()),
    )?;
    for secret in &arguments.actions_secrets {
        validate_path("secret", &secret.name)?;
        let path = named_arguments(owner, repository, "secretname", &secret.name);
        validate_operation("updateRepoSecret", with_body(path.clone(), secret.body()))?;
        validate_operation("deleteRepoSecret", path)?;
    }
    Ok(())
}

fn validate_inventory_operation(
    operation_id: &str,
    owner: &str,
    repository: &str,
) -> Result<(), String> {
    validate_operation(operation_id, inventory_arguments(owner, repository))
}

pub(super) async fn apply(
    client: &GiteaClient,
    arguments: &Arguments,
    owner: &str,
    repository: &str,
    result: &mut BootstrapResult,
) -> bool {
    apply_labels(client, &arguments.labels, owner, repository, result).await
        && apply_hooks(client, &arguments.hooks, owner, repository, result).await
        && apply_deploy_keys(client, &arguments.deploy_keys, owner, repository, result).await
        && apply_variables(
            client,
            &arguments.actions_variables,
            owner,
            repository,
            result,
        )
        .await
        && apply_secrets(
            client,
            &arguments.actions_secrets,
            owner,
            repository,
            result,
        )
        .await
}

async fn apply_labels(
    client: &GiteaClient,
    declared: &[Map<String, Value>],
    owner: &str,
    repository: &str,
    result: &mut BootstrapResult,
) -> bool {
    if declared.is_empty() {
        return true;
    }
    let Some(existing) = load_inventory(
        client,
        result,
        "labels.inventory",
        "issueListLabels",
        owner,
        repository,
        |item| {
            declared
                .iter()
                .any(|body| body.get("name") == item.get("name"))
        },
    )
    .await
    else {
        return false;
    };
    for body in declared {
        let name = required_text(body, "name").expect("validated label");
        if let Some(item) = find_by_text(&existing, "name", name) {
            let Some(id) = item.get("id").and_then(Value::as_i64) else {
                result.failed_step(
                    format!("label.{name}"),
                    "issueListLabels",
                    Some(200),
                    format!("existing label has no id: {item}"),
                );
                return false;
            };
            if !apply_operation(
                client,
                result,
                format!("label.{name}"),
                "issueEditLabel",
                repository_id_body_arguments(owner, repository, id, body.clone()),
            )
            .await
            {
                return false;
            }
        } else if !create_resource(
            client,
            result,
            format!("label.{name}"),
            "issueCreateLabel",
            repository_body_arguments(owner, repository, body.clone()),
            "issueDeleteLabel",
            repository_arguments(owner, repository),
            "id",
        )
        .await
        {
            return false;
        }
    }
    true
}

async fn apply_hooks(
    client: &GiteaClient,
    declared: &[Map<String, Value>],
    owner: &str,
    repository: &str,
    result: &mut BootstrapResult,
) -> bool {
    if declared.is_empty() {
        return true;
    }
    let identities: Vec<_> = declared
        .iter()
        .map(|body| hook_identity(body).ok())
        .collect();
    let Some(existing) = load_inventory(
        client,
        result,
        "hooks.inventory",
        "repoListHooks",
        owner,
        repository,
        |item| identities.contains(&hook_identity_value(item)),
    )
    .await
    else {
        return false;
    };
    for body in declared {
        let identity = hook_identity(body).expect("validated hook");
        let found = existing
            .iter()
            .find(|item| hook_identity_value(item).as_deref() == Some(identity.as_str()));
        if let Some(item) = found {
            let Some(id) = item.get("id").and_then(Value::as_i64) else {
                result.failed_step(
                    format!("hook.{identity}"),
                    "repoListHooks",
                    Some(200),
                    format!("existing hook has no id: {item}"),
                );
                return false;
            };
            if !apply_operation(
                client,
                result,
                format!("hook.{identity}"),
                "repoEditHook",
                repository_id_body_arguments(owner, repository, id, hook_edit_body(body)),
            )
            .await
            {
                return false;
            }
        } else if !create_resource(
            client,
            result,
            format!("hook.{identity}"),
            "repoCreateHook",
            repository_body_arguments(owner, repository, body.clone()),
            "repoDeleteHook",
            repository_arguments(owner, repository),
            "id",
        )
        .await
        {
            return false;
        }
    }
    true
}

async fn apply_deploy_keys(
    client: &GiteaClient,
    declared: &[Map<String, Value>],
    owner: &str,
    repository: &str,
    result: &mut BootstrapResult,
) -> bool {
    if declared.is_empty() {
        return true;
    }
    let Some(existing) = load_inventory(
        client,
        result,
        "deploy_keys.inventory",
        "repoListKeys",
        owner,
        repository,
        |item| {
            declared
                .iter()
                .any(|body| body.get("title") == item.get("title"))
        },
    )
    .await
    else {
        return false;
    };
    for body in declared {
        let title = required_text(body, "title").expect("validated deploy key");
        if let Some(item) = find_by_text(&existing, "title", title) {
            if item.get("key") != body.get("key")
                || body
                    .get("read_only")
                    .is_some_and(|value| item.get("read_only") != Some(value))
            {
                result.failed_step(
                    format!("deploy_key.{title}"),
                    "repoListKeys",
                    Some(200),
                    format!("same-title deploy key differs; delete before retrying: {item}"),
                );
                return false;
            }
            push_step(
                result,
                format!("deploy_key.{title}"),
                "repoListKeys",
                "unchanged",
                Some(200),
                "matching deploy key exists",
            );
        } else if !create_resource(
            client,
            result,
            format!("deploy_key.{title}"),
            "repoCreateKey",
            repository_body_arguments(owner, repository, body.clone()),
            "repoDeleteKey",
            repository_arguments(owner, repository),
            "id",
        )
        .await
        {
            return false;
        }
    }
    true
}

async fn apply_variables(
    client: &GiteaClient,
    declared: &[Variable],
    owner: &str,
    repository: &str,
    result: &mut BootstrapResult,
) -> bool {
    for variable in declared {
        let path = named_arguments(owner, repository, "variablename", &variable.name);
        match invoke(client, "getRepoVariable", path.clone()).await {
            Ok(response) if response.success => {
                if !apply_operation(
                    client,
                    result,
                    format!("actions_variable.{}", variable.name),
                    "updateRepoVariable",
                    with_body(path, variable.update_body()),
                )
                .await
                {
                    return false;
                }
            }
            Ok(response) if response.status == 404 => {
                if !create_named_resource(
                    client,
                    result,
                    format!("actions_variable.{}", variable.name),
                    "createRepoVariable",
                    with_body(path.clone(), variable.create_body()),
                    "deleteRepoVariable",
                    path,
                )
                .await
                {
                    return false;
                }
            }
            Ok(response) => {
                result.failed_step(
                    format!("actions_variable.{}", variable.name),
                    "getRepoVariable",
                    Some(response.status),
                    super::refusal_detail(&response, "Gitea rejected variable lookup"),
                );
                return false;
            }
            Err(error) => {
                let (status, detail) = super::failure_detail(&error);
                result.failed_step(
                    format!("actions_variable.{}", variable.name),
                    "getRepoVariable",
                    status,
                    detail,
                );
                return false;
            }
        }
    }
    true
}

async fn apply_secrets(
    client: &GiteaClient,
    declared: &[Secret],
    owner: &str,
    repository: &str,
    result: &mut BootstrapResult,
) -> bool {
    if declared.is_empty() {
        return true;
    }
    for secret in declared {
        let path = named_arguments(owner, repository, "secretname", &secret.name);
        match invoke(
            client,
            "updateRepoSecret",
            with_body(path.clone(), secret.body()),
        )
        .await
        {
            Ok(response) if response.success => {
                push_step(
                    result,
                    format!("actions_secret.{}", secret.name),
                    "updateRepoSecret",
                    "applied",
                    Some(response.status),
                    "secret converged",
                );
                if response.status == 201 {
                    result.compensations.push(Compensation::operation(
                        "deleteRepoSecret",
                        path,
                        "delete secret created before failure",
                    ));
                }
            }
            Ok(response) => {
                result.failed_step(
                    format!("actions_secret.{}", secret.name),
                    "updateRepoSecret",
                    Some(response.status),
                    super::refusal_detail(&response, "Gitea rejected secret update"),
                );
                return false;
            }
            Err(error) => {
                let (status, detail) = super::failure_detail(&error);
                result.failed_step(
                    format!("actions_secret.{}", secret.name),
                    "updateRepoSecret",
                    status,
                    detail,
                );
                return false;
            }
        }
    }
    true
}

/// Read every page of a repository's list and keep only the `wanted` items, so
/// that a long list does not fill the memory.
async fn load_inventory(
    client: &GiteaClient,
    result: &mut BootstrapResult,
    step: &str,
    operation_id: &'static str,
    owner: &str,
    repository: &str,
    wanted: impl Fn(&Value) -> bool,
) -> Option<Vec<Value>> {
    let mut inventory = Vec::new();
    let mut earlier_pages = Vec::new();
    let mut page = 1;
    loop {
        match invoke(
            client,
            operation_id,
            inventory_arguments_page(owner, repository, page),
        )
        .await
        {
            Ok(response) if response.success => {
                let Some(items) = response.data.as_array() else {
                    result.failed_step(
                        step,
                        operation_id,
                        Some(response.status),
                        format!("inventory response is not an array: {}", response.data),
                    );
                    return None;
                };
                if items.is_empty() {
                    return Some(inventory);
                }
                let ids = items.iter().map(|item| item["id"].as_i64()).collect();
                if let Err(error) = super::record_page(&mut earlier_pages, ids) {
                    result.failed_step(
                        step,
                        operation_id,
                        Some(response.status),
                        error.to_string(),
                    );
                    return None;
                }
                inventory.extend(items.iter().filter(|item| wanted(item)).cloned());
                page += 1;
            }
            Ok(response) => {
                result.failed_step(
                    step,
                    operation_id,
                    Some(response.status),
                    super::refusal_detail(&response, "Gitea rejected inventory lookup"),
                );
                return None;
            }
            Err(error) => {
                let (status, detail) = super::failure_detail(&error);
                result.failed_step(step, operation_id, status, detail);
                return None;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn create_resource(
    client: &GiteaClient,
    result: &mut BootstrapResult,
    step: String,
    operation_id: &'static str,
    arguments: Map<String, Value>,
    delete_operation_id: &'static str,
    mut delete_arguments: Map<String, Value>,
    id_argument: &'static str,
) -> bool {
    match invoke(client, operation_id, arguments).await {
        Ok(response) if response.success => {
            let Some(id) = response.data.get("id").and_then(Value::as_i64) else {
                push_step(
                    result,
                    step.clone(),
                    operation_id,
                    "applied",
                    Some(response.status),
                    "resource created; response omitted its identifier",
                );
                result.failed_step(
                    step,
                    operation_id,
                    Some(response.status),
                    format!(
                        "automatic compensation unavailable because the response omitted its id: {}",
                        response.data
                    ),
                );
                return false;
            };
            push_step(
                result,
                step,
                operation_id,
                "applied",
                Some(response.status),
                "resource created",
            );
            delete_arguments.insert(id_argument.to_string(), json!(id));
            result.compensations.push(Compensation::operation(
                delete_operation_id,
                delete_arguments,
                "delete resource created before failure",
            ));
            true
        }
        response => record_mutation_failure(result, step, operation_id, response),
    }
}

#[allow(clippy::too_many_arguments)]
async fn create_named_resource(
    client: &GiteaClient,
    result: &mut BootstrapResult,
    step: String,
    operation_id: &'static str,
    arguments: Map<String, Value>,
    delete_operation_id: &'static str,
    delete_arguments: Map<String, Value>,
) -> bool {
    match invoke(client, operation_id, arguments).await {
        Ok(response) if response.success => {
            push_step(
                result,
                step,
                operation_id,
                "applied",
                Some(response.status),
                "resource created",
            );
            result.compensations.push(Compensation::operation(
                delete_operation_id,
                delete_arguments,
                "delete resource created before failure",
            ));
            true
        }
        response => record_mutation_failure(result, step, operation_id, response),
    }
}

fn record_mutation_failure(
    result: &mut BootstrapResult,
    step: String,
    operation_id: &'static str,
    response: Result<OperationResponse, ApiError>,
) -> bool {
    match response {
        Ok(response) => result.failed_step(
            step,
            operation_id,
            Some(response.status),
            super::refusal_detail(&response, "Gitea rejected resource creation"),
        ),
        Err(error) => {
            let (status, detail) = super::failure_detail(&error);
            result.failed_step(step, operation_id, status, detail);
        }
    }
    false
}

impl Variable {
    fn create_body(&self) -> Map<String, Value> {
        optional_description(
            Map::from_iter([("value".to_string(), json!(self.value))]),
            self.description.as_deref(),
        )
    }

    fn update_body(&self) -> Map<String, Value> {
        self.create_body()
    }
}

impl Secret {
    fn body(&self) -> Map<String, Value> {
        optional_description(
            Map::from_iter([("data".to_string(), json!(self.data))]),
            self.description.as_deref(),
        )
    }
}

fn optional_description(
    mut body: Map<String, Value>,
    description: Option<&str>,
) -> Map<String, Value> {
    if let Some(description) = description {
        body.insert("description".to_string(), json!(description));
    }
    body
}

fn inventory_arguments(owner: &str, repository: &str) -> Map<String, Value> {
    inventory_arguments_page(owner, repository, 1)
}

fn inventory_arguments_page(owner: &str, repository: &str, page: usize) -> Map<String, Value> {
    let mut arguments = repository_arguments(owner, repository);
    arguments.insert("page".to_string(), json!(page));
    arguments.insert("limit".to_string(), json!(PAGE_SIZE));
    arguments
}

fn named_arguments(owner: &str, repository: &str, name: &str, value: &str) -> Map<String, Value> {
    let mut arguments = repository_arguments(owner, repository);
    arguments.insert(name.to_string(), json!(value));
    arguments
}

fn repository_id_body_arguments(
    owner: &str,
    repository: &str,
    id: i64,
    body: Map<String, Value>,
) -> Map<String, Value> {
    let mut arguments = repository_arguments(owner, repository);
    arguments.insert("id".to_string(), json!(id));
    with_body(arguments, body)
}

fn hook_edit_body(body: &Map<String, Value>) -> Map<String, Value> {
    let mut body = body.clone();
    body.remove("type");
    body
}

fn with_body(mut arguments: Map<String, Value>, body: Map<String, Value>) -> Map<String, Value> {
    arguments.insert("body".to_string(), Value::Object(body));
    arguments
}

fn required_text<'a>(body: &'a Map<String, Value>, name: &str) -> Result<&'a str, String> {
    text(body, name).ok_or_else(|| format!("bootstrap extension target {name} is required"))
}

fn text<'a>(body: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    body.get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn hook_identity(body: &Map<String, Value>) -> Result<String, String> {
    let kind = required_text(body, "type")?;
    let config = body
        .get("config")
        .and_then(Value::as_object)
        .ok_or("hook config is required")?;
    let url = required_text(config, "url").map_err(|_| "hook config url is required")?;
    required_text(config, "content_type").map_err(|_| "hook config content_type is required")?;
    Ok(format!("{kind}:{url}"))
}

fn hook_identity_value(body: &Value) -> Option<String> {
    hook_identity(body.as_object()?).ok()
}

fn find_by_text<'a>(items: &'a [Value], name: &str, value: &str) -> Option<&'a Value> {
    items
        .iter()
        .find(|item| item.get(name).and_then(Value::as_str) == Some(value))
}

fn validate_unique<T>(targets: impl IntoIterator<Item = T>) -> Result<(), String>
where
    T: AsRef<str>,
{
    let mut seen = HashSet::new();
    match targets
        .into_iter()
        .find(|target| !seen.insert(target.as_ref().to_string()))
    {
        Some(target) => Err(format!(
            "bootstrap extension targets must be unique: {:?}",
            target.as_ref()
        )),
        None => Ok(()),
    }
}
