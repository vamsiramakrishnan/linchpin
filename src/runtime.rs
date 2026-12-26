//! Contract registry (OpenAPI, AsyncAPI, Protobuf FileDescriptorSet) and OTLP JSON trace ingestion.
//! Every edge points from dependent to dependency. A trace never creates a symbol.

use crate::model::{
    part, service_id, sha256_hex, Batch, ConfinedDir, Edge, Gap, LinchpinError, Result,
};
use prost::Message;
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

const MAX_YAML_BYTES: usize = 2 * 1024 * 1024;
const MAX_YAML_NODES: usize = 100_000;

use serde_yaml_ng::Value as YVal;
type YRes<E> = std::result::Result<YVal, E>;

struct StrictYamlSeed<'a>(&'a Cell<usize>);

impl<'de> DeserializeSeed<'de> for StrictYamlSeed<'_> {
    type Value = YVal;
    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> YRes<D::Error> {
        let count = self.0.get() + 1;
        if count > MAX_YAML_NODES {
            return Err(serde::de::Error::custom("YAML expansion exceeds node cap"));
        }
        self.0.set(count);
        struct V<'a>(&'a Cell<usize>);
        impl<'de> Visitor<'de> for V<'_> {
            type Value = YVal;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML value")
            }
            fn visit_bool<E>(self, v: bool) -> YRes<E> {
                Ok(YVal::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> YRes<E> {
                Ok(YVal::Number(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> YRes<E> {
                Ok(YVal::Number(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> YRes<E> {
                Ok(YVal::Number(v.into()))
            }
            fn visit_str<E>(self, v: &str) -> YRes<E> {
                Ok(YVal::String(v.to_string()))
            }
            fn visit_unit<E>(self) -> YRes<E> {
                Ok(YVal::Null)
            }
            fn visit_none<E>(self) -> YRes<E> {
                Ok(YVal::Null)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> YRes<A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element_seed(StrictYamlSeed(self.0))? {
                    out.push(v);
                }
                Ok(YVal::Sequence(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> YRes<A::Error> {
                let mut out = serde_yaml_ng::Mapping::new();
                while let Some(k) = map.next_key::<YVal>()? {
                    let v = map.next_value_seed(StrictYamlSeed(self.0))?;
                    if out.contains_key(&k) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate YAML key: {k:?}"
                        )));
                    }
                    out.insert(k, v);
                }
                Ok(YVal::Mapping(out))
            }
        }
        de.deserialize_any(V(self.0))
    }
}

fn parse_strict_yaml(raw: &[u8]) -> Result<Value> {
    if raw.len() > MAX_YAML_BYTES {
        return Err(LinchpinError::Usage(
            "contract YAML exceeds 2 MiB limit".to_string(),
        ));
    }
    let budget = Cell::new(0usize);
    let de = serde_yaml_ng::Deserializer::from_slice(raw);
    let mut yval = StrictYamlSeed(&budget)
        .deserialize(de)
        .map_err(|e| LinchpinError::Usage(format!("invalid contract YAML/JSON: {e}")))?;
    yval.apply_merge()
        .map_err(|e| LinchpinError::Usage(format!("invalid YAML merge: {e}")))?;
    serde_json::to_value(yval)
        .map_err(|e| LinchpinError::Usage(format!("invalid contract value: {e}")))
}

const KIND_SERVER: i64 = 2;
const KIND_CLIENT: i64 = 3;
const KIND_PRODUCER: i64 = 4;
const KIND_CONSUMER: i64 = 5;

#[derive(Clone, PartialEq, Message)]
struct FileDescriptorSet {
    #[prost(message, repeated, tag = "1")]
    file: Vec<FileDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
struct FileDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    package: String,
    #[prost(message, repeated, tag = "6")]
    service: Vec<ServiceDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
struct ServiceDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    method: Vec<MethodDescriptorProto>,
}

#[derive(Clone, PartialEq, Message)]
struct MethodDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
}

type WireKey = (String, String, String);
type ContractKey = (String, String, WireKey);

fn required_str<'a>(val: Option<&'a str>, label: &str) -> Result<&'a str> {
    match val {
        Some(s) if !s.trim().is_empty() && s == s.trim() => Ok(s),
        _ => Err(LinchpinError::Usage(format!(
            "expected nonempty unpadded string for {label}"
        ))),
    }
}

fn attr_map(attrs: Option<&Vec<Value>>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for item in attrs.into_iter().flatten() {
        let key = item
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| LinchpinError::Usage("missing OTLP attribute key".to_string()))?;
        if out.contains_key(key) {
            return Err(LinchpinError::Usage(format!(
                "duplicate OTLP attribute: {key}"
            )));
        }
        if let Some(s) = item.pointer("/value/stringValue").and_then(Value::as_str) {
            out.insert(key.to_string(), s.to_string());
        }
    }
    Ok(out)
}

fn identity_from_json(obj: &Value) -> Result<String> {
    let ns = required_str(
        obj.get("service.namespace").and_then(Value::as_str),
        "service.namespace",
    )?;
    let name = required_str(
        obj.get("service.name").and_then(Value::as_str),
        "service.name",
    )?;
    if name == "unknown_service" || name.starts_with("unknown_service:") {
        return Err(LinchpinError::Usage(
            "OTel SDK placeholder identity".to_string(),
        ));
    }
    let env = required_str(
        obj.get("deployment.environment.name")
            .and_then(Value::as_str),
        "deployment.environment.name",
    )?;
    service_id(ns, name, env)
}

fn identity_from_map(map: &BTreeMap<String, String>) -> Result<String> {
    let ns = required_str(
        map.get("service.namespace").map(String::as_str),
        "service.namespace",
    )?;
    let name = required_str(map.get("service.name").map(String::as_str), "service.name")?;
    if name == "unknown_service" || name.starts_with("unknown_service:") {
        return Err(LinchpinError::Usage(
            "OTel SDK placeholder identity".to_string(),
        ));
    }
    let env = required_str(
        map.get("deployment.environment.name").map(String::as_str),
        "deployment.environment.name",
    )?;
    service_id(ns, name, env)
}

fn operations(spec: &Value, raw: &[u8]) -> Result<Vec<(WireKey, String)>> {
    let kind = spec.get("kind").and_then(Value::as_str).unwrap_or("");
    let mut ops = Vec::new();
    if kind == "protobuf" {
        let fds = FileDescriptorSet::decode(raw)
            .map_err(|e| LinchpinError::Usage(format!("invalid protobuf descriptor: {e}")))?;
        for file in fds.file {
            for svc in file.service {
                let full = if file.package.is_empty() {
                    svc.name
                } else {
                    format!("{}.{}", file.package, svc.name)
                };
                for m in svc.method {
                    let key = format!("{full}/{}", m.name);
                    ops.push((("grpc".to_string(), key.clone(), String::new()), key));
                }
            }
        }
        return Ok(ops);
    }
    let doc: Value = parse_strict_yaml(raw)?;
    let spec_ver = spec.get("version").and_then(Value::as_str).unwrap_or("");
    if doc.pointer("/info/version").and_then(Value::as_str) != Some(spec_ver) {
        return Err(LinchpinError::Usage(
            "registry and document versions disagree".to_string(),
        ));
    }
    if kind == "openapi"
        && doc
            .get("openapi")
            .and_then(Value::as_str)
            .is_some_and(|v| v.starts_with("3."))
    {
        let http_verbs = [
            "get", "put", "post", "delete", "options", "head", "patch", "trace",
        ];
        for (route, item) in doc
            .get("paths")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if route.starts_with("x-") {
                continue;
            }
            if item.get("$ref").is_some() {
                return Err(LinchpinError::Usage(
                    "bundle OpenAPI path references first".to_string(),
                ));
            }
            for verb in item.as_object().into_iter().flatten().map(|(k, _)| k) {
                if http_verbs.contains(&verb.as_str()) {
                    let upper = verb.to_ascii_uppercase();
                    let selector = format!("{upper} {route}");
                    ops.push((("http".to_string(), upper, route.clone()), selector));
                }
            }
        }
        return Ok(ops);
    }
    if kind == "asyncapi"
        && doc
            .get("asyncapi")
            .and_then(Value::as_str)
            .is_some_and(|v| v.starts_with("2.") || v.starts_with("3."))
    {
        let is_v3 = doc["asyncapi"]
            .as_str()
            .is_some_and(|v| v.starts_with("3."));
        let sys = required_str(spec.get("system").and_then(Value::as_str), "system")?;
        for (key, item) in doc
            .get("channels")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if item.get("$ref").is_some() {
                return Err(LinchpinError::Usage(
                    "bundle AsyncAPI channel references first".to_string(),
                ));
            }
            let addr = if is_v3 {
                required_str(item.get("address").and_then(Value::as_str), "address")?
            } else {
                required_str(Some(key.as_str()), "channel")?
            };
            ops.push((
                ("event".to_string(), sys.to_string(), addr.to_string()),
                addr.to_string(),
            ));
        }
        return Ok(ops);
    }
    Err(LinchpinError::Usage(format!(
        "unsupported contract type/version: {kind}"
    )))
}

fn load_contracts(
    catalog_path: &Path,
    batch: &mut Batch,
) -> Result<BTreeMap<ContractKey, BTreeSet<String>>> {
    let catalog: Value = serde_json::from_slice(&fs::read(catalog_path)?)?;
    let services = catalog
        .get("services")
        .and_then(Value::as_object)
        .ok_or_else(|| LinchpinError::Usage("catalog missing services".to_string()))?;
    let root = catalog_path.parent().unwrap_or_else(|| Path::new("."));
    let confined = ConfinedDir::open(root)?;
    let mut index: BTreeMap<ContractKey, BTreeSet<String>> = BTreeMap::new();
    let mut versions: BTreeMap<(String, String, String, String), String> = BTreeMap::new();
    for spec in catalog
        .get("contracts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let file_name = required_str(spec.get("file").and_then(Value::as_str), "file")?;
        let source = confined.read(file_name)?;
        let sha = sha256_hex(&source);
        if Some(sha.as_str()) != spec.get("sha256").and_then(Value::as_str) {
            return Err(LinchpinError::Usage(format!(
                "registry snapshot digest mismatch: {file_name}"
            )));
        }
        let provider_key = required_str(spec.get("provider").and_then(Value::as_str), "provider")?;
        let provider = services.get(provider_key).ok_or_else(|| {
            LinchpinError::Usage(format!("unknown provider service: {provider_key}"))
        })?;
        let sid = identity_from_json(provider)?;
        let version = required_str(
            provider.get("service.version").and_then(Value::as_str),
            "service.version",
        )?;
        let kind = required_str(spec.get("kind").and_then(Value::as_str), "kind")?;
        let cname = required_str(spec.get("name").and_then(Value::as_str), "name")?;
        let cver = required_str(spec.get("version").and_then(Value::as_str), "version")?;
        let id_key = (
            sid.clone(),
            kind.to_string(),
            cname.to_string(),
            cver.to_string(),
        );
        if let Some(prev) = versions.insert(id_key.clone(), sha.clone()) {
            if prev != sha {
                return Err(LinchpinError::Usage(format!(
                    "conflicting contents for registry version {id_key:?}"
                )));
            }
        }
        let ops = operations(spec, &source)?;
        let selectors: BTreeSet<&str> = ops.iter().map(|(_, s)| s.as_str()).collect();
        let declared = spec.get("consumers").and_then(Value::as_object);
        if ops.is_empty() || ops.len() != selectors.len() {
            return Err(LinchpinError::Usage(format!(
                "empty or duplicate operation: {cname}"
            )));
        }
        for (wire, selector) in ops {
            let mut segs = vec![
                sid.as_str(),
                kind,
                cname,
                cver,
                wire.0.as_str(),
                wire.1.as_str(),
            ];
            if !wire.2.is_empty() {
                segs.push(wire.2.as_str());
            }
            let encoded: Vec<String> = segs.into_iter().map(part).collect::<Result<_>>()?;
            let cid = format!("contract:{}", encoded.join("/"));
            let proof = json!({
                "source": "registry",
                "sha256": sha,
                "provider_version": version,
                "contract": cid,
                "operation": selector,
            });
            batch.edges.push(Edge::new(
                cid.clone(),
                "implemented_by",
                sid.clone(),
                proof.clone(),
            ));
            index
                .entry((sid.clone(), version.to_string(), wire))
                .or_default()
                .insert(cid.clone());
            if let Some(aliases) = declared
                .and_then(|d| d.get(&selector))
                .and_then(Value::as_array)
            {
                for alias in aliases.iter().filter_map(Value::as_str) {
                    let consumer_obj = services.get(alias).ok_or_else(|| {
                        LinchpinError::Usage(format!("unknown consumer: {alias}"))
                    })?;
                    batch.edges.push(Edge::new(
                        identity_from_json(consumer_obj)?,
                        "consumes",
                        cid.clone(),
                        proof.clone(),
                    ));
                }
            }
        }
    }
    Ok(index)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Peer {
    service: String,
    version: String,
    trace_id: String,
    span_id: String,
    parent_span_id: String,
    kind: i64,
    start_time_nano: u64,
    attrs: BTreeMap<String, String>,
    links: Vec<(String, String)>,
}

fn valid_hex_id(s: &str, bytes_len: usize) -> bool {
    s.len() == bytes_len * 2
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b != b'0')
}

fn load_peers(
    traces: &[std::path::PathBuf],
    batch: &mut Batch,
) -> Result<BTreeMap<(String, String), Peer>> {
    let mut peers: BTreeMap<(String, String), Peer> = BTreeMap::new();
    let mut rejected = BTreeSet::new();
    for path in traces {
        let raw = fs::read_to_string(path)?;
        let docs: Vec<Value> = if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            raw.lines()
                .filter(|l| !l.trim().is_empty())
                .map(serde_json::from_str)
                .collect::<std::result::Result<_, _>>()?
        } else {
            vec![serde_json::from_str(&raw)?]
        };
        for doc in docs {
            for rs in doc
                .get("resourceSpans")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let r_attrs =
                    match attr_map(rs.pointer("/resource/attributes").and_then(Value::as_array)) {
                        Ok(m) => m,
                        Err(e) => {
                            batch
                                .gaps
                                .push(Gap::new("invalid_span", "resource", e.to_string()));
                            continue;
                        }
                    };
                for ss in rs
                    .get("scopeSpans")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    for sp in ss
                        .get("spans")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let kind = sp.get("kind").and_then(Value::as_i64).unwrap_or(0);
                        if !matches!(
                            kind,
                            KIND_SERVER | KIND_CLIENT | KIND_PRODUCER | KIND_CONSUMER
                        ) {
                            continue;
                        }
                        let tid = sp
                            .get("traceId")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let sid = sp
                            .get("spanId")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let key = (tid.clone(), sid.clone());
                        if rejected.contains(&key) {
                            continue;
                        }
                        let parsed = (|| -> Result<Peer> {
                            if !valid_hex_id(&tid, 16) || !valid_hex_id(&sid, 8) {
                                return Err(LinchpinError::Usage(
                                    "invalid trace or span ID".to_string(),
                                ));
                            }
                            let svc = identity_from_map(&r_attrs)?;
                            let attrs = attr_map(sp.get("attributes").and_then(Value::as_array))?;
                            let start_nano = match sp.get("startTimeUnixNano") {
                                Some(Value::String(s)) => s.parse::<u64>().unwrap_or(0),
                                Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
                                _ => 0,
                            };
                            let links = sp
                                .get("links")
                                .and_then(Value::as_array)
                                .into_iter()
                                .flatten()
                                .map(|l| {
                                    (
                                        l.get("traceId")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_ascii_lowercase(),
                                        l.get("spanId")
                                            .and_then(Value::as_str)
                                            .unwrap_or("")
                                            .to_ascii_lowercase(),
                                    )
                                })
                                .collect();
                            Ok(Peer {
                                service: svc,
                                version: r_attrs
                                    .get("service.version")
                                    .cloned()
                                    .unwrap_or_default(),
                                trace_id: tid.clone(),
                                span_id: sid.clone(),
                                parent_span_id: sp
                                    .get("parentSpanId")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_ascii_lowercase(),
                                kind,
                                start_time_nano: start_nano,
                                attrs,
                                links,
                            })
                        })();
                        match parsed {
                            Ok(peer) => {
                                if let Some(prev) = peers.get(&key) {
                                    if prev != &peer {
                                        rejected.insert(key.clone());
                                        peers.remove(&key);
                                        batch.gaps.push(Gap::new(
                                            "invalid_span",
                                            sid,
                                            "conflicting duplicate span",
                                        ));
                                    }
                                } else {
                                    peers.insert(key, peer);
                                }
                            }
                            Err(e) => {
                                rejected.insert(key);
                                batch
                                    .gaps
                                    .push(Gap::new("invalid_span", sid, e.to_string()));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(peers)
}

fn wire_key(provider: &Peer, consumer: &Peer, event: bool) -> Result<WireKey> {
    if event {
        let sys = required_str(
            provider.attrs.get("messaging.system").map(String::as_str),
            "messaging.system",
        )?;
        let dst = required_str(
            provider
                .attrs
                .get("messaging.destination.name")
                .map(String::as_str),
            "messaging.destination.name",
        )?;
        let c_sys = consumer.attrs.get("messaging.system").map(String::as_str);
        let c_dst = consumer
            .attrs
            .get("messaging.destination.name")
            .map(String::as_str);
        if c_sys != Some(sys) || c_dst != Some(dst) {
            return Err(LinchpinError::Usage(
                "mismatched message destination".to_string(),
            ));
        }
        return Ok(("event".to_string(), sys.to_string(), dst.to_string()));
    }
    if let Some(rpc_sys) = provider
        .attrs
        .get("rpc.system.name")
        .or_else(|| provider.attrs.get("rpc.system"))
    {
        if rpc_sys != "grpc" {
            return Err(LinchpinError::Usage(
                "unsupported RPC transport".to_string(),
            ));
        }
        let mut method = required_str(
            provider.attrs.get("rpc.method").map(String::as_str),
            "rpc.method",
        )?
        .to_string();
        if !method.contains('/') {
            let svc = required_str(
                provider.attrs.get("rpc.service").map(String::as_str),
                "rpc.service",
            )?;
            method = format!("{svc}/{method}");
        }
        return Ok(("grpc".to_string(), method, String::new()));
    }
    let method = required_str(
        provider
            .attrs
            .get("http.request.method")
            .map(String::as_str),
        "http.request.method",
    )?;
    let route = required_str(
        provider.attrs.get("http.route").map(String::as_str),
        "http.route",
    )?;
    Ok(("http".to_string(), method.to_string(), route.to_string()))
}

fn join_pair(
    sender: &Peer,
    receiver: &Peer,
    index: &BTreeMap<ContractKey, BTreeSet<String>>,
    batch: &mut Batch,
) {
    let event = receiver.kind == KIND_CONSUMER;
    let (provider, consumer) = if event {
        (sender, receiver)
    } else {
        (receiver, sender)
    };
    let mut proof = json!({
        "source": "otlp",
        "trace_id": receiver.trace_id,
        "span_id": receiver.span_id,
        "peer_trace_id": sender.trace_id,
        "peer_span_id": sender.span_id,
        "time_unix_nano": receiver.start_time_nano,
        "provider_version": provider.version,
        "consumer_version": consumer.version,
    });
    match wire_key(provider, consumer, event) {
        Err(e) => {
            batch.gaps.push(Gap::new(
                "unbound_operation",
                receiver.span_id.clone(),
                e.to_string(),
            ));
            if event {
                return;
            }
        }
        Ok(wire) => {
            let key = (
                provider.service.clone(),
                provider.version.clone(),
                wire.clone(),
            );
            if let Some(choices) = index.get(&key) {
                let mut it = choices.iter();
                if let (Some(cid), None) = (it.next(), it.next()) {
                    proof["contract"] = json!(cid);
                    batch.edges.push(Edge::new(
                        consumer.service.clone(),
                        "observed_use",
                        cid.clone(),
                        proof.clone(),
                    ));
                } else {
                    batch.gaps.push(Gap::new(
                        "ambiguous_contract",
                        receiver.span_id.clone(),
                        format!("{} {} {:?}", provider.service, provider.version, wire),
                    ));
                }
            } else {
                batch.gaps.push(Gap::new(
                    "unbound_contract",
                    receiver.span_id.clone(),
                    format!("{} {} {:?}", provider.service, provider.version, wire),
                ));
            }
        }
    }
    let kind = if event {
        "observed_event"
    } else {
        "observed_rpc"
    };
    batch.edges.push(Edge::new(
        consumer.service.clone(),
        kind,
        provider.service.clone(),
        proof,
    ));
}

/// Read one bounded runtime observation window and its versioned contract catalog.
pub fn read_runtime(config: &Value, root: &Path) -> Result<Batch> {
    let mut batch = Batch::default();
    let confined = ConfinedDir::open(root)?;
    let index = if let Some(cat) = config.get("catalog").and_then(Value::as_str) {
        load_contracts(&confined.resolve_path(cat)?, &mut batch)?
    } else {
        BTreeMap::new()
    };
    let traces: Vec<std::path::PathBuf> = config
        .get("traces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|rel| confined.resolve_path(rel))
        .collect::<Result<_>>()?;
    let peers = load_peers(&traces, &mut batch)?;
    if !traces.is_empty() && peers.is_empty() {
        batch.gaps.push(Gap::new(
            "empty_trace_window",
            "runtime",
            "no valid remote spans",
        ));
    }
    let mut matched = BTreeSet::new();
    for (key, receiver) in &peers {
        if !matches!(receiver.kind, KIND_CONSUMER | KIND_SERVER) {
            continue;
        }
        let event = receiver.kind == KIND_CONSUMER;
        let expected = if event { KIND_PRODUCER } else { KIND_CLIENT };
        let mut candidates = BTreeSet::new();
        if !receiver.parent_span_id.is_empty() {
            candidates.insert((receiver.trace_id.clone(), receiver.parent_span_id.clone()));
        }
        if event {
            for link in &receiver.links {
                candidates.insert(link.clone());
                if !peers.contains_key(link) {
                    batch.gaps.push(Gap::new(
                        "missing_link",
                        link.1.clone(),
                        receiver.service.clone(),
                    ));
                }
            }
        }
        for parent in candidates {
            if let Some(sender) = peers.get(&parent) {
                if sender.kind == expected {
                    join_pair(sender, receiver, &index, &mut batch);
                    matched.insert(parent);
                    matched.insert(key.clone());
                }
            }
        }
    }
    for (key, peer) in &peers {
        if !matched.contains(key) {
            batch.gaps.push(Gap::new(
                "unpaired_span",
                peer.span_id.clone(),
                peer.service.clone(),
            ));
        }
    }
    Ok(batch)
}
