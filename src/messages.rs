//! The messages between the browser and a plugin host (`docs/plugins/ipc.md`, section
//! 4), one enum per direction.
//!
//! Each is a JSON object tagged by `t`. Besides decoding, [`Message::check`] holds the
//! rules a message must follow as a whole (the protocol version, ranges, the sandbox a
//! host must have); breaking one is a protocol violation, like a bad frame.

use crate::codec::{Attachment, AttachmentRule, Message, Violation};
use crate::delivery::{Delivery, DeliveryKind, Start};
use crate::json::u53;
use crate::limits::{
    MAX_IMPORT_NAME, MAX_INBOX, MAX_LOG_TEXT, MAX_MEMORY_MIB, MAX_MODULE_BYTES,
    MAX_NET_CHUNK_BYTES, MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, MAX_RUNTIME_TEXT,
    MAX_WORKERS, PROTOCOL,
};
use crate::request::{CallResult, PluginRequest, Response};
use crate::text::{List, Text};
use crate::{CallId, InstanceId, kinds};
use serde::{Deserialize, Serialize};

/// A message from the browser to a host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrowserMessage {
    /// The first message; a host accepts nothing before it.
    Init {
        protocol: u32,
        limits: HostLimits,
        /// Fuel the browser expects an instance to burn per millisecond, for the host's
        /// own estimates.
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        fuel_per_ms_hint: u64,
    },
    /// Instantiate the module (the attachment) and call the guest's `start`.
    Load {
        instance: InstanceId,
        memory_mib: u32,
        /// Fuel per invocation.
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        fuel: u64,
        start: Start,
        attachment: Attachment,
    },
    /// Queue a delivery for the instance.
    Deliver {
        instance: InstanceId,
        delivery: Delivery,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        attachment: Option<Attachment>,
    },
    /// Drop the instance; no guest code runs.
    Unload {
        instance: InstanceId,
        reason: UnloadReason,
    },
    Ping {
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        seq: u64,
    },
    /// Unload everything and exit.
    Shutdown {},
}

kinds! {
    /// The kind of a [`BrowserMessage`].
    BrowserMessageKind {
        Init = "init",
        Load = "load",
        Deliver = "deliver",
        Unload = "unload",
        Ping = "ping",
        Shutdown = "shutdown",
    }
}

/// What a host may run (process-model, sections 1.1 and 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct HostLimits {
    /// Messages each instance's inbox holds, 1 to [`MAX_INBOX`].
    pub inbox: u32,
    /// Worker threads, 1 to [`MAX_WORKERS`]; 1 in a dedicated host.
    pub workers: u32,
    /// 1 for a dedicated host, which then refuses a second `load`; absent for the
    /// shared host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub max_instances: Option<u32>,
}

/// Why an instance is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum UnloadReason {
    Idle,
    Governor,
    Disabled,
    Revoked,
    Uninstalled,
    Failed,
}

impl BrowserMessage {
    pub fn kind(&self) -> BrowserMessageKind {
        match self {
            BrowserMessage::Init { .. } => BrowserMessageKind::Init,
            BrowserMessage::Load { .. } => BrowserMessageKind::Load,
            BrowserMessage::Deliver { .. } => BrowserMessageKind::Deliver,
            BrowserMessage::Unload { .. } => BrowserMessageKind::Unload,
            BrowserMessage::Ping { .. } => BrowserMessageKind::Ping,
            BrowserMessage::Shutdown {} => BrowserMessageKind::Shutdown,
        }
    }
}

fn rule(rule: &str) -> Violation {
    Violation::Message(rule.to_string())
}

impl Message for BrowserMessage {
    fn attachment(&self) -> Option<&Attachment> {
        match self {
            BrowserMessage::Load { attachment, .. } => Some(attachment),
            BrowserMessage::Deliver { attachment, .. } => attachment.as_ref(),
            _ => None,
        }
    }

    fn attachment_rule(&self) -> AttachmentRule {
        match self {
            BrowserMessage::Load { .. } => AttachmentRule::Required {
                max: MAX_MODULE_BYTES,
            },
            BrowserMessage::Deliver { delivery, .. } => match delivery {
                Delivery::Reply {
                    result: CallResult::Ok(Response::NetResponse { .. }),
                    ..
                } => AttachmentRule::Optional {
                    max: MAX_RESPONSE_BODY_BYTES,
                },
                Delivery::NetChunk { .. } => AttachmentRule::Optional {
                    max: MAX_NET_CHUNK_BYTES,
                },
                _ => AttachmentRule::Forbidden,
            },
            _ => AttachmentRule::Forbidden,
        }
    }

    fn check(&self) -> Result<(), Violation> {
        match self {
            BrowserMessage::Init {
                protocol,
                limits,
                fuel_per_ms_hint,
            } => {
                if *protocol != PROTOCOL {
                    return Err(rule("init names another protocol version"));
                }
                if !(1..=MAX_INBOX).contains(&limits.inbox) {
                    return Err(rule("init inbox is out of range"));
                }
                if !(1..=MAX_WORKERS as u32).contains(&limits.workers) {
                    return Err(rule("init workers are out of range"));
                }
                match limits.max_instances {
                    None => {}
                    Some(1) if limits.workers == 1 => {}
                    Some(_) => {
                        return Err(rule(
                            "init max_instances is not absent, or 1 with one worker",
                        ));
                    }
                }
                if *fuel_per_ms_hint == 0 {
                    return Err(rule("init fuel hint is zero"));
                }
                Ok(())
            }
            BrowserMessage::Load {
                memory_mib, fuel, ..
            } => {
                if !(1..=MAX_MEMORY_MIB).contains(memory_mib) {
                    return Err(rule("load memory is not 1 to 64 MiB"));
                }
                if *fuel == 0 {
                    return Err(rule("load fuel is zero"));
                }
                Ok(())
            }
            BrowserMessage::Deliver { delivery, .. } => {
                delivery.check().map_err(Violation::Message)
            }
            BrowserMessage::Unload { .. }
            | BrowserMessage::Ping { .. }
            | BrowserMessage::Shutdown {} => Ok(()),
        }
    }
}

/// A message from a host to the browser.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostMessage {
    /// The answer to `init`.
    Ready {
        protocol: u32,
        runtime: Runtime,
        sandbox: Sandbox,
    },
    /// The guest's `start` returned.
    Loaded { instance: InstanceId },
    /// The instance was not created.
    LoadFailed {
        instance: InstanceId,
        reason: LoadFailure,
    },
    /// A guest request, forwarded as the guest sent it, with its body as the
    /// attachment.
    Request {
        instance: InstanceId,
        call: CallId,
        request: PluginRequest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        attachment: Option<Attachment>,
    },
    /// The guest processed an event batch.
    Ack {
        instance: InstanceId,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        batch: u64,
    },
    /// A guest log line.
    Log {
        instance: InstanceId,
        level: LogLevel,
        text: Text<MAX_LOG_TEXT>,
    },
    /// An invocation ended abnormally.
    Trap {
        instance: InstanceId,
        kind: TrapKind,
        during: DeliveryKind,
    },
    /// Resources after an invocation, at most one per second per instance.
    Usage {
        instance: InstanceId,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        memory_bytes: u64,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        fuel_used: u64,
    },
    /// The instance's inbox was full; the delivery was dropped.
    Busy {
        instance: InstanceId,
        delivery_kind: DeliveryKind,
    },
    /// The answer to `ping`: per worker, the invocation it is running, if any.
    Pong {
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        seq: u64,
        running: List<Option<Running>, MAX_WORKERS>,
    },
}

kinds! {
    /// The kind of a [`HostMessage`].
    HostMessageKind {
        Ready = "ready",
        Loaded = "loaded",
        LoadFailed = "load_failed",
        Request = "request",
        Ack = "ack",
        Log = "log",
        Trap = "trap",
        Usage = "usage",
        Busy = "busy",
        Pong = "pong",
    }
}

/// The WebAssembly runtime a host embeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub name: Text<MAX_RUNTIME_TEXT>,
    pub version: Text<MAX_RUNTIME_TEXT>,
}

/// The sandbox layers a host set up (process-model, section 3). seccomp is required: a
/// host without it exits instead of answering, so `ready` without it is a violation.
/// Namespaces and Landlock are defence in depth; without them the browser says that
/// plugin isolation is reduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Sandbox {
    pub seccomp: bool,
    pub namespaces: bool,
    pub landlock: bool,
}

/// Why an instance was not created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LoadFailure {
    InvalidModule {},
    /// The module imports a function the host does not offer.
    MissingImport {
        name: Text<MAX_IMPORT_NAME>,
    },
    Memory {},
    Trap {},
    Fuel {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// How an invocation ended abnormally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum TrapKind {
    Fuel,
    Memory,
    Unreachable,
    Stack,
    Other,
}

/// The invocation a worker is running, and for how long so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Running {
    pub instance: InstanceId,
    #[serde(with = "u53")]
    #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
    pub ms: u64,
}

impl HostMessage {
    pub fn kind(&self) -> HostMessageKind {
        match self {
            HostMessage::Ready { .. } => HostMessageKind::Ready,
            HostMessage::Loaded { .. } => HostMessageKind::Loaded,
            HostMessage::LoadFailed { .. } => HostMessageKind::LoadFailed,
            HostMessage::Request { .. } => HostMessageKind::Request,
            HostMessage::Ack { .. } => HostMessageKind::Ack,
            HostMessage::Log { .. } => HostMessageKind::Log,
            HostMessage::Trap { .. } => HostMessageKind::Trap,
            HostMessage::Usage { .. } => HostMessageKind::Usage,
            HostMessage::Busy { .. } => HostMessageKind::Busy,
            HostMessage::Pong { .. } => HostMessageKind::Pong,
        }
    }

    /// The instance the message is about, which the browser checks is loaded in the
    /// host that sent it (ipc, section 6, step 2); `None` for messages about the host.
    pub fn instance(&self) -> Option<InstanceId> {
        match self {
            HostMessage::Ready { .. } | HostMessage::Pong { .. } => None,
            HostMessage::Loaded { instance }
            | HostMessage::LoadFailed { instance, .. }
            | HostMessage::Request { instance, .. }
            | HostMessage::Ack { instance, .. }
            | HostMessage::Log { instance, .. }
            | HostMessage::Trap { instance, .. }
            | HostMessage::Usage { instance, .. }
            | HostMessage::Busy { instance, .. } => Some(*instance),
        }
    }
}

impl Message for HostMessage {
    fn attachment(&self) -> Option<&Attachment> {
        match self {
            HostMessage::Request { attachment, .. } => attachment.as_ref(),
            _ => None,
        }
    }

    fn attachment_rule(&self) -> AttachmentRule {
        match self {
            HostMessage::Request {
                request: PluginRequest::NetFetch { method, .. },
                ..
            } if method.has_body() => AttachmentRule::Optional {
                max: MAX_REQUEST_BODY_BYTES,
            },
            _ => AttachmentRule::Forbidden,
        }
    }

    fn check(&self) -> Result<(), Violation> {
        match self {
            HostMessage::Ready {
                protocol, sandbox, ..
            } => {
                if *protocol != PROTOCOL {
                    return Err(rule("ready names another protocol version"));
                }
                if !sandbox.seccomp {
                    return Err(rule("ready without seccomp"));
                }
                Ok(())
            }
            HostMessage::Pong { running, .. } => {
                // Each worker runs one invocation at a time, and an instance runs on one
                // worker at a time (process-model, section 4).
                let mut seen = Vec::with_capacity(running.len());
                for instance in running.iter().flatten().map(|r| r.instance) {
                    if seen.contains(&instance) {
                        return Err(rule("pong names an instance on two workers"));
                    }
                    seen.push(instance);
                }
                Ok(())
            }
            HostMessage::Loaded { .. }
            | HostMessage::LoadFailed { .. }
            | HostMessage::Request { .. }
            | HostMessage::Ack { .. }
            | HostMessage::Log { .. }
            | HostMessage::Trap { .. }
            | HostMessage::Usage { .. }
            | HostMessage::Busy { .. } => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Decoded, Decoder, EncodeError, Sha256, encode};
    use crate::delivery::{ComponentValue, Delivery};
    use crate::limits::{
        MAX_ERROR_DETAIL, MAX_EVENTS, MAX_JSON_DEPTH, MAX_LISTED_TABS, MAX_NAME, MAX_STORAGE_LIST,
        MAX_URL,
    };
    use crate::request::{Error, ErrorCode, Method};
    use crate::samples::{self, browser_messages, host_messages, key, text, token};
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    fn decode<M: Message>(bytes: &[u8]) -> Result<Vec<Decoded<M>>, Violation> {
        let mut decoder = Decoder::new();
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let (used, decoded) = decoder.feed(&bytes[offset..])?;
            offset += used;
            out.extend(decoded);
        }
        decoder.finish()?;
        Ok(out)
    }

    /// The frame of a message given as JSON, without checks on the sending side.
    fn raw(json: &Value) -> Vec<u8> {
        raw_text(&json.to_string())
    }

    /// A message frame holding `text` as it is, for JSON `serde_json::Value` cannot hold
    /// (a duplicate key).
    fn raw_text(text: &str) -> Vec<u8> {
        let body = text.as_bytes().to_vec();
        let mut out = (body.len() as u32 + 4).to_le_bytes().to_vec();
        out.extend_from_slice(&[1, 0, 0, 0]);
        out.extend_from_slice(&body);
        out
    }

    fn round_trip<M: Message + PartialEq + std::fmt::Debug>(
        message: M,
        attachment: Option<Vec<u8>>,
    ) {
        let frames =
            encode(&message, attachment.as_deref()).unwrap_or_else(|e| panic!("{message:?}: {e}"));
        let decoded = decode::<M>(&frames).unwrap_or_else(|e| panic!("{message:?}: {e}"));
        assert_eq!(
            decoded,
            vec![Decoded {
                message,
                attachment
            }]
        );
    }

    #[test]
    fn every_message_round_trips_with_its_wire_name() {
        for (message, attachment) in browser_messages() {
            let json = serde_json::to_value(&message).unwrap();
            assert_eq!(json["t"], message.kind().name(), "{message:?}");
            if let BrowserMessage::Deliver { delivery, .. } = &message {
                assert_eq!(json["delivery"]["d"], delivery.kind().name());
            }
            round_trip(message, attachment);
        }
        for (message, attachment) in host_messages() {
            let json = serde_json::to_value(&message).unwrap();
            assert_eq!(json["t"], message.kind().name(), "{message:?}");
            if let HostMessage::Request { request, .. } = &message {
                assert_eq!(json["request"]["req"], request.kind().name());
            }
            round_trip(message, attachment);
        }
    }

    #[test]
    fn the_documented_example_decodes() {
        // ipc.md, section 5, with a real digest.
        let body = br#"{"temp":3.5,"x":1}"#;
        let request = json!({"t":"request","instance":7,"call":12,
            "request":{"req":"net_fetch","url":"https://api.example.org/v1/weather?city=Oslo",
                       "method":"GET","headers":[["accept","application/json"]]}});
        let decoded = decode::<HostMessage>(&raw(&request)).unwrap();
        assert_eq!(decoded[0].message.kind(), HostMessageKind::Request);

        let deliver = json!({"t":"deliver","instance":7,
            "delivery":{"d":"reply","call":12,
                        "result":{"ok":{"res":"net_response","status":200,
                                        "headers":[["content-type","application/json"]]}}},
            "attachment":{"len":body.len(),"sha256":Sha256::of(body).as_str()}});
        let mut stream = raw(&deliver);
        stream.extend_from_slice(&(body.len() as u32 + 4).to_le_bytes());
        stream.extend_from_slice(&[2, 0, 0, 0]);
        stream.extend_from_slice(body);
        let decoded = decode::<BrowserMessage>(&stream).unwrap();
        assert_eq!(decoded[0].attachment.as_deref(), Some(&body[..]));
    }

    #[derive(Clone)]
    enum PathPart {
        Key(String),
        Index(usize),
    }

    /// Paths of every node of `value` that `select` picks, in pre-order.
    fn paths(value: &Value, select: fn(&Value) -> bool) -> Vec<Vec<PathPart>> {
        fn walk(
            v: &Value,
            select: fn(&Value) -> bool,
            path: &mut Vec<PathPart>,
            out: &mut Vec<Vec<PathPart>>,
        ) {
            if select(v) {
                out.push(path.clone());
            }
            match v {
                Value::Object(m) => {
                    for (k, c) in m {
                        path.push(PathPart::Key(k.clone()));
                        walk(c, select, path, out);
                        path.pop();
                    }
                }
                Value::Array(a) => {
                    for (i, c) in a.iter().enumerate() {
                        path.push(PathPart::Index(i));
                        walk(c, select, path, out);
                        path.pop();
                    }
                }
                _ => {}
            }
        }
        let mut out = Vec::new();
        walk(value, select, &mut Vec::new(), &mut out);
        out
    }

    fn at<'a>(value: &'a mut Value, path: &[PathPart]) -> &'a mut Value {
        path.iter().fold(value, |v, part| match part {
            PathPart::Key(k) => &mut v[k.as_str()],
            PathPart::Index(i) => &mut v[*i],
        })
    }

    /// A copy of `value` with `change` applied at `path`.
    fn changed(value: &Value, path: &[PathPart], change: impl FnOnce(&mut Value)) -> Value {
        let mut copy = value.clone();
        change(at(&mut copy, path));
        copy
    }

    /// `value` as JSON text with the first field of the object at `path` written twice.
    fn with_duplicate(value: &Value, path: &[PathPart]) -> String {
        let whole = value.to_string();
        let mut copy = value.clone();
        let object = at(&mut copy, path);
        let Some((k, v)) = object.as_object().and_then(|m| m.iter().next()) else {
            return whole;
        };
        let pair = format!("{}:{v},", serde_json::to_string(k).unwrap());
        // Where the object starts: serialize with a placeholder in its place.
        let mut marked = value.clone();
        *at(&mut marked, path) = json!("@@object-here@@");
        let pos = marked.to_string().find("\"@@object-here@@\"").unwrap();
        assert_eq!(whole.as_bytes()[pos], b'{');
        format!("{}{pair}{}", &whole[..=pos], &whole[pos + 1..])
    }

    const TAGS: &[&str] = &["t", "d", "req", "res", "kind"];

    /// Every hostile change to the JSON of `sample` must make it fail to decode.
    fn refuses_hostile_variants_of<M: DeserializeOwned + std::fmt::Debug>(sample: &Value) {
        let refused = |text: &str, what: &str| {
            assert!(
                serde_json::from_str::<M>(text).is_err(),
                "{what} accepted: {text}"
            );
        };
        assert!(
            serde_json::from_value::<M>(sample.clone()).is_ok(),
            "{sample}"
        );
        let original = sample.to_string();
        for path in paths(sample, Value::is_object) {
            let extra = changed(sample, &path, |v| {
                v["zz_unknown"] = json!(0);
            });
            refused(&extra.to_string(), "unknown field");
            let duplicated = with_duplicate(sample, &path);
            if duplicated != original {
                refused(&duplicated, "duplicate field");
            }
            let mut copy = sample.clone();
            let keys: Vec<String> = at(&mut copy, &path)
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            for k in keys {
                let upper = changed(sample, &path, |v| {
                    let map = v.as_object_mut().unwrap();
                    let value = map.remove(&k).unwrap();
                    map.insert(k.to_uppercase(), value);
                });
                refused(&upper.to_string(), "field name in upper case");
                if TAGS.contains(&k.as_str()) {
                    let tag = changed(sample, &path, |v| {
                        if let Value::String(s) = &mut v[k.as_str()] {
                            let mut chars = s.chars();
                            let first: String = chars.next().unwrap().to_uppercase().collect();
                            *s = first + chars.as_str();
                        }
                    });
                    if tag != *sample {
                        refused(&tag.to_string(), "tag in other casing");
                    }
                    let mut untagged = sample.clone();
                    at(&mut untagged, &path).as_object_mut().unwrap().remove(&k);
                    refused(&untagged.to_string(), "missing tag");
                }
            }
        }
        // Every number past 2^53 either way, and as a fraction.
        for path in paths(sample, Value::is_number) {
            for replacement in [
                json!(9_007_199_254_740_992u64),
                json!(-9_007_199_254_740_992i64),
                json!(1.5),
            ] {
                let variant = changed(sample, &path, |v| *v = replacement);
                refused(&variant.to_string(), "number out of range");
            }
        }
    }

    #[test]
    fn unknown_duplicate_and_miscased_fields_and_big_numbers_are_refused_everywhere() {
        for (message, _) in browser_messages() {
            refuses_hostile_variants_of::<BrowserMessage>(&serde_json::to_value(&message).unwrap());
        }
        for (message, _) in host_messages() {
            refuses_hostile_variants_of::<HostMessage>(&serde_json::to_value(&message).unwrap());
        }
    }

    #[test]
    fn enum_values_in_other_casing_are_refused() {
        let cases = [
            json!({"t":"unload","instance":1,"reason":"Idle"}),
            json!({"t":"unload","instance":1,"reason":"IDLE"}),
            json!({"t":"SHUTDOWN"}),
            json!({"t":"deliver","instance":1,"delivery":{"d":"modal_closed","modal":"m","reason":"Action"}}),
            json!({"t":"deliver","instance":1,"delivery":{"d":"reply","call":1,"result":{"OK":{"res":"done"}}}}),
            json!({"t":"deliver","instance":1,"delivery":{"d":"component_action","modal":"m","key":"k",
                    "value":"Press","gesture":"AAAAAAAAAAAAAAAAAAAAAA"}}),
        ];
        for case in cases {
            assert!(
                serde_json::from_value::<BrowserMessage>(case.clone()).is_err(),
                "{case}"
            );
        }
        let cases = [
            json!({"t":"log","instance":1,"level":"WARN","text":"x"}),
            json!({"t":"request","instance":1,"call":1,"request":{"req":"net_fetch",
                    "url":"https://a.example","method":"get","headers":[]}}),
            json!({"t":"request","instance":1,"call":1,"request":{"req":"modal_open","modal":"m",
                    "tree":null,"size":"Small","gesture":"AAAAAAAAAAAAAAAAAAAAAA"}}),
            json!({"t":"trap","instance":1,"kind":"Fuel","during":"events"}),
            json!({"t":"trap","instance":1,"kind":"fuel","during":"Events"}),
        ];
        for case in cases {
            assert!(
                serde_json::from_value::<HostMessage>(case.clone()).is_err(),
                "{case}"
            );
        }
    }

    #[test]
    fn empty_variants_refuse_any_field() {
        assert!(serde_json::from_str::<BrowserMessage>(r#"{"t":"shutdown"}"#).is_ok());
        assert!(serde_json::from_str::<BrowserMessage>(r#"{"t":"shutdown","now":true}"#).is_err());
        assert!(
            serde_json::from_str::<BrowserMessage>(r#"{"t":"shutdown","t":"shutdown"}"#).is_err()
        );
    }

    fn violation_of<M: Message + PartialEq + std::fmt::Debug>(message: &M) -> Option<Violation> {
        match encode(message, None) {
            Err(EncodeError::Violation(v)) => {
                // The receiver refuses it the same way.
                let json = serde_json::to_value(message).unwrap();
                assert_eq!(decode::<M>(&raw(&json)), Err(v.clone()), "{message:?}");
                Some(v)
            }
            _ => None,
        }
    }

    fn init(
        protocol: u32,
        inbox: u32,
        workers: u32,
        max_instances: Option<u32>,
        hint: u64,
    ) -> BrowserMessage {
        BrowserMessage::Init {
            protocol,
            limits: HostLimits {
                inbox,
                workers,
                max_instances,
            },
            fuel_per_ms_hint: hint,
        }
    }

    #[test]
    fn init_is_held_to_the_protocol_and_the_host_limits() {
        assert_eq!(
            violation_of(&init(PROTOCOL, MAX_INBOX, MAX_WORKERS as u32, None, 1)),
            None
        );
        assert_eq!(violation_of(&init(PROTOCOL, 1, 1, Some(1), 1)), None);
        for bad in [
            init(PROTOCOL + 1, 64, 2, None, 1),
            init(0, 64, 2, None, 1),
            init(PROTOCOL, 0, 2, None, 1),
            init(PROTOCOL, MAX_INBOX + 1, 2, None, 1),
            init(PROTOCOL, 64, 0, None, 1),
            init(PROTOCOL, 64, MAX_WORKERS as u32 + 1, None, 1),
            init(PROTOCOL, 64, 2, Some(1), 1),
            init(PROTOCOL, 64, 1, Some(0), 1),
            init(PROTOCOL, 64, 1, Some(2), 1),
            init(PROTOCOL, 64, 2, None, 0),
        ] {
            assert!(violation_of(&bad).is_some(), "{bad:?}");
        }
    }

    #[test]
    fn load_memory_and_fuel_are_held_to_their_ranges() {
        let module = b"\0asm";
        let load = |memory_mib, fuel| BrowserMessage::Load {
            instance: 1,
            memory_mib,
            fuel,
            start: samples::start(),
            attachment: Attachment::of(module).unwrap(),
        };
        for (memory, fuel, ok) in [
            (1, 1, true),
            (MAX_MEMORY_MIB, 1, true),
            (0, 1, false),
            (MAX_MEMORY_MIB + 1, 1, false),
            (16, 0, false),
        ] {
            let result = encode(&load(memory, fuel), Some(module));
            assert_eq!(result.is_ok(), ok, "{memory} {fuel}");
        }
        // The module is required.
        let mut json = serde_json::to_value(load(16, 1)).unwrap();
        json.as_object_mut().unwrap().remove("attachment");
        assert!(matches!(
            decode::<BrowserMessage>(&raw(&json)),
            Err(Violation::Json(_))
        ));
    }

    #[test]
    fn ready_needs_the_protocol_and_seccomp() {
        let ready = |protocol, seccomp| HostMessage::Ready {
            protocol,
            runtime: Runtime {
                name: text("wasmi"),
                version: text("1"),
            },
            sandbox: Sandbox {
                seccomp,
                namespaces: false,
                landlock: false,
            },
        };
        assert_eq!(violation_of(&ready(PROTOCOL, true)), None);
        assert!(violation_of(&ready(PROTOCOL, false)).is_some());
        assert!(violation_of(&ready(PROTOCOL + 1, true)).is_some());
    }

    #[test]
    fn pong_lists_at_most_one_entry_per_worker_and_each_instance_once() {
        let pong = |running: Vec<Option<Running>>| json!({"t":"pong","seq":1,"running":running});
        let run = |instance| Some(Running { instance, ms: 1 });
        assert!(decode::<HostMessage>(&raw(&pong(vec![run(1), run(2)]))).is_ok());
        assert!(decode::<HostMessage>(&raw(&pong(vec![None, None]))).is_ok());
        assert!(matches!(
            decode::<HostMessage>(&raw(&pong(vec![run(1), run(2), None]))),
            Err(Violation::Json(_))
        ));
        assert!(matches!(
            decode::<HostMessage>(&raw(&pong(vec![run(1), run(1)]))),
            Err(Violation::Message(_))
        ));
    }

    fn announce(len: u32) -> Value {
        json!({"len": len, "sha256": Sha256::of(b"").as_str()})
    }

    #[test]
    fn attachments_are_allowed_only_where_documented_and_within_their_limits() {
        let deliver = |delivery: Value, len: u32| json!({"t":"deliver","instance":1,"delivery":delivery,"attachment":announce(len)});
        let net_response = json!({"d":"reply","call":1,"result":{"ok":{"res":"net_response","status":200,"headers":[]}}});
        let chunk = json!({"d":"net_chunk","call":1,"seq":0,"done":false});
        let pending = |json: &Value| {
            let mut decoder = Decoder::<BrowserMessage>::new();
            decoder.feed(&raw(json)).map(|(_, d)| d.is_none())
        };
        assert_eq!(
            pending(&deliver(net_response.clone(), MAX_RESPONSE_BODY_BYTES)),
            Ok(true)
        );
        assert_eq!(
            pending(&deliver(net_response, MAX_RESPONSE_BODY_BYTES + 1)),
            Err(Violation::AttachmentTooLarge {
                len: MAX_RESPONSE_BODY_BYTES + 1,
                max: MAX_RESPONSE_BODY_BYTES
            })
        );
        assert_eq!(
            pending(&deliver(chunk.clone(), MAX_NET_CHUNK_BYTES)),
            Ok(true)
        );
        assert!(matches!(
            pending(&deliver(chunk, MAX_NET_CHUNK_BYTES + 1)),
            Err(Violation::AttachmentTooLarge { .. })
        ));
        for delivery in [
            json!({"d":"timer","timer":"t"}),
            json!({"d":"reply","call":1,"result":{"ok":{"res":"done"}}}),
            json!({"d":"reply","call":1,"result":{"err":{"code":404,"detail":""}}}),
        ] {
            assert_eq!(
                pending(&deliver(delivery, 1)),
                Err(Violation::AttachmentForbidden)
            );
        }

        let request = |method: &str, len: u32| {
            json!({"t":"request","instance":1,"call":1,
            "request":{"req":"net_fetch","url":"https://a.example","method":method,"headers":[]},
            "attachment":announce(len)})
        };
        let pending = |json: &Value| {
            let mut decoder = Decoder::<HostMessage>::new();
            decoder.feed(&raw(json)).map(|(_, d)| d.is_none())
        };
        for method in ["POST", "PUT", "PATCH"] {
            assert_eq!(pending(&request(method, MAX_REQUEST_BODY_BYTES)), Ok(true));
            assert!(matches!(
                pending(&request(method, MAX_REQUEST_BODY_BYTES + 1)),
                Err(Violation::AttachmentTooLarge { .. })
            ));
        }
        for method in ["GET", "HEAD", "DELETE"] {
            assert_eq!(
                pending(&request(method, 1)),
                Err(Violation::AttachmentForbidden)
            );
        }
        let other = json!({"t":"request","instance":1,"call":1,"request":{"req":"config_get"},"attachment":announce(1)});
        assert_eq!(pending(&other), Err(Violation::AttachmentForbidden));
        let log =
            json!({"t":"log","instance":1,"level":"info","text":"x","attachment":announce(1)});
        assert!(matches!(pending(&log), Err(Violation::Json(_))));
        assert!(Method::Post.has_body() && !Method::Get.has_body());
    }

    #[test]
    fn text_fields_are_refused_one_past_their_limits() {
        let log = |n: usize| json!({"t":"log","instance":1,"level":"info","text":"é".repeat(n)});
        assert!(decode::<HostMessage>(&raw(&log(MAX_LOG_TEXT))).is_ok());
        assert!(decode::<HostMessage>(&raw(&log(MAX_LOG_TEXT + 1))).is_err());
        let import = |n: usize| json!({"t":"load_failed","instance":1,"reason":{"kind":"missing_import","name":"i".repeat(n)}});
        assert!(decode::<HostMessage>(&raw(&import(MAX_IMPORT_NAME))).is_ok());
        assert!(decode::<HostMessage>(&raw(&import(MAX_IMPORT_NAME + 1))).is_err());
        let runtime = |n: usize| {
            json!({"t":"ready","protocol":PROTOCOL,"runtime":{"name":"r".repeat(n),"version":"1"},
            "sandbox":{"seccomp":true,"namespaces":true,"landlock":true}})
        };
        assert!(decode::<HostMessage>(&raw(&runtime(MAX_RUNTIME_TEXT))).is_ok());
        assert!(decode::<HostMessage>(&raw(&runtime(MAX_RUNTIME_TEXT + 1))).is_err());
        let error = |n: usize| {
            json!({"t":"deliver","instance":1,"delivery":{"d":"reply","call":1,
            "result":{"err":{"code":400,"detail":"d".repeat(n)}}}})
        };
        assert!(decode::<BrowserMessage>(&raw(&error(MAX_ERROR_DETAIL))).is_ok());
        assert!(decode::<BrowserMessage>(&raw(&error(MAX_ERROR_DETAIL + 1))).is_err());
    }

    #[test]
    fn answers_carrying_values_are_held_to_their_limits() {
        let reply = |response: serde_json::Value| {
            json!({"t":"deliver","instance":1,"delivery":{"d":"reply","call":1,
                "result":{"ok":response}}})
        };
        let decodes =
            |response: serde_json::Value| decode::<BrowserMessage>(&raw(&reply(response))).is_ok();
        // Stored values are strict JSON like every free-form value.
        assert!(decodes(json!({"res":"value","value":{"a":[1,null,"x"]}})));
        assert!(decodes(json!({"res":"value","value":null})));
        assert!(!decodes(json!({"res":"value"})));
        let duplicate = r#"{"t":"deliver","instance":1,"delivery":{"d":"reply","call":1,
            "result":{"ok":{"res":"value","value":{"a":1,"a":2}}}}}"#;
        assert!(decode::<BrowserMessage>(&raw_text(duplicate)).is_err());
        let deep = (0..=MAX_JSON_DEPTH).fold(json!(1), |v, _| json!([v]));
        assert!(!decodes(json!({"res":"value","value":deep})));
        assert!(!decodes(
            json!({"res":"config","config":9_007_199_254_740_992u64})
        ));
        // Keys: at most one storage list, each a storage key.
        let keys = |n: usize, key: &str| json!({"res":"keys","keys":vec![key; n],"more":false});
        assert!(decodes(keys(MAX_STORAGE_LIST as usize, "k")));
        assert!(!decodes(keys(MAX_STORAGE_LIST as usize + 1, "k")));
        for bad in ["", "a b", "a\\b", "é", &"k".repeat(129)] {
            assert!(!decodes(keys(1, bad)), "{bad:?}");
        }
        // Tabs: at most the listed limit; a location keeps its field limits.
        let tab = |url: &str| {
            json!({"tab":1,"workspace":1,"group":null,"active":true,"pinned":false,
                "muted":false,"audible":false,"sleeping":false,
                "location":{"origin":null,"url":url,"title":null}})
        };
        let tabs =
            |n: usize| json!({"res":"tabs","tabs":vec![tab("https://a.example/"); n],"more":true});
        assert!(decodes(tabs(MAX_LISTED_TABS)));
        assert!(!decodes(tabs(MAX_LISTED_TABS + 1)));
        let long = format!("https://a.example/{}", "p".repeat(MAX_URL));
        assert!(!decodes(json!({"res":"tab","tab":tab(&long)})));
        let without_location = {
            let mut t = tab("https://a.example/");
            t.as_object_mut().unwrap().remove("location");
            t
        };
        assert!(!decodes(json!({"res":"tab","tab":without_location})));
        // Usage counts are 53-bit integers; ids are u32.
        assert!(!decodes(
            json!({"res":"usage","bytes":-1,"keys":0,"quota_bytes":1,"max_keys":1})
        ));
        assert!(!decodes(json!({"res":"created","id":4_294_967_296u64})));
        assert!(!decodes(json!({"res":"opened","tab":"7"})));
        let names = |n: usize| {
            json!({"res":"workspaces","workspaces":[{"workspace":1,"name":"n".repeat(n),
                "icon":"home","color":"blue","active":false}]})
        };
        assert!(decodes(names(MAX_NAME)));
        assert!(!decodes(names(MAX_NAME + 1)));
    }

    #[test]
    fn an_events_delivery_holds_at_most_64_events() {
        let events = |n: usize| {
            json!({"t":"deliver","instance":1,"delivery":{"d":"events","batch":1,
                "events":vec![json!({"kind":"tab.closed","tab":1}); n]}})
        };
        assert!(decode::<BrowserMessage>(&raw(&events(MAX_EVENTS))).is_ok());
        assert!(decode::<BrowserMessage>(&raw(&events(MAX_EVENTS + 1))).is_err());
    }

    #[test]
    fn statuses_must_be_http_statuses() {
        for (status, ok) in [(99u16, false), (100, true), (599, true), (600, false)] {
            let data = BrowserMessage::Deliver {
                instance: 1,
                delivery: Delivery::Data {
                    source: key("s"),
                    status,
                    body: samples::json(),
                },
                attachment: None,
            };
            assert_eq!(violation_of(&data).is_none(), ok, "{status}");
            let reply = BrowserMessage::Deliver {
                instance: 1,
                delivery: Delivery::Reply {
                    call: 1,
                    result: CallResult::Ok(Response::NetResponse {
                        status,
                        headers: Default::default(),
                    }),
                },
                attachment: None,
            };
            assert_eq!(violation_of(&reply).is_none(), ok, "{status}");
        }
    }

    #[test]
    fn a_component_action_names_one_widget_or_one_modal() {
        let action = |widget: bool, instance: bool, modal: bool| BrowserMessage::Deliver {
            instance: 1,
            delivery: Delivery::ComponentAction {
                widget: widget.then(samples::widget),
                instance_key: instance.then(samples::instance_key),
                modal: modal.then(|| key("m")),
                key: key("k"),
                value: ComponentValue::Press,
                clipboard: None,
                gesture: token(),
            },
            attachment: None,
        };
        assert_eq!(violation_of(&action(true, false, false)), None);
        assert_eq!(violation_of(&action(true, true, false)), None);
        assert_eq!(violation_of(&action(false, false, true)), None);
        for (w, i, m) in [
            (false, false, false),
            (true, false, true),
            (false, true, true),
            (false, true, false),
        ] {
            assert!(violation_of(&action(w, i, m)).is_some(), "{w} {i} {m}");
        }
    }

    #[test]
    fn error_codes_travel_as_their_numbers_and_unknown_ones_are_refused() {
        for &code in ErrorCode::ALL {
            let error = Error {
                code,
                detail: text(""),
            };
            let json = serde_json::to_value(&error).unwrap();
            assert_eq!(json["code"], code.code());
            assert_eq!(serde_json::from_value::<Error>(json).unwrap(), error);
            assert_eq!(ErrorCode::from_code(code.code()), Some(code));
        }
        for bad in [
            json!(418),
            json!(0),
            json!(-400),
            json!("400"),
            json!(400.0),
            json!(65936),
        ] {
            let json = json!({"code": bad, "detail": ""});
            assert!(serde_json::from_value::<Error>(json).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_host_message_but_two_names_its_instance() {
        for (message, _) in host_messages() {
            let expected = !matches!(
                message,
                HostMessage::Ready { .. } | HostMessage::Pong { .. }
            );
            assert_eq!(message.instance().is_some(), expected, "{message:?}");
        }
    }

    #[test]
    fn invalid_utf8_in_a_message_is_a_violation() {
        let mut body = br#"{"t":"log","instance":1,"level":"info","text":"ab"}"#.to_vec();
        let at = body.len() - 3;
        body[at] = 0xff;
        let mut frame = (body.len() as u32 + 4).to_le_bytes().to_vec();
        frame.extend_from_slice(&[1, 0, 0, 0]);
        frame.extend_from_slice(&body);
        assert!(matches!(
            decode::<HostMessage>(&frame),
            Err(Violation::Json(_))
        ));
    }
}
