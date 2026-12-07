//! One value of every message, delivery, request and response variant, for the tests.
//!
//! Each list is in declaration order and checked against its kind's `ALL`, so a new
//! variant without a sample fails the tests. Free-form JSON values are scalars here, so
//! that tests which add a field to every object in a message only meet objects whose
//! fields are fixed.

use crate::codec::Attachment;
use crate::delivery::{
    AutomationEvent, CommandContext, ComponentValue, Delivery, DialogKind, ModalClosed,
    OmniboxMode, PlacedWidget, SizeClass, Start, StoppedBy, Theme, WakeReason, WidgetEvent,
};
use crate::events::samples::sample_events;
use crate::json::Json;
use crate::messages::{
    BrowserMessage, HostLimits, HostMessage, LoadFailure, LogLevel, Running, Runtime, Sandbox,
    TrapKind, UnloadReason,
};
use crate::names::{
    CapabilityName, IconName, InstanceKey, Key, Locale, Placement, RowIcon, StorageKey, Token,
    WidgetId,
};
use crate::request::{
    CallResult, DownloadInfo, DownloadStatus, Error, ErrorCode, GroupInfo, HeaderName, HeaderValue,
    MenuAnchor, MenuItem, Method, ModalSize, NotifyAction, PluginRequest, Response, SuggestionRow,
    TabInfo, Tone, WorkspaceInfo,
};
use crate::text::{List, Text};
use crate::{events::EventKind, limits::PROTOCOL};

pub fn key(s: &str) -> Key {
    Key::new(s).unwrap()
}

pub fn token() -> Token {
    Token::new("gesture_TOKEN-0123456789").unwrap()
}

pub fn widget() -> WidgetId {
    WidgetId::new("clock").unwrap()
}

pub fn instance_key() -> InstanceKey {
    InstanceKey::new("Copy-1").unwrap()
}

pub fn text<const N: usize>(s: &str) -> Text<N> {
    Text::new(s).unwrap()
}

pub fn list<T, const N: usize>(items: Vec<T>) -> List<T, N> {
    List::new(items).unwrap()
}

pub fn capability(s: &str) -> CapabilityName {
    CapabilityName::new(s).unwrap()
}

pub fn header(name: &str, value: &str) -> (HeaderName, HeaderValue) {
    (
        HeaderName::new(name).unwrap(),
        HeaderValue::new(value).unwrap(),
    )
}

/// A scalar free-form value (see the module docs).
pub fn json() -> Json {
    Json::new(serde_json::json!("value")).unwrap()
}

pub fn start() -> Start {
    Start {
        api: 1,
        granted: list(vec![
            capability("tabs.read"),
            capability("net:api.example.org"),
        ]),
        config: json(),
        widgets: list(vec![PlacedWidget {
            widget: widget(),
            instance_key: instance_key(),
            placement: Placement::new("sidebar.top").unwrap(),
            size: SizeClass::Small,
        }]),
        theme: Theme::Dark,
        reduced_motion: false,
        locale: Locale::new("de-CH").unwrap(),
        reason: WakeReason::Command,
    }
}

/// One request of every kind, in declaration order.
pub fn requests() -> Vec<PluginRequest> {
    use PluginRequest as R;
    let menu_item = |k: &str| MenuItem {
        key: key(k),
        title: text("Item"),
        icon: Some(IconName::new("star").unwrap()),
        checked: Some(true),
        disabled: None,
        submenu: None,
    };
    let requests = vec![
        R::Ack { batch: 3 },
        R::EventsSet {
            kinds: list(vec![EventKind::TabCreated, EventKind::TabClosed]),
        },
        R::WidgetRender {
            widget: widget(),
            instance_key: Some(instance_key()),
            tree: json(),
        },
        R::WidgetPatch {
            widget: widget(),
            instance_key: None,
            patch: json(),
        },
        R::WidgetBadge {
            widget: widget(),
            instance_key: None,
            text: Some(text("12")),
            tone: Tone::Accent,
        },
        R::ModalOpen {
            modal: key("ask"),
            tree: json(),
            size: ModalSize::Medium,
            gesture: token(),
        },
        R::ModalUpdate {
            modal: key("ask"),
            tree: json(),
        },
        R::ModalClose { modal: key("ask") },
        R::MenuOpen {
            anchor: MenuAnchor {
                widget: widget(),
                instance_key: Some(instance_key()),
                key: key("more"),
            },
            items: list(vec![
                menu_item("a"),
                MenuItem {
                    submenu: Some(list(vec![menu_item("b")])),
                    ..menu_item("c")
                },
            ]),
            gesture: token(),
        },
        R::StorageGet {
            key: StorageKey::new("notes/1").unwrap(),
        },
        R::StorageSet {
            key: StorageKey::new("notes/1").unwrap(),
            value: json(),
        },
        R::StorageDelete {
            key: StorageKey::new("notes/1").unwrap(),
        },
        R::StorageList {
            prefix: Some(StorageKey::new("notes/").unwrap()),
            after: Some(StorageKey::new("notes/1").unwrap()),
            limit: 100,
        },
        R::StorageUsage {},
        R::ConfigGet {},
        R::TimerSet {
            timer: key("tick"),
            after_ms: 60_000,
            every_ms: Some(60_000),
        },
        R::TimerClear { timer: key("tick") },
        R::CapabilityRequest {
            capability: capability("tabs.urls"),
            gesture: token(),
        },
        R::SettingsOpen { gesture: token() },
        R::Notify {
            text: text("Done"),
            actions: Some(list(vec![NotifyAction {
                command: key("open"),
                title: text("Open"),
            }])),
        },
        R::TabsList {
            workspace: Some(1),
            after: Some(4),
        },
        R::TabGet { tab: 7 },
        R::TabOpen {
            url: text("https://example.org/"),
            workspace: None,
            background: true,
        },
        R::TabClose { tab: 7 },
        R::TabActivate { tab: 7 },
        R::TabMove {
            tab: 7,
            before: Some(8),
            workspace: 1,
            group: Some(2),
        },
        R::TabPin {
            tab: 7,
            pinned: true,
        },
        R::TabMute {
            tab: 7,
            muted: false,
        },
        R::WorkspacesList {},
        R::GroupsList {},
        R::WorkspaceCreate { name: text("Work") },
        R::WorkspaceRename {
            workspace: 1,
            name: text("Home"),
        },
        R::WorkspaceStyle {
            workspace: 1,
            icon: IconName::new("home").unwrap(),
            color: IconName::new("blue").unwrap(),
        },
        R::GroupCreate { tab: 7 },
        R::GroupRename {
            group: 2,
            name: text("News"),
        },
        R::GroupRecolour {
            group: 2,
            color: IconName::new("red").unwrap(),
        },
        R::DownloadsList {},
        R::HistoryQuery {
            text: Some(text("rust")),
            limit: 20,
        },
        R::ShieldPage { tab: 7 },
        R::ClipboardWrite {
            text: text("copied"),
            gesture: token(),
        },
        R::PageSnapshot {
            tab: 7,
            gesture: token(),
        },
        R::ThemeApply {
            theme: text("org.example.dusk.night"),
        },
        R::PagePost {
            tab: 7,
            frame: Some(text("8E3C1F0A9B2D4E5F6A7B8C9D0E1F2A3B")),
            data: text("{\"words\":12}"),
        },
        R::OmniboxSuggestions {
            input: 4,
            rows: list(vec![
                SuggestionRow {
                    title: text("Run"),
                    detail: Some(text("now")),
                    icon: None,
                    score: Some(90),
                    key: Some(key("run")),
                    url: None,
                },
                SuggestionRow {
                    title: text("Docs"),
                    detail: None,
                    icon: Some(RowIcon::new("icons/book.png").unwrap()),
                    score: None,
                    key: None,
                    url: Some(text("https://docs.example.org/")),
                },
            ]),
        },
        R::NetFetch {
            url: text("https://api.example.org/v1/weather?city=Oslo"),
            method: Method::Post,
            headers: list(vec![header("accept", "application/json")]),
            stream: true,
        },
        R::NetCancel { call: 12 },
    ];
    let kinds: Vec<_> = requests.iter().map(PluginRequest::kind).collect();
    assert_eq!(kinds, crate::request::RequestKind::ALL);
    requests
}

/// A tab whose location carries every field.
pub fn tab_info() -> TabInfo {
    TabInfo {
        tab: 7,
        workspace: 1,
        group: Some(3),
        active: false,
        pinned: true,
        muted: false,
        audible: true,
        sleeping: false,
        location: crate::events::Location::of("https://example.org/a?b=c", "Example"),
    }
}

/// One response of every kind, in declaration order.
pub fn responses() -> Vec<Response> {
    let responses = vec![
        Response::Done {},
        Response::NetResponse {
            status: 200,
            headers: list(vec![header("content-type", "application/json")]),
        },
        Response::Value { value: json() },
        Response::Config { config: json() },
        Response::Keys {
            keys: list(vec![
                StorageKey::new("notes/1").unwrap(),
                StorageKey::new("notes/2").unwrap(),
            ]),
            more: true,
        },
        Response::Usage {
            bytes: 2_048,
            keys: 2,
            quota_bytes: 1024 * 1024,
            max_keys: 10_000,
        },
        Response::Tabs {
            tabs: list(vec![tab_info()]),
            more: false,
        },
        Response::Tab { tab: tab_info() },
        Response::Opened { tab: 8 },
        Response::Workspaces {
            workspaces: list(vec![WorkspaceInfo {
                workspace: 1,
                name: text("Work"),
                icon: text("home"),
                color: text("blue"),
                active: true,
            }]),
        },
        Response::Groups {
            groups: list(vec![GroupInfo {
                group: 3,
                workspace: 1,
                name: text("Reading"),
                color: text("green"),
                collapsed: false,
            }]),
        },
        Response::Created { id: 5 },
        Response::Downloads {
            downloads: list(vec![DownloadInfo {
                download: 2,
                name: text("report.pdf"),
                state: DownloadStatus::Running,
                received: 1_024,
                total: -1,
                origin: Some(text("https://example.org")),
            }]),
        },
    ];
    let kinds: Vec<_> = responses.iter().map(Response::kind).collect();
    assert_eq!(kinds, crate::request::ResponseKind::ALL);
    responses
}

/// One delivery of every kind, in declaration order.
pub fn deliveries() -> Vec<Delivery> {
    let deliveries = vec![
        Delivery::Events {
            batch: 9,
            events: list(sample_events()),
        },
        Delivery::Reply {
            call: 12,
            result: CallResult::Ok(Response::Done {}),
        },
        Delivery::Command {
            command: key("save-for-later"),
            context: CommandContext {
                link_url: Some(text("https://example.org/a")),
                selection_text: Some(text("selected")),
                page_url: Some(text("https://example.org/")),
                tab_id: Some(7),
                image_url: Some(text("https://example.org/i.png")),
            },
            gesture: token(),
        },
        Delivery::ComponentAction {
            widget: Some(widget()),
            instance_key: Some(instance_key()),
            modal: None,
            key: key("go"),
            value: ComponentValue::Toggle(true),
            clipboard: Some(text("pasted")),
            gesture: token(),
        },
        Delivery::Timer { timer: key("tick") },
        Delivery::Data {
            source: key("current"),
            status: 200,
            body: json(),
        },
        Delivery::ModalClosed {
            modal: key("ask"),
            reason: ModalClosed::Dismissed,
        },
        Delivery::NetChunk {
            call: 12,
            seq: 0,
            done: false,
        },
        Delivery::OmniboxInput {
            input: 4,
            text: text("weather oslo"),
            mode: OmniboxMode::Prefix,
        },
        Delivery::PageMessage {
            tab: 7,
            frame: text("8E3C1F0A9B2D4E5F6A7B8C9D0E1F2A3B"),
            origin: text("https://mail.example"),
            data: text("{\"selected\":\"bonjour\"}"),
        },
        Delivery::Automation {
            session: token(),
            event: AutomationEvent::Dialog {
                tab: 7,
                dialog: DialogKind::Confirm,
                text: text("Leave?"),
            },
        },
        Delivery::Widget {
            widget: widget(),
            instance_key: instance_key(),
            event: WidgetEvent::Resized {
                size: SizeClass::Grid2x1,
            },
        },
        Delivery::ConfigChanged { config: json() },
        Delivery::GrantsChanged {
            granted: list(vec![capability("notify")]),
        },
    ];
    let kinds: Vec<_> = deliveries.iter().map(Delivery::kind).collect();
    assert_eq!(kinds, crate::delivery::DeliveryKind::ALL);
    deliveries
}

/// The other forms of the nested enums, each in a delivery.
pub fn more_deliveries() -> Vec<Delivery> {
    let mut out = Vec::new();
    for value in [
        ComponentValue::Press,
        ComponentValue::Select(key("b")),
        ComponentValue::Text(text("typed")),
        ComponentValue::Tabs(list(vec![1, 2])),
    ] {
        out.push(Delivery::ComponentAction {
            widget: None,
            instance_key: None,
            modal: Some(key("ask")),
            key: key("field"),
            value,
            clipboard: None,
            gesture: token(),
        });
    }
    for by in [
        StoppedBy::Plugin,
        StoppedBy::User,
        StoppedBy::Revoked,
        StoppedBy::Unloaded,
        StoppedBy::Failed,
        StoppedBy::Shutdown,
    ] {
        out.push(Delivery::Automation {
            session: token(),
            event: AutomationEvent::SessionStopped { by },
        });
    }
    for event in [
        AutomationEvent::TabParked { tab: 1 },
        AutomationEvent::TabResumed { tab: 1 },
        AutomationEvent::Takeover { tab: 1 },
        AutomationEvent::TabClosed { tab: 1 },
        AutomationEvent::DownloadFinished {
            tab: 1,
            name: text("a.pdf"),
            size: 1024,
        },
        AutomationEvent::FileChooser { tab: 1, files: 2 },
    ] {
        out.push(Delivery::Automation {
            session: token(),
            event,
        });
    }
    for event in [
        WidgetEvent::Placed {},
        WidgetEvent::Removed {},
        WidgetEvent::Shown {},
        WidgetEvent::Hidden {},
    ] {
        out.push(Delivery::Widget {
            widget: widget(),
            instance_key: instance_key(),
            event,
        });
    }
    for &code in ErrorCode::ALL {
        out.push(Delivery::Reply {
            call: 1,
            result: CallResult::Err(Error {
                code,
                detail: text("detail"),
            }),
        });
    }
    out
}

/// One browser message of every kind, then every delivery in a `deliver`, each with the
/// attachment it carries.
pub fn browser_messages() -> Vec<(BrowserMessage, Option<Vec<u8>>)> {
    let module = b"\0asm\x01\0\0\0".to_vec();
    let mut out = vec![
        (
            BrowserMessage::Init {
                protocol: PROTOCOL,
                limits: HostLimits {
                    inbox: 64,
                    workers: 2,
                    max_instances: None,
                },
                fuel_per_ms_hint: 10_000,
            },
            None,
        ),
        (
            BrowserMessage::Load {
                instance: 7,
                memory_mib: 16,
                fuel: 1_000_000,
                start: start(),
                attachment: Attachment::of(&module).unwrap(),
            },
            Some(module),
        ),
        (
            BrowserMessage::Deliver {
                instance: 7,
                delivery: Delivery::Timer { timer: key("tick") },
                attachment: None,
            },
            None,
        ),
        (
            BrowserMessage::Unload {
                instance: 7,
                reason: UnloadReason::Idle,
            },
            None,
        ),
        (BrowserMessage::Ping { seq: 5 }, None),
        (BrowserMessage::Shutdown {}, None),
    ];
    let kinds: Vec<_> = out.iter().map(|(m, _)| m.kind()).collect();
    assert_eq!(kinds, crate::messages::BrowserMessageKind::ALL);
    for delivery in deliveries().into_iter().chain(more_deliveries()) {
        out.push((
            BrowserMessage::Deliver {
                instance: 7,
                delivery,
                attachment: None,
            },
            None,
        ));
    }
    for response in responses() {
        out.push((
            BrowserMessage::Deliver {
                instance: 7,
                delivery: Delivery::Reply {
                    call: 12,
                    result: CallResult::Ok(response),
                },
                attachment: None,
            },
            None,
        ));
    }
    let body = b"{\"temp\":3}".to_vec();
    out.push((
        BrowserMessage::Deliver {
            instance: 7,
            delivery: Delivery::Reply {
                call: 12,
                result: CallResult::Ok(Response::NetResponse {
                    status: 200,
                    headers: List::default(),
                }),
            },
            attachment: Attachment::of(&body),
        },
        Some(body),
    ));
    let chunk = b"data: {}\n\n".to_vec();
    out.push((
        BrowserMessage::Deliver {
            instance: 7,
            delivery: Delivery::NetChunk {
                call: 12,
                seq: 1,
                done: true,
            },
            attachment: Attachment::of(&chunk),
        },
        Some(chunk),
    ));
    out.push((
        BrowserMessage::Init {
            protocol: PROTOCOL,
            limits: HostLimits {
                inbox: 64,
                workers: 1,
                max_instances: Some(1),
            },
            fuel_per_ms_hint: 1,
        },
        None,
    ));
    for reason in [
        UnloadReason::Governor,
        UnloadReason::Disabled,
        UnloadReason::Revoked,
        UnloadReason::Uninstalled,
        UnloadReason::Failed,
    ] {
        out.push((
            BrowserMessage::Unload {
                instance: 1,
                reason,
            },
            None,
        ));
    }
    out
}

/// One host message of every kind, then every request in a `request`, each with the
/// attachment it carries.
pub fn host_messages() -> Vec<(HostMessage, Option<Vec<u8>>)> {
    let mut out = vec![
        (
            HostMessage::Ready {
                protocol: PROTOCOL,
                runtime: Runtime {
                    name: text("wasmi"),
                    version: text("0.40.0"),
                },
                sandbox: Sandbox {
                    seccomp: true,
                    namespaces: true,
                    landlock: false,
                },
            },
            None,
        ),
        (HostMessage::Loaded { instance: 7 }, None),
        (
            HostMessage::LoadFailed {
                instance: 7,
                reason: LoadFailure::MissingImport {
                    name: text("wasi_snapshot_preview1.fd_write"),
                },
            },
            None,
        ),
        (
            HostMessage::Request {
                instance: 7,
                call: 1,
                request: PluginRequest::ConfigGet {},
                attachment: None,
            },
            None,
        ),
        (
            HostMessage::Ack {
                instance: 7,
                batch: 9,
            },
            None,
        ),
        (
            HostMessage::Log {
                instance: 7,
                level: LogLevel::Warn,
                text: text("careful"),
            },
            None,
        ),
        (
            HostMessage::Trap {
                instance: 7,
                kind: TrapKind::Fuel,
                during: crate::delivery::DeliveryKind::Events,
            },
            None,
        ),
        (
            HostMessage::Usage {
                instance: 7,
                memory_bytes: 1 << 20,
                fuel_used: 12_345,
            },
            None,
        ),
        (
            HostMessage::Busy {
                instance: 7,
                delivery_kind: crate::delivery::DeliveryKind::Timer,
            },
            None,
        ),
        (
            HostMessage::Pong {
                seq: 5,
                running: list(vec![Some(Running { instance: 7, ms: 3 }), None]),
            },
            None,
        ),
    ];
    let kinds: Vec<_> = out.iter().map(|(m, _)| m.kind()).collect();
    assert_eq!(kinds, crate::messages::HostMessageKind::ALL);
    for (call, request) in requests().into_iter().enumerate() {
        out.push((
            HostMessage::Request {
                instance: 7,
                call: call as u32,
                request,
                attachment: None,
            },
            None,
        ));
    }
    let body = b"{\"q\":1}".to_vec();
    out.push((
        HostMessage::Request {
            instance: 7,
            call: 99,
            request: PluginRequest::NetFetch {
                url: text("https://api.example.org/v1"),
                method: Method::Put,
                headers: List::default(),
                stream: false,
            },
            attachment: Attachment::of(&body),
        },
        Some(body),
    ));
    for reason in [
        LoadFailure::InvalidModule {},
        LoadFailure::Memory {},
        LoadFailure::Trap {},
        LoadFailure::Fuel {},
    ] {
        out.push((
            HostMessage::LoadFailed {
                instance: 7,
                reason,
            },
            None,
        ));
    }
    out
}
