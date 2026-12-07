//! Deliveries: what the browser hands an instance, one invocation of the guest's
//! `nl_handle` each (`docs/plugins/ipc.md`, section 4.3), and `Start`, what
//! `nl_start` receives (`docs/plugins/host-api.md`, section 2).
//!
//! Both are built by the browser, travel inside browser messages and reach the guest
//! unchanged, so the guest's SDK decodes them with these same types.

use crate::events::Event;
use crate::json::{Json, u53};
use crate::limits::{
    MAX_DIALOG_TEXT, MAX_DROPPED_TABS, MAX_EVENTS, MAX_FILE_NAME, MAX_FRAME_ID, MAX_GRANTED,
    MAX_INPUT_TEXT, MAX_OMNIBOX_TEXT, MAX_PAGE_MESSAGE, MAX_PLACED_WIDGETS, MAX_SELECTION_TEXT,
    MAX_URL,
};
use crate::names::{CapabilityName, InstanceKey, Key, Locale, Placement, Token, WidgetId};
use crate::request::CallResult;
use crate::text::{List, Text};
use crate::{CallId, TabId, kinds};
use serde::{Deserialize, Serialize};

/// One invocation of the guest's `handle` export.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "d", rename_all = "snake_case", deny_unknown_fields)]
pub enum Delivery {
    /// Events from the bus, already redacted for the plugin's grants. The next batch
    /// waits for the plugin's `ack` of this one.
    Events {
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        batch: u64,
        events: List<Event, MAX_EVENTS>,
    },
    /// The answer to a request.
    Reply { call: CallId, result: CallResult },
    /// A menu entry, hotkey, gesture or button bound to one of the plugin's commands.
    Command {
        command: Key,
        /// Only the gesture-scoped fields the entry declared it receives.
        context: CommandContext,
        gesture: Token,
    },
    /// A control in one of the plugin's widgets, its modal or its menu. Exactly one of
    /// `widget` (with `instance_key` for one placed copy) and `modal` says where.
    ComponentAction {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        widget: Option<WidgetId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        instance_key: Option<InstanceKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        modal: Option<Key>,
        key: Key,
        value: ComponentValue,
        /// Clipboard text, read by the browser's page inside the click on a control
        /// declared with `"clipboard": "read"`, for plugins holding `clipboard.read`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        clipboard: Option<Text<{ crate::limits::MAX_CLIPBOARD_TEXT }>>,
        gesture: Token,
    },
    /// A timer the plugin set fired.
    Timer { timer: Key },
    /// A declarative data source of a logic widget refreshed: the HTTP status and the
    /// response as JSON.
    Data {
        source: Key,
        status: u16,
        body: Json,
    },
    /// A modal the plugin opened closed.
    ModalClosed { modal: Key, reason: ModalClosed },
    /// A part of a streamed `net_fetch` response. The bytes are the message's
    /// attachment (none for an empty last part); `done` marks the last part.
    NetChunk {
        call: CallId,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        seq: u64,
        done: bool,
    },
    /// Address bar input for the plugin: the text after its keyword or prefix, or
    /// the whole input in live mode (ADR 0075). `input` numbers the input so the
    /// plugin's suggestions can name what they answer.
    OmniboxInput {
        input: u32,
        text: Text<MAX_OMNIBOX_TEXT>,
        /// How the input reached the plugin; absent in messages from browsers that
        /// had only keyword mode, which decode as [`OmniboxMode::Keyword`].
        #[serde(default)]
        #[cfg_attr(any(test, feature = "ts"), ts(as = "Option<OmniboxMode>", optional))]
        mode: OmniboxMode,
    },
    /// A message from one of the plugin's content scripts: the tab, the frame (to
    /// answer with `page_post`) and the committed origin of the document it runs in,
    /// as the browser knows them, never as the page says.
    PageMessage {
        tab: TabId,
        frame: Text<MAX_FRAME_ID>,
        origin: Text<MAX_URL>,
        data: Text<MAX_PAGE_MESSAGE>,
    },
    /// A notification of the plugin's agent session.
    Automation {
        session: Token,
        event: AutomationEvent,
    },
    /// A placed copy of one of the plugin's widgets changed.
    Widget {
        widget: WidgetId,
        instance_key: InstanceKey,
        event: WidgetEvent,
    },
    /// The user changed the plugin's configuration; the new values.
    ConfigChanged { config: Json },
    /// The user changed the plugin's grants; the capabilities it holds now.
    GrantsChanged {
        granted: List<CapabilityName, MAX_GRANTED>,
    },
}

kinds! {
    /// The kind of a [`Delivery`], as `trap` and `busy` messages name it.
    #[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
    DeliveryKind {
        Events = "events",
        Reply = "reply",
        Command = "command",
        ComponentAction = "component_action",
        Timer = "timer",
        Data = "data",
        ModalClosed = "modal_closed",
        NetChunk = "net_chunk",
        OmniboxInput = "omnibox_input",
        PageMessage = "page_message",
        Automation = "automation",
        Widget = "widget",
        ConfigChanged = "config_changed",
        GrantsChanged = "grants_changed",
    }
}

impl Delivery {
    pub fn kind(&self) -> DeliveryKind {
        match self {
            Delivery::Events { .. } => DeliveryKind::Events,
            Delivery::Reply { .. } => DeliveryKind::Reply,
            Delivery::Command { .. } => DeliveryKind::Command,
            Delivery::ComponentAction { .. } => DeliveryKind::ComponentAction,
            Delivery::Timer { .. } => DeliveryKind::Timer,
            Delivery::Data { .. } => DeliveryKind::Data,
            Delivery::ModalClosed { .. } => DeliveryKind::ModalClosed,
            Delivery::NetChunk { .. } => DeliveryKind::NetChunk,
            Delivery::OmniboxInput { .. } => DeliveryKind::OmniboxInput,
            Delivery::PageMessage { .. } => DeliveryKind::PageMessage,
            Delivery::Automation { .. } => DeliveryKind::Automation,
            Delivery::Widget { .. } => DeliveryKind::Widget,
            Delivery::ConfigChanged { .. } => DeliveryKind::ConfigChanged,
            Delivery::GrantsChanged { .. } => DeliveryKind::GrantsChanged,
        }
    }

    /// The rules beyond decoding; a breach in a browser message is a protocol violation.
    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            Delivery::Reply { result, .. } => result.check(),
            Delivery::Data { status, .. } if !(100..=599).contains(status) => {
                Err(format!("data status {status} is not an HTTP status"))
            }
            Delivery::ComponentAction {
                widget,
                instance_key,
                modal,
                ..
            } => match (widget, instance_key, modal) {
                (Some(_), _, None) | (None, None, Some(_)) => Ok(()),
                _ => Err("a component action names exactly one widget or modal".into()),
            },
            _ => Ok(()),
        }
    }
}

/// The gesture-scoped fields a command receives: only those its entry declared in
/// `receives` (events-and-contributions, section 2.2), each absent otherwise.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct CommandContext {
    #[serde(rename = "link.url", default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub link_url: Option<Text<MAX_URL>>,
    #[serde(
        rename = "selection.text",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub selection_text: Option<Text<MAX_SELECTION_TEXT>>,
    #[serde(rename = "page.url", default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub page_url: Option<Text<MAX_URL>>,
    #[serde(rename = "tab.id", default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub tab_id: Option<TabId>,
    #[serde(rename = "image.url", default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub image_url: Option<Text<MAX_URL>>,
}

/// What a control sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum ComponentValue {
    /// A button or menu item was used.
    Press,
    /// A switch's new state.
    Toggle(bool),
    /// The option chosen in a `select`.
    Select(Key),
    /// The text of a `text_input`.
    Text(Text<MAX_INPUT_TEXT>),
    /// Tabs dropped on a control that accepts them (components, section 4).
    Tabs(List<TabId, MAX_DROPPED_TABS>),
}

/// How address bar input reached a plugin (ADR 0075).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum OmniboxMode {
    /// The user typed the plugin's keyword and a space; the text after them.
    #[default]
    Keyword,
    /// The input started with the plugin's prefix character; the text after it.
    Prefix,
    /// The whole input, for a plugin holding `omnibox.suggest`.
    Live,
}

/// Why a plugin's modal closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum ModalClosed {
    /// A control in it closed it, or the plugin did.
    Action,
    /// The user dismissed it (Escape, close button, click outside, tab switch).
    Dismissed,
    /// Another modal took its place.
    Replaced,
}

/// A notification of an agent session (automation, sections 2, 3, 7 and 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutomationEvent {
    SessionStopped {
        by: StoppedBy,
    },
    /// The tab's page left the session's sites; operations on it fail until it returns.
    TabParked {
        tab: TabId,
    },
    TabResumed {
        tab: TabId,
    },
    /// The user took over the tab; operations on it fail until the user resumes.
    Takeover {
        tab: TabId,
    },
    TabClosed {
        tab: TabId,
    },
    /// A download from an agent tab finished: its file name (never a path) and size.
    DownloadFinished {
        tab: TabId,
        name: Text<MAX_FILE_NAME>,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        size: u64,
    },
    /// A page asked for files; how many the user chose (never names or contents).
    FileChooser {
        tab: TabId,
        files: u32,
    },
    /// A page dialog, with the start of its text.
    Dialog {
        tab: TabId,
        dialog: DialogKind,
        text: Text<MAX_DIALOG_TEXT>,
    },
}

/// Who ended an agent session (automation, section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum StoppedBy {
    Plugin,
    User,
    /// The grant was revoked.
    Revoked,
    /// The plugin was unloaded.
    Unloaded,
    /// The plugin failed.
    Failed,
    /// The browser is shutting down.
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum DialogKind {
    Alert,
    Confirm,
    Prompt,
    Beforeunload,
}

/// What happened to a placed copy of a widget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WidgetEvent {
    Placed {},
    Removed {},
    Resized { size: SizeClass },
    Shown {},
    Hidden {},
}

/// A widget size (widgets, section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
pub enum SizeClass {
    #[serde(rename = "icon")]
    Icon,
    #[serde(rename = "chip")]
    Chip,
    #[serde(rename = "row")]
    Row,
    #[serde(rename = "s")]
    Small,
    #[serde(rename = "m")]
    Medium,
    #[serde(rename = "l")]
    Large,
    #[serde(rename = "panel")]
    Panel,
    #[serde(rename = "1x1")]
    Grid1x1,
    #[serde(rename = "2x1")]
    Grid2x1,
    #[serde(rename = "2x2")]
    Grid2x2,
    #[serde(rename = "float-s")]
    FloatSmall,
    #[serde(rename = "float-m")]
    FloatMedium,
    /// The whole new tab page, drawn by the plugin that replaces it.
    #[serde(rename = "page")]
    Page,
}

/// What an instance may do and how the browser looks, passed to `nl_start`
/// (host-api, section 2). It carries no plugin id, path, user name or browsing data.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Start {
    /// The plugin API version the manifest declared.
    pub api: u32,
    /// The capabilities granted now.
    pub granted: List<CapabilityName, MAX_GRANTED>,
    /// The plugin's configuration values.
    pub config: Json,
    /// Its placed widget copies.
    pub widgets: List<PlacedWidget, MAX_PLACED_WIDGETS>,
    pub theme: Theme,
    pub reduced_motion: bool,
    /// The interface's language.
    pub locale: Locale,
    /// What woke the plugin.
    pub reason: WakeReason,
}

/// A placed copy of one of the plugin's widgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct PlacedWidget {
    pub widget: WidgetId,
    pub instance_key: InstanceKey,
    pub placement: Placement,
    pub size: SizeClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Light,
    Dark,
}

/// What loaded an unloaded plugin (process-model, section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum WakeReason {
    /// A subscribed event with `wake: true`.
    Event,
    Command,
    ComponentAction,
    Timer,
    /// A data result for a logic widget.
    Data,
    /// The start of an agent session.
    Automation,
    /// A message from one of its content scripts.
    PageMessage,
    /// What the user typed after its address-bar keyword.
    OmniboxInput,
    /// A placed copy of one of its logic widgets has no tree yet: the browser keeps no
    /// tree across restarts, so the plugin renders it (`start.widgets` lists it).
    Widget,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn omnibox(value: serde_json::Value) -> Result<Delivery, serde_json::Error> {
        serde_json::from_value(value)
    }

    #[test]
    fn omnibox_input_names_its_mode_and_defaults_to_keyword() {
        for (name, mode) in [
            ("keyword", OmniboxMode::Keyword),
            ("prefix", OmniboxMode::Prefix),
            ("live", OmniboxMode::Live),
        ] {
            let delivery =
                omnibox(json!({"d": "omnibox_input", "input": 3, "text": "2+2", "mode": name}))
                    .unwrap();
            assert!(
                matches!(delivery, Delivery::OmniboxInput { mode: m, .. } if m == mode),
                "{name}"
            );
            assert_eq!(
                serde_json::to_value(&delivery).unwrap()["mode"],
                json!(name)
            );
        }
        let old = omnibox(json!({"d": "omnibox_input", "input": 3, "text": "2+2"})).unwrap();
        assert!(matches!(
            old,
            Delivery::OmniboxInput {
                mode: OmniboxMode::Keyword,
                ..
            }
        ));
        for bad in [
            json!("Live"),
            json!("all"),
            json!(""),
            json!(1),
            json!(null),
        ] {
            assert!(
                omnibox(
                    json!({"d": "omnibox_input", "input": 3, "text": "x", "mode": bad.clone()})
                )
                .is_err(),
                "{bad}"
            );
        }
    }
}
