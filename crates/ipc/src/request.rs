//! Requests a guest sends, the answers it gets, and the errors in between
//! (`docs/plugins/host-api.md`, section 3; `docs/plugins/ipc.md`, section 4.4).
//!
//! A request decodes only if every field has its form and limit. [`PluginRequest::validate`]
//! then checks what each request means on its own (schemes, ranges, combinations of
//! fields), which the browser runs before the grant check. What depends on the
//! browser's state (grants, rates, whether a gesture token is fresh, whether a tab or
//! modal exists, whether an agent session is active) is the browser's to check later.

use crate::events::{EventKind, Location};
use crate::json::{Json, i53, opt_u53, u53};
use crate::limits::{
    DEFAULT_SUGGESTION_SCORE, MAX_FILE_NAME, MAX_FRAME_ID, MAX_LISTED_DOWNLOADS, MAX_PAGE_MESSAGE,
    MAX_SUGGESTION_SCORE,
};
use crate::limits::{
    MAX_BADGE, MAX_ERROR_DETAIL, MAX_HEADER_NAME, MAX_HEADER_VALUE, MAX_HISTORY_ROWS,
    MAX_HISTORY_TEXT, MAX_ICON_NAME, MAX_LISTED_GROUPS, MAX_LISTED_TABS, MAX_LISTED_WORKSPACES,
    MAX_MENU_ITEMS, MAX_MENU_TITLE, MAX_NAME, MAX_NOTIFY_ACTION_TITLE, MAX_NOTIFY_ACTIONS,
    MAX_NOTIFY_TEXT, MAX_REQUEST_HEADER_BYTES, MAX_REQUEST_HEADERS, MAX_RESPONSE_HEADERS,
    MAX_STORAGE_LIST, MAX_STORAGE_VALUE_BYTES, MAX_SUGGESTION_DETAIL, MAX_SUGGESTION_TITLE,
    MAX_SUGGESTIONS, MAX_THEME_ID, MAX_TREE_BYTES, MAX_URL, MIN_TIMER_MS,
};
use crate::names::{
    CapabilityName, IconName, InstanceKey, Key, RowIcon, StorageKey, Token, WidgetId,
};
use crate::text::{List, Text, is_plain};
use crate::url::parse_web_url;
use crate::{CallId, GroupId, TabId, WorkspaceId, kinds};
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// What `nl_send` queues: a guest's call and its request (host-api, section 1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct GuestCall {
    pub call: CallId,
    pub request: PluginRequest,
}

/// A guest's request (host-api, sections 3.1 to 3.3). The requests of the sensitive
/// capabilities (`automation_*`, `credentials_*`) are not defined yet and do not decode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "req", rename_all = "snake_case", deny_unknown_fields)]
pub enum PluginRequest {
    /// Acknowledges an event batch.
    Ack {
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        batch: u64,
    },
    /// The declared event kinds the plugin receives from now on; its other declared
    /// kinds are off.
    EventsSet {
        kinds: List<EventKind, { EventKind::COUNT }>,
    },
    /// A full component tree for a widget: every placed copy, or the one named.
    WidgetRender {
        widget: WidgetId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        instance_key: Option<InstanceKey>,
        /// Checked against the component vocabulary by the browser.
        tree: Json,
    },
    /// A keyed patch of the widget's last tree.
    WidgetPatch {
        widget: WidgetId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        instance_key: Option<InstanceKey>,
        patch: Json,
    },
    /// A badge on compact placements; no text removes it.
    WidgetBadge {
        widget: WidgetId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        instance_key: Option<InstanceKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        text: Option<Text<MAX_BADGE>>,
        tone: Tone,
    },
    ModalOpen {
        modal: Key,
        tree: Json,
        size: ModalSize,
        gesture: Token,
    },
    ModalUpdate {
        modal: Key,
        tree: Json,
    },
    ModalClose {
        modal: Key,
    },
    /// A popup menu anchored to one of the plugin's own controls.
    MenuOpen {
        anchor: MenuAnchor,
        items: List<MenuItem, MAX_MENU_ITEMS>,
        gesture: Token,
    },
    StorageGet {
        key: StorageKey,
    },
    StorageSet {
        key: StorageKey,
        value: Json,
    },
    StorageDelete {
        key: StorageKey,
    },
    /// Keys in order, starting after `after`, at most `limit`.
    StorageList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        prefix: Option<StorageKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        after: Option<StorageKey>,
        limit: u32,
    },
    StorageUsage {},
    ConfigGet {},
    TimerSet {
        timer: Key,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        after_ms: u64,
        #[serde(default, with = "opt_u53", skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number", optional))]
        every_ms: Option<u64>,
    },
    TimerClear {
        timer: Key,
    },
    /// Asks for an optional capability the manifest declares.
    CapabilityRequest {
        capability: CapabilityName,
        gesture: Token,
    },
    /// Opens the plugin's settings category.
    SettingsOpen {
        gesture: Token,
    },
    /// A status-area notice with the plugin's icon.
    Notify {
        text: Text<MAX_NOTIFY_TEXT>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        actions: Option<List<NotifyAction, MAX_NOTIFY_ACTIONS>>,
    },
    /// Tabs in order, of one workspace or all; starting after tab `after` when the last
    /// answer said there were `more`.
    TabsList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        workspace: Option<WorkspaceId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        after: Option<TabId>,
    },
    TabGet {
        tab: TabId,
    },
    TabOpen {
        url: Text<MAX_URL>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        workspace: Option<WorkspaceId>,
        background: bool,
    },
    TabClose {
        tab: TabId,
    },
    TabActivate {
        tab: TabId,
    },
    /// Moves the tab just before `before` (`None`: to the end) in `workspace`, into
    /// `group` or out of any.
    TabMove {
        tab: TabId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        before: Option<TabId>,
        workspace: WorkspaceId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        group: Option<GroupId>,
    },
    TabPin {
        tab: TabId,
        pinned: bool,
    },
    TabMute {
        tab: TabId,
        muted: bool,
    },
    WorkspacesList {},
    GroupsList {},
    WorkspaceCreate {
        name: Text<MAX_NAME>,
    },
    WorkspaceRename {
        workspace: WorkspaceId,
        name: Text<MAX_NAME>,
    },
    /// `icon` and `color` are names of the browser's sets (`home`, `blue`).
    WorkspaceStyle {
        workspace: WorkspaceId,
        icon: IconName,
        color: IconName,
    },
    /// Puts a tab in a new group of its own.
    GroupCreate {
        tab: TabId,
    },
    GroupRename {
        group: GroupId,
        name: Text<MAX_NAME>,
    },
    GroupRecolour {
        group: GroupId,
        color: IconName,
    },
    DownloadsList {},
    HistoryQuery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        text: Option<Text<MAX_HISTORY_TEXT>>,
        limit: u32,
    },
    ShieldPage {
        tab: TabId,
    },
    ClipboardWrite {
        text: Text<{ crate::limits::MAX_CLIPBOARD_TEXT }>,
        gesture: Token,
    },
    PageSnapshot {
        tab: TabId,
        gesture: Token,
    },
    /// Switches the browser to one of the plugin's own themes, by its id.
    ThemeApply {
        theme: Text<MAX_THEME_ID>,
    },
    /// Sends `data` to the plugin's content scripts in tab `tab`: in the frame `frame`
    /// names (as a `page_message` gave it), or in the top frame when it is absent.
    PagePost {
        tab: TabId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(any(test, feature = "ts"), ts(optional))]
        frame: Option<Text<MAX_FRAME_ID>>,
        data: Text<MAX_PAGE_MESSAGE>,
    },
    /// Rows answering the `omnibox_input` numbered `input`.
    OmniboxSuggestions {
        input: u32,
        rows: List<SuggestionRow, MAX_SUGGESTIONS>,
    },
    /// An HTTPS request made by the browser for the plugin. A body, when there is one,
    /// is the message's attachment.
    NetFetch {
        url: Text<MAX_URL>,
        method: Method,
        headers: List<Header, MAX_REQUEST_HEADERS>,
        /// Deliver the body as `net_chunk` deliveries; absent means no.
        #[serde(default)]
        stream: bool,
    },
    /// Aborts a fetch the plugin started.
    NetCancel {
        call: CallId,
    },
}

kinds! {
    /// The kind of a [`PluginRequest`].
    RequestKind {
        Ack = "ack",
        EventsSet = "events_set",
        WidgetRender = "widget_render",
        WidgetPatch = "widget_patch",
        WidgetBadge = "widget_badge",
        ModalOpen = "modal_open",
        ModalUpdate = "modal_update",
        ModalClose = "modal_close",
        MenuOpen = "menu_open",
        StorageGet = "storage_get",
        StorageSet = "storage_set",
        StorageDelete = "storage_delete",
        StorageList = "storage_list",
        StorageUsage = "storage_usage",
        ConfigGet = "config_get",
        TimerSet = "timer_set",
        TimerClear = "timer_clear",
        CapabilityRequest = "capability_request",
        SettingsOpen = "settings_open",
        Notify = "notify",
        TabsList = "tabs_list",
        TabGet = "tab_get",
        TabOpen = "tab_open",
        TabClose = "tab_close",
        TabActivate = "tab_activate",
        TabMove = "tab_move",
        TabPin = "tab_pin",
        TabMute = "tab_mute",
        WorkspacesList = "workspaces_list",
        GroupsList = "groups_list",
        WorkspaceCreate = "workspace_create",
        WorkspaceRename = "workspace_rename",
        WorkspaceStyle = "workspace_style",
        GroupCreate = "group_create",
        GroupRename = "group_rename",
        GroupRecolour = "group_recolour",
        DownloadsList = "downloads_list",
        HistoryQuery = "history_query",
        ShieldPage = "shield_page",
        ClipboardWrite = "clipboard_write",
        PageSnapshot = "page_snapshot",
        ThemeApply = "theme_apply",
        PagePost = "page_post",
        OmniboxSuggestions = "omnibox_suggestions",
        NetFetch = "net_fetch",
        NetCancel = "net_cancel",
    }
}

/// A semantic colour (components, section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Neutral,
    Accent,
    Positive,
    Warning,
    Danger,
}

/// A modal's size (components, section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum ModalSize {
    Small,
    Medium,
    Large,
}

/// The control a menu opens from: a key in a placed copy of one of the plugin's widgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct MenuAnchor {
    pub widget: WidgetId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub instance_key: Option<InstanceKey>,
    pub key: Key,
}

/// An entry of a plugin menu (components, section 6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct MenuItem {
    pub key: Key,
    pub title: Text<MAX_MENU_TITLE>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub icon: Option<IconName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub checked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub disabled: Option<bool>,
    /// One level of submenu; its items count towards the menu's limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub submenu: Option<List<MenuItem, MAX_MENU_ITEMS>>,
}

/// A button on a notice; using it runs the plugin's command of that name (a `command`
/// delivery, with a gesture token).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct NotifyAction {
    pub command: Key,
    pub title: Text<MAX_NOTIFY_ACTION_TITLE>,
}

/// A row of address-bar suggestions: choosing it runs the plugin's command with `key`,
/// or opens `url` (widgets, section 3.4). Exactly one of the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct SuggestionRow {
    pub title: Text<MAX_SUGGESTION_TITLE>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub detail: Option<Text<MAX_SUGGESTION_DETAIL>>,
    /// A name from the browser's icon set, or a PNG of the plugin's package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub icon: Option<RowIcon>,
    /// How likely the plugin thinks the row is the one wanted, 0 to
    /// [`MAX_SUGGESTION_SCORE`]; absent counts as [`DEFAULT_SUGGESTION_SCORE`]
    /// (ADR 0075). It orders rows, and never puts one above the browser's first row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub score: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub key: Option<Key>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "ts"), ts(optional))]
    pub url: Option<Text<MAX_URL>>,
}

impl SuggestionRow {
    /// The row's score, or [`DEFAULT_SUGGESTION_SCORE`] when it names none.
    pub fn score_or_default(&self) -> u8 {
        self.score.unwrap_or(DEFAULT_SUGGESTION_SCORE)
    }
}

/// The HTTP methods plugins may use (storage-and-network, section 2.2), written in
/// upper case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    /// Whether a request with this method may carry a body.
    pub fn has_body(self) -> bool {
        matches!(self, Method::Post | Method::Put | Method::Patch)
    }
}

crate::text::syntax_string!(
    /// An HTTP header name in lower case: 1 to 64 token characters (RFC 9110,
    /// section 5.6.2), no upper-case letters.
    HeaderName,
    "a lowercase HTTP header name",
    |s| {
        (1..=MAX_HEADER_NAME).contains(&s.len())
            && s.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b"!#$%&'*+-.^_`|~".contains(&b)
            })
    }
);

crate::text::syntax_string!(
    /// An HTTP header value: printable ASCII, spaces and tabs, at most 8 KiB, without
    /// leading or trailing whitespace.
    HeaderValue,
    "an HTTP header value of printable ASCII",
    |s| {
        s.len() <= MAX_HEADER_VALUE
            && s.bytes().all(|b| (0x20..=0x7e).contains(&b) || b == b'\t')
            && !s.starts_with([' ', '\t'])
            && !s.ends_with([' ', '\t'])
    }
);

/// A header as `[name, value]`.
pub type Header = (HeaderName, HeaderValue);

/// Request headers plugins may not set (storage-and-network, section 2.2); names are
/// lower case on the wire, so no other spelling exists.
pub const REFUSED_HEADERS: &[&str] = &[
    // The browser's client sends no cookies for plugins.
    "cookie",
    // Taken from the URL; a different value would split the request's meaning.
    "host",
    // Would let a plugin pass for a page of some site.
    "origin",
    "referer",
    // Request smuggling and connection control belong to the client.
    "connection",
    "upgrade",
    "te",
    "content-length",
    "transfer-encoding",
];

/// Header name prefixes plugins may not use: proxy credentials and the `sec-` headers
/// that only browsers set (storage-and-network, section 2.2).
pub const REFUSED_HEADER_PREFIXES: &[&str] = &["proxy-", "sec-"];

/// Why a request was refused before the browser looked at its grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// [`ErrorCode::Invalid`] or [`ErrorCode::TooLarge`].
    pub code: ErrorCode,
    /// Safe to show the plugin: it never repeats a value from the request.
    pub detail: &'static str,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.detail, self.code.code())
    }
}

impl std::error::Error for Refusal {}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        Error {
            code: refusal.code,
            detail: Text::truncated(refusal.detail),
        }
    }
}

fn invalid(detail: &'static str) -> Refusal {
    Refusal {
        code: ErrorCode::Invalid,
        detail,
    }
}

fn too_large(detail: &'static str) -> Refusal {
    Refusal {
        code: ErrorCode::TooLarge,
        detail,
    }
}

fn plain(text: &str, detail: &'static str) -> Result<(), Refusal> {
    if is_plain(text) {
        Ok(())
    } else {
        Err(invalid(detail))
    }
}

fn tree(tree: &Json) -> Result<(), Refusal> {
    if tree.serialized_len() > MAX_TREE_BYTES {
        return Err(too_large("component tree over 192 KiB"));
    }
    Ok(())
}

fn timer_ms(ms: u64) -> Result<(), Refusal> {
    if ms < MIN_TIMER_MS {
        return Err(invalid("timer shorter than 1 s"));
    }
    Ok(())
}

fn menu(items: &[MenuItem]) -> Result<(), Refusal> {
    let mut count = 0;
    let mut keys = BTreeSet::new();
    for item in items {
        count += 1;
        menu_item(item, &mut keys)?;
        if let Some(submenu) = &item.submenu {
            if submenu.is_empty() {
                return Err(invalid("empty submenu"));
            }
            for sub in submenu.iter() {
                count += 1;
                if sub.submenu.is_some() {
                    return Err(invalid("menus have one level of submenu"));
                }
                menu_item(sub, &mut keys)?;
            }
        }
    }
    if count == 0 {
        return Err(invalid("empty menu"));
    }
    if count > MAX_MENU_ITEMS {
        return Err(invalid("menu over 50 items"));
    }
    Ok(())
}

fn menu_item<'a>(item: &'a MenuItem, keys: &mut BTreeSet<&'a str>) -> Result<(), Refusal> {
    if item.title.is_empty() {
        return Err(invalid("empty menu item title"));
    }
    plain(&item.title, "menu item title is not plain text")?;
    if !keys.insert(item.key.as_str()) {
        return Err(invalid("menu item key used twice"));
    }
    Ok(())
}

fn headers(headers: &[Header]) -> Result<(), Refusal> {
    let mut names = BTreeSet::new();
    let mut bytes = 0;
    for (name, value) in headers {
        if REFUSED_HEADERS.contains(&name.as_str())
            || REFUSED_HEADER_PREFIXES.iter().any(|p| name.starts_with(p))
        {
            return Err(invalid("request header not allowed"));
        }
        if !names.insert(name.as_str()) {
            return Err(invalid("request header given twice"));
        }
        bytes += name.len() + value.len();
    }
    if bytes > MAX_REQUEST_HEADER_BYTES {
        return Err(too_large("request headers over 8 KiB"));
    }
    Ok(())
}

impl PluginRequest {
    pub fn kind(&self) -> RequestKind {
        match self {
            PluginRequest::Ack { .. } => RequestKind::Ack,
            PluginRequest::EventsSet { .. } => RequestKind::EventsSet,
            PluginRequest::WidgetRender { .. } => RequestKind::WidgetRender,
            PluginRequest::WidgetPatch { .. } => RequestKind::WidgetPatch,
            PluginRequest::WidgetBadge { .. } => RequestKind::WidgetBadge,
            PluginRequest::ModalOpen { .. } => RequestKind::ModalOpen,
            PluginRequest::ModalUpdate { .. } => RequestKind::ModalUpdate,
            PluginRequest::ModalClose { .. } => RequestKind::ModalClose,
            PluginRequest::MenuOpen { .. } => RequestKind::MenuOpen,
            PluginRequest::StorageGet { .. } => RequestKind::StorageGet,
            PluginRequest::StorageSet { .. } => RequestKind::StorageSet,
            PluginRequest::StorageDelete { .. } => RequestKind::StorageDelete,
            PluginRequest::StorageList { .. } => RequestKind::StorageList,
            PluginRequest::StorageUsage { .. } => RequestKind::StorageUsage,
            PluginRequest::ConfigGet { .. } => RequestKind::ConfigGet,
            PluginRequest::TimerSet { .. } => RequestKind::TimerSet,
            PluginRequest::TimerClear { .. } => RequestKind::TimerClear,
            PluginRequest::CapabilityRequest { .. } => RequestKind::CapabilityRequest,
            PluginRequest::SettingsOpen { .. } => RequestKind::SettingsOpen,
            PluginRequest::Notify { .. } => RequestKind::Notify,
            PluginRequest::TabsList { .. } => RequestKind::TabsList,
            PluginRequest::TabGet { .. } => RequestKind::TabGet,
            PluginRequest::TabOpen { .. } => RequestKind::TabOpen,
            PluginRequest::TabClose { .. } => RequestKind::TabClose,
            PluginRequest::TabActivate { .. } => RequestKind::TabActivate,
            PluginRequest::TabMove { .. } => RequestKind::TabMove,
            PluginRequest::TabPin { .. } => RequestKind::TabPin,
            PluginRequest::TabMute { .. } => RequestKind::TabMute,
            PluginRequest::WorkspacesList { .. } => RequestKind::WorkspacesList,
            PluginRequest::GroupsList { .. } => RequestKind::GroupsList,
            PluginRequest::WorkspaceCreate { .. } => RequestKind::WorkspaceCreate,
            PluginRequest::WorkspaceRename { .. } => RequestKind::WorkspaceRename,
            PluginRequest::WorkspaceStyle { .. } => RequestKind::WorkspaceStyle,
            PluginRequest::GroupCreate { .. } => RequestKind::GroupCreate,
            PluginRequest::GroupRename { .. } => RequestKind::GroupRename,
            PluginRequest::GroupRecolour { .. } => RequestKind::GroupRecolour,
            PluginRequest::DownloadsList { .. } => RequestKind::DownloadsList,
            PluginRequest::HistoryQuery { .. } => RequestKind::HistoryQuery,
            PluginRequest::ShieldPage { .. } => RequestKind::ShieldPage,
            PluginRequest::ClipboardWrite { .. } => RequestKind::ClipboardWrite,
            PluginRequest::PageSnapshot { .. } => RequestKind::PageSnapshot,
            PluginRequest::ThemeApply { .. } => RequestKind::ThemeApply,
            PluginRequest::PagePost { .. } => RequestKind::PagePost,
            PluginRequest::OmniboxSuggestions { .. } => RequestKind::OmniboxSuggestions,
            PluginRequest::NetFetch { .. } => RequestKind::NetFetch,
            PluginRequest::NetCancel { .. } => RequestKind::NetCancel,
        }
    }

    /// Checks what the request means on its own, beyond the forms and limits decoding
    /// already enforced: URL schemes and hosts, ranges, sizes of free-form values, plain
    /// text, and combinations of fields. A refusal is answered to the plugin with its
    /// code (400 or 413); it is not a protocol violation.
    pub fn validate(&self) -> Result<(), Refusal> {
        match self {
            PluginRequest::EventsSet { kinds } => {
                let unique: BTreeSet<_> = kinds.iter().collect();
                if unique.len() != kinds.len() {
                    return Err(invalid("event kind listed twice"));
                }
                Ok(())
            }
            PluginRequest::WidgetRender { tree: t, .. }
            | PluginRequest::WidgetPatch { patch: t, .. }
            | PluginRequest::ModalOpen { tree: t, .. }
            | PluginRequest::ModalUpdate { tree: t, .. } => tree(t),
            PluginRequest::WidgetBadge { text, .. } => match text {
                Some(text) if text.is_empty() => Err(invalid("empty badge text")),
                Some(text) => plain(text, "badge text is not plain text"),
                None => Ok(()),
            },
            PluginRequest::MenuOpen { items, .. } => menu(items),
            PluginRequest::StorageSet { value, .. } => {
                if value.serialized_len() > MAX_STORAGE_VALUE_BYTES {
                    return Err(too_large("stored value over 64 KiB"));
                }
                Ok(())
            }
            PluginRequest::StorageList { limit, .. } => {
                if !(1..=MAX_STORAGE_LIST).contains(limit) {
                    return Err(invalid("storage list limit is not 1 to 1000"));
                }
                Ok(())
            }
            PluginRequest::TimerSet {
                after_ms, every_ms, ..
            } => {
                timer_ms(*after_ms)?;
                every_ms.map_or(Ok(()), timer_ms)
            }
            PluginRequest::Notify { text, actions } => {
                if text.is_empty() {
                    return Err(invalid("empty notice"));
                }
                plain(text, "notice text is not plain text")?;
                if actions.as_ref().is_some_and(|a| a.is_empty()) {
                    return Err(invalid("empty notice button list"));
                }
                let mut keys = BTreeSet::new();
                for action in actions.iter().flat_map(|a| a.iter()) {
                    if action.title.is_empty() {
                        return Err(invalid("empty notice button title"));
                    }
                    plain(&action.title, "notice button title is not plain text")?;
                    if !keys.insert(action.command.as_str()) {
                        return Err(invalid("notice button command used twice"));
                    }
                }
                Ok(())
            }
            PluginRequest::TabOpen { url, .. } => {
                parse_web_url(url)
                    .map_err(|_| invalid("tab address is not a valid http or https address"))?;
                Ok(())
            }
            PluginRequest::WorkspaceCreate { name }
            | PluginRequest::WorkspaceRename { name, .. }
            | PluginRequest::GroupRename { name, .. } => {
                if name.is_empty() {
                    return Err(invalid("empty name"));
                }
                plain(name, "name is not plain text")
            }
            PluginRequest::HistoryQuery { text, limit } => {
                if !(1..=MAX_HISTORY_ROWS).contains(limit) {
                    return Err(invalid("history limit is not 1 to 100"));
                }
                text.as_ref()
                    .map_or(Ok(()), |t| plain(t, "history text is not plain text"))
            }
            PluginRequest::ThemeApply { theme } => {
                // The theme crate's id form (reverse-DNS, lowercase); whether the theme
                // is the plugin's own and installed is the browser's to check.
                let labels: Vec<&str> = theme.split('.').collect();
                let well_formed = labels.len() >= 2
                    && labels.iter().all(|label| {
                        !label.is_empty()
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    });
                if !well_formed {
                    return Err(invalid("theme id is not a reverse-DNS name"));
                }
                Ok(())
            }
            PluginRequest::PagePost { frame, .. } => match frame {
                Some(frame) if !is_frame_id(frame) => {
                    Err(invalid("frame is not a frame identifier"))
                }
                _ => Ok(()),
            },
            PluginRequest::OmniboxSuggestions { rows, .. } => {
                for row in rows.iter() {
                    if row.title.is_empty() {
                        return Err(invalid("empty suggestion title"));
                    }
                    plain(&row.title, "suggestion title is not plain text")?;
                    if let Some(detail) = &row.detail {
                        plain(detail, "suggestion detail is not plain text")?;
                    }
                    if row.score.is_some_and(|score| score > MAX_SUGGESTION_SCORE) {
                        return Err(invalid("suggestion score is above 100"));
                    }
                    match (&row.key, &row.url) {
                        (Some(_), None) => {}
                        (None, Some(url)) => {
                            let parsed = parse_web_url(url).map_err(|_| {
                                invalid("suggestion address is not a valid https address")
                            })?;
                            if parsed.scheme != "https" {
                                return Err(invalid("suggestion address is not https"));
                            }
                        }
                        _ => return Err(invalid("a suggestion has exactly one of key and url")),
                    }
                }
                Ok(())
            }
            PluginRequest::NetFetch {
                url, headers: h, ..
            } => {
                let parsed = parse_web_url(url)
                    .map_err(|_| invalid("fetch address is not a valid https address"))?;
                // Loopback `http` for development on throwaway profiles is the
                // browser's exception to make; the message itself must be `https`.
                if parsed.scheme != "https" {
                    return Err(invalid("fetch address is not https"));
                }
                if parsed.host_is_ip() {
                    return Err(invalid("fetch address names an IP address, not a host"));
                }
                if parsed.port.is_some_and(|p| p != 443) {
                    return Err(invalid("fetch address uses a port other than 443"));
                }
                headers(h)
            }
            PluginRequest::Ack { .. }
            | PluginRequest::ModalClose { .. }
            | PluginRequest::StorageGet { .. }
            | PluginRequest::StorageDelete { .. }
            | PluginRequest::StorageUsage { .. }
            | PluginRequest::ConfigGet { .. }
            | PluginRequest::TimerClear { .. }
            | PluginRequest::CapabilityRequest { .. }
            | PluginRequest::SettingsOpen { .. }
            | PluginRequest::TabsList { .. }
            | PluginRequest::TabGet { .. }
            | PluginRequest::TabClose { .. }
            | PluginRequest::TabActivate { .. }
            | PluginRequest::TabMove { .. }
            | PluginRequest::TabPin { .. }
            | PluginRequest::TabMute { .. }
            | PluginRequest::WorkspacesList { .. }
            | PluginRequest::GroupsList { .. }
            | PluginRequest::WorkspaceStyle { .. }
            | PluginRequest::GroupCreate { .. }
            | PluginRequest::GroupRecolour { .. }
            | PluginRequest::DownloadsList { .. }
            | PluginRequest::ShieldPage { .. }
            | PluginRequest::ClipboardWrite { .. }
            | PluginRequest::PageSnapshot { .. }
            | PluginRequest::NetCancel { .. } => Ok(()),
        }
    }
}

/// Whether `frame` has the form of a DevTools frame identifier: ASCII letters and
/// digits, not empty. The browser still checks that the frame is one where the
/// plugin's scripts run.
pub fn is_frame_id(frame: &str) -> bool {
    !frame.is_empty() && frame.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The outcome of a call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum CallResult {
    Ok(Response),
    Err(Error),
}

impl CallResult {
    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            CallResult::Ok(Response::NetResponse { status, .. })
                if !(100..=599).contains(status) =>
            {
                Err(format!("response status {status} is not an HTTP status"))
            }
            _ => Ok(()),
        }
    }
}

/// A successful answer: each request gets the one its documentation names
/// (host-api, section 3; ipc, section 10.1); requests with nothing to return get `done`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(tag = "res", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// The request was carried out and has nothing to return.
    Done {},
    /// The status and headers of a `net_fetch`; the body is the delivery's attachment,
    /// or arrives as `net_chunk` deliveries with `stream`.
    NetResponse {
        status: u16,
        headers: List<Header, MAX_RESPONSE_HEADERS>,
    },
    /// A stored value (`storage_get`). A key that holds nothing is answered with 404,
    /// since `null` is a value a plugin may store.
    Value { value: Json },
    /// The plugin's configuration values (`config_get`), as `start` carries them.
    Config { config: Json },
    /// Stored keys in order (`storage_list`); `more` when keys after the last one match.
    Keys {
        keys: List<StorageKey, { MAX_STORAGE_LIST as usize }>,
        more: bool,
    },
    /// The store's size and limits (`storage_usage`), in serialized bytes.
    Usage {
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        bytes: u64,
        keys: u32,
        #[serde(with = "u53")]
        #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
        quota_bytes: u64,
        max_keys: u32,
    },
    /// Tabs in order (`tabs_list`); `more` when the answer stopped before the last tab
    /// to fit one message: ask again with `after` set to the last tab listed.
    Tabs {
        tabs: List<TabInfo, MAX_LISTED_TABS>,
        more: bool,
    },
    /// One tab (`tab_get`).
    Tab { tab: TabInfo },
    /// The tab `tab_open` opened.
    Opened { tab: TabId },
    /// Workspaces in order (`workspaces_list`).
    Workspaces {
        workspaces: List<WorkspaceInfo, MAX_LISTED_WORKSPACES>,
    },
    /// Groups (`groups_list`).
    Groups {
        groups: List<GroupInfo, MAX_LISTED_GROUPS>,
    },
    /// The id of what `workspace_create` or `group_create` made.
    Created { id: u32 },
    /// This session's downloads, oldest first (`downloads_list`).
    Downloads {
        downloads: List<DownloadInfo, MAX_LISTED_DOWNLOADS>,
    },
}

kinds! {
    /// The kind of a [`Response`].
    ResponseKind {
        Done = "done",
        NetResponse = "net_response",
        Value = "value",
        Config = "config",
        Keys = "keys",
        Usage = "usage",
        Tabs = "tabs",
        Tab = "tab",
        Opened = "opened",
        Workspaces = "workspaces",
        Groups = "groups",
        Created = "created",
        Downloads = "downloads",
    }
}

impl Response {
    pub fn kind(&self) -> ResponseKind {
        match self {
            Response::Done {} => ResponseKind::Done,
            Response::NetResponse { .. } => ResponseKind::NetResponse,
            Response::Value { .. } => ResponseKind::Value,
            Response::Config { .. } => ResponseKind::Config,
            Response::Keys { .. } => ResponseKind::Keys,
            Response::Usage { .. } => ResponseKind::Usage,
            Response::Tabs { .. } => ResponseKind::Tabs,
            Response::Tab { .. } => ResponseKind::Tab,
            Response::Opened { .. } => ResponseKind::Opened,
            Response::Workspaces { .. } => ResponseKind::Workspaces,
            Response::Groups { .. } => ResponseKind::Groups,
            Response::Created { .. } => ResponseKind::Created,
            Response::Downloads { .. } => ResponseKind::Downloads,
        }
    }
}

/// A tab as `tabs_list` and `tab_get` give it. `tabs.read` gives every field but
/// `location`, whose fields need `tabs.origins` or `tabs.urls` and are redacted like
/// events' ([`Location`]). Private tabs are never listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct TabInfo {
    pub tab: TabId,
    pub workspace: WorkspaceId,
    pub group: Option<GroupId>,
    pub active: bool,
    pub pinned: bool,
    pub muted: bool,
    pub audible: bool,
    /// Frozen or discarded by the tab governor.
    pub sleeping: bool,
    pub location: Location,
}

/// A workspace as `workspaces_list` gives it; `icon` and `color` are names of the
/// browser's sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct WorkspaceInfo {
    pub workspace: WorkspaceId,
    pub name: Text<MAX_NAME>,
    pub icon: Text<MAX_ICON_NAME>,
    pub color: Text<MAX_ICON_NAME>,
    pub active: bool,
}

/// A tab group as `groups_list` gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct GroupInfo {
    pub group: GroupId,
    pub workspace: WorkspaceId,
    pub name: Text<MAX_NAME>,
    pub color: Text<MAX_ICON_NAME>,
    pub collapsed: bool,
}

/// A download as `downloads_list` gives it: its file name only, never a path, and the
/// origin of the address it came from, never the address. Downloads from private tabs
/// are never listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct DownloadInfo {
    /// The id the `download.*` events name.
    pub download: u32,
    pub name: Text<MAX_FILE_NAME>,
    pub state: DownloadStatus,
    #[serde(with = "i53")]
    #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
    pub received: i64,
    /// Negative when the server sent no size.
    #[serde(with = "i53")]
    #[cfg_attr(any(test, feature = "ts"), ts(type = "number"))]
    pub total: i64,
    /// `null` for a file the browser saved itself (a page, a print) and for an
    /// address that is not `http(s)`.
    pub origin: Option<Text<MAX_URL>>,
}

/// Where a download stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(rename_all = "snake_case")]
pub enum DownloadStatus {
    Running,
    Paused,
    /// Stopped on its own (the connection or the disk failed); it can be resumed.
    Interrupted,
    Completed,
    Canceled,
}

/// A failed call: a code and a detail that never contains data the plugin may not see
/// or secrets (ipc, section 4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Error {
    pub code: ErrorCode,
    pub detail: Text<MAX_ERROR_DETAIL>,
}

/// Why a call failed. Serialized as its number; the numbers keep the meanings of the
/// earlier design so logs read the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// 400: the request does not parse, or an argument is out of range or malformed.
    Invalid,
    /// 403: no grant, a grant revoked, a site outside scope, or the user said no.
    Denied,
    /// 404: the tab, element ref, handle or key does not exist (any more).
    NotFound,
    /// 408: the operation did not finish in its time limit.
    Timeout,
    /// 409: state changed under the request.
    Conflict,
    /// 413: the message or its attachment is over its limit.
    TooLarge,
    /// 423: needs a vault keyring the user has not unlocked.
    Locked,
    /// 429: over a rate limit.
    RateLimited,
    /// 499: the user stopped it.
    Canceled,
    /// 503: not supported here.
    Unavailable,
    /// 507: storage or other quota exceeded.
    Quota,
}

impl ErrorCode {
    pub const ALL: &[ErrorCode] = &[
        ErrorCode::Invalid,
        ErrorCode::Denied,
        ErrorCode::NotFound,
        ErrorCode::Timeout,
        ErrorCode::Conflict,
        ErrorCode::TooLarge,
        ErrorCode::Locked,
        ErrorCode::RateLimited,
        ErrorCode::Canceled,
        ErrorCode::Unavailable,
        ErrorCode::Quota,
    ];

    /// The number on the wire.
    pub fn code(self) -> u16 {
        match self {
            ErrorCode::Invalid => 400,
            ErrorCode::Denied => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::Timeout => 408,
            ErrorCode::Conflict => 409,
            ErrorCode::TooLarge => 413,
            ErrorCode::Locked => 423,
            ErrorCode::RateLimited => 429,
            ErrorCode::Canceled => 499,
            ErrorCode::Unavailable => 503,
            ErrorCode::Quota => 507,
        }
    }

    /// The code with this number, if there is one.
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.code() == code)
    }

    /// The name used in documents and logs.
    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::Invalid => "invalid",
            ErrorCode::Denied => "denied",
            ErrorCode::NotFound => "not_found",
            ErrorCode::Timeout => "timeout",
            ErrorCode::Conflict => "conflict",
            ErrorCode::TooLarge => "too_large",
            ErrorCode::Locked => "locked",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::Canceled => "canceled",
            ErrorCode::Unavailable => "unavailable",
            ErrorCode::Quota => "quota",
        }
    }
}

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.code())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = u16::deserialize(deserializer)?;
        Self::from_code(code)
            .ok_or_else(|| de::Error::custom(format_args!("unknown error code {code}")))
    }
}

#[cfg(any(test, feature = "ts"))]
impl ts_rs::TS for ErrorCode {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        Self::ALL
            .iter()
            .map(|c| c.code().to_string())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        <Self as ts_rs::TS>::name(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples::{header, key, list, requests, text, token, widget};
    use serde_json::json;

    fn code(request: &PluginRequest) -> Option<ErrorCode> {
        request.validate().err().map(|r| r.code)
    }

    fn parses(json: serde_json::Value) -> bool {
        serde_json::from_value::<PluginRequest>(json).is_ok()
    }

    #[test]
    fn every_sample_request_is_valid() {
        for request in requests() {
            assert_eq!(request.validate(), Ok(()), "{request:?}");
        }
    }

    fn tab_open(url: &str) -> PluginRequest {
        PluginRequest::TabOpen {
            url: text(url),
            workspace: None,
            background: false,
        }
    }

    #[test]
    fn tabs_open_only_canonical_http_and_https_addresses() {
        for good in [
            "https://example.org/",
            "http://example.org:8080/a?b#c",
            "https://192.168.1.1/",
        ] {
            assert_eq!(code(&tab_open(good)), None, "{good}");
        }
        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>",
            "file:///etc/passwd",
            "about:blank",
            "chrome://settings",
            "view-source:https://example.org",
            "ftp://example.org/",
            "HTTPS://example.org/",
            "https://user:pass@example.org/",
            "https://example.org@evil.example/",
            "https://exa mple.org/",
            "https://example.org/\r\nX: y",
            "https://example.org/\u{0}",
            "https://example.org/\u{202E}",
            "https://bücher.example/",
            "https:\\\\example.org",
            "",
        ] {
            assert_eq!(code(&tab_open(bad)), Some(ErrorCode::Invalid), "{bad:?}");
        }
        // Past the address limit it does not even decode.
        let long = format!("https://example.org/{}", "a".repeat(MAX_URL));
        assert!(!parses(
            json!({"req": "tab_open", "url": long, "background": false})
        ));
    }

    fn fetch(url: &str, headers: Vec<Header>) -> PluginRequest {
        PluginRequest::NetFetch {
            url: text(url),
            method: Method::Get,
            headers: list(headers),
            stream: false,
        }
    }

    #[test]
    fn fetches_go_only_to_https_host_names_on_port_443() {
        assert_eq!(code(&fetch("https://api.example.org/v1", vec![])), None);
        assert_eq!(code(&fetch("https://api.example.org:443/v1", vec![])), None);
        for bad in [
            "http://api.example.org/",
            "https://api.example.org:8443/",
            "https://127.0.0.1/",
            "https://127.1/",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://[::1]/",
            "https://user@api.example.org/",
            "wss://api.example.org/",
        ] {
            assert_eq!(code(&fetch(bad, vec![])), Some(ErrorCode::Invalid), "{bad}");
        }
    }

    #[test]
    fn refused_request_headers_are_refused() {
        for &name in REFUSED_HEADERS {
            let request = fetch("https://a.example/", vec![header(name, "x")]);
            assert_eq!(code(&request), Some(ErrorCode::Invalid), "{name}");
        }
        for prefix in REFUSED_HEADER_PREFIXES {
            let name = format!("{prefix}anything");
            let request = fetch("https://a.example/", vec![header(&name, "x")]);
            assert_eq!(code(&request), Some(ErrorCode::Invalid), "{name}");
        }
        let auth = fetch(
            "https://a.example/",
            vec![header("authorization", "Bearer t")],
        );
        assert_eq!(code(&auth), None);
        let twice = fetch(
            "https://a.example/",
            vec![header("accept", "a"), header("accept", "b")],
        );
        assert_eq!(code(&twice), Some(ErrorCode::Invalid));
        // Header names in upper case, odd casing, or with line breaks in values do not
        // even decode.
        for headers in [
            json!([["Cookie", "a=b"]]),
            json!([["COOKIE", "a=b"]]),
            json!([["x-a", "b\r\nCookie: c"]]),
            json!([["x-a", " leading"]]),
            json!([["x-a", "naïve"]]),
            json!([["x a", "b"]]),
            json!([["", "b"]]),
            json!([["x-a"]]),
            json!([["x-a", "b", "c"]]),
        ] {
            let request = json!({"req": "net_fetch", "url": "https://a.example/", "method": "GET", "headers": headers});
            assert!(!parses(request), "{headers}");
        }
    }

    #[test]
    fn request_headers_are_limited_in_count_and_size() {
        let many = |n: usize| {
            (0..n)
                .map(|i| header(&format!("x-{i}"), "v"))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            code(&fetch("https://a.example/", many(MAX_REQUEST_HEADERS))),
            None
        );
        let headers = json!(vec![json!(["x-a", "v"]); MAX_REQUEST_HEADERS + 1]);
        assert!(!parses(
            json!({"req": "net_fetch", "url": "https://a.example/", "method": "GET", "headers": headers})
        ));
        // Exactly 8 KiB of names and values, then one byte more.
        let value = |n: usize| "v".repeat(n);
        let at = vec![
            header("x-a", &value(4096 - 3)),
            header("x-b", &value(4096 - 3)),
        ];
        assert_eq!(code(&fetch("https://a.example/", at)), None);
        let past = vec![
            header("x-a", &value(4096 - 3)),
            header("x-b", &value(4096 - 2)),
        ];
        assert_eq!(
            code(&fetch("https://a.example/", past)),
            Some(ErrorCode::TooLarge)
        );
    }

    /// A free-form value whose compact serialization is exactly `len` bytes.
    fn sized(len: usize) -> Json {
        Json::new(json!("x".repeat(len - 2))).unwrap()
    }

    #[test]
    fn trees_and_stored_values_are_limited_in_serialized_size() {
        let render = |tree| PluginRequest::WidgetRender {
            widget: widget(),
            instance_key: None,
            tree,
        };
        assert_eq!(code(&render(sized(MAX_TREE_BYTES))), None);
        assert_eq!(
            code(&render(sized(MAX_TREE_BYTES + 1))),
            Some(ErrorCode::TooLarge)
        );
        let modal = |tree| PluginRequest::ModalOpen {
            modal: key("m"),
            tree,
            size: ModalSize::Small,
            gesture: token(),
        };
        assert_eq!(
            code(&modal(sized(MAX_TREE_BYTES + 1))),
            Some(ErrorCode::TooLarge)
        );
        let set = |value| PluginRequest::StorageSet {
            key: StorageKey::new("k").unwrap(),
            value,
        };
        assert_eq!(code(&set(sized(MAX_STORAGE_VALUE_BYTES))), None);
        assert_eq!(
            code(&set(sized(MAX_STORAGE_VALUE_BYTES + 1))),
            Some(ErrorCode::TooLarge)
        );
        // Duplicate keys in a stored value do not decode.
        let text = r#"{"req":"storage_set","key":"k","value":{"a":1,"a":2}}"#;
        assert!(serde_json::from_str::<PluginRequest>(text).is_err());
    }

    #[test]
    fn ranges_are_checked_at_and_past_their_ends() {
        let list_keys = |limit| PluginRequest::StorageList {
            prefix: None,
            after: None,
            limit,
        };
        for (limit, ok) in [
            (0, false),
            (1, true),
            (MAX_STORAGE_LIST, true),
            (MAX_STORAGE_LIST + 1, false),
        ] {
            assert_eq!(code(&list_keys(limit)).is_none(), ok, "{limit}");
        }
        let history = |limit| PluginRequest::HistoryQuery { text: None, limit };
        for (limit, ok) in [
            (0, false),
            (1, true),
            (MAX_HISTORY_ROWS, true),
            (MAX_HISTORY_ROWS + 1, false),
        ] {
            assert_eq!(code(&history(limit)).is_none(), ok, "{limit}");
        }
        let timer = |after_ms, every_ms| PluginRequest::TimerSet {
            timer: key("t"),
            after_ms,
            every_ms,
        };
        assert_eq!(code(&timer(MIN_TIMER_MS, Some(MIN_TIMER_MS))), None);
        assert_eq!(
            code(&timer(MIN_TIMER_MS - 1, None)),
            Some(ErrorCode::Invalid)
        );
        assert_eq!(
            code(&timer(MIN_TIMER_MS, Some(0))),
            Some(ErrorCode::Invalid)
        );
    }

    fn item(k: &str) -> MenuItem {
        MenuItem {
            key: key(k),
            title: text("Item"),
            icon: None,
            checked: None,
            disabled: None,
            submenu: None,
        }
    }

    fn menu(items: Vec<MenuItem>) -> PluginRequest {
        PluginRequest::MenuOpen {
            anchor: MenuAnchor {
                widget: widget(),
                instance_key: None,
                key: key("more"),
            },
            items: list(items),
            gesture: token(),
        }
    }

    #[test]
    fn menus_hold_50_items_counting_submenus_and_one_level_of_nesting() {
        let items = |range: std::ops::Range<usize>| {
            range.map(|i| item(&format!("i{i}"))).collect::<Vec<_>>()
        };
        let with_submenu = |top: usize, sub: usize| {
            let mut top_items = items(0..top);
            top_items[0].submenu = Some(list(items(100..100 + sub)));
            menu(top_items)
        };
        assert_eq!(code(&with_submenu(25, 25)), None);
        assert_eq!(code(&with_submenu(25, 26)), Some(ErrorCode::Invalid));
        assert_eq!(code(&menu(items(0..MAX_MENU_ITEMS))), None);
        assert_eq!(code(&menu(vec![])), Some(ErrorCode::Invalid));
        let mut nested = item("a");
        let mut inner = item("b");
        inner.submenu = Some(list(vec![item("c")]));
        nested.submenu = Some(list(vec![inner]));
        assert_eq!(code(&menu(vec![nested])), Some(ErrorCode::Invalid));
        let mut empty_sub = item("a");
        empty_sub.submenu = Some(list(vec![]));
        assert_eq!(code(&menu(vec![empty_sub])), Some(ErrorCode::Invalid));
        assert_eq!(
            code(&menu(vec![item("a"), item("a")])),
            Some(ErrorCode::Invalid)
        );
        for title in ["", "a\nb", "\u{202E}evil", "zero\u{200B}width"] {
            let mut bad = item("a");
            bad.title = text(title);
            assert_eq!(
                code(&menu(vec![bad])),
                Some(ErrorCode::Invalid),
                "{title:?}"
            );
        }
        // Over 50 at the top level does not even decode.
        let too_many = json!({"req": "menu_open", "anchor": {"widget": "w", "key": "k"},
            "items": vec![json!({"key": "a", "title": "t"}); MAX_MENU_ITEMS + 1],
            "gesture": "AAAAAAAAAAAAAAAAAAAAAA"});
        assert!(!parses(too_many));
    }

    #[test]
    fn text_shown_to_the_user_must_be_plain_and_not_empty() {
        let notify = |t: &str| PluginRequest::Notify {
            text: text(t),
            actions: None,
        };
        assert_eq!(code(&notify("Saved")), None);
        for bad in [
            "",
            "line\nbreak",
            "\u{202E}txt.exe",
            "a\u{2066}b",
            "\u{FEFF}",
        ] {
            assert_eq!(code(&notify(bad)), Some(ErrorCode::Invalid), "{bad:?}");
        }
        let notify_actions = |actions: Vec<NotifyAction>| PluginRequest::Notify {
            text: text("Saved"),
            actions: Some(list(actions)),
        };
        let action = |c: &str| NotifyAction {
            command: key(c),
            title: text("Open"),
        };
        assert_eq!(code(&notify_actions(vec![])), Some(ErrorCode::Invalid));
        assert_eq!(
            code(&notify_actions(vec![action("a"), action("a")])),
            Some(ErrorCode::Invalid)
        );
        assert!(!parses(json!({"req": "notify", "text": "x",
            "actions": [{"command": "a", "title": "A"}, {"command": "b", "title": "B"}, {"command": "c", "title": "C"}]})));

        let rename = |name: &str| PluginRequest::WorkspaceRename {
            workspace: 1,
            name: text(name),
        };
        assert_eq!(code(&rename("Work")), None);
        assert_eq!(code(&rename("")), Some(ErrorCode::Invalid));
        assert_eq!(code(&rename("a\u{202E}b")), Some(ErrorCode::Invalid));
        let badge = |t: &str| PluginRequest::WidgetBadge {
            widget: widget(),
            instance_key: None,
            text: Some(text(t)),
            tone: Tone::Neutral,
        };
        assert_eq!(code(&badge("99+")), None);
        assert_eq!(code(&badge("")), Some(ErrorCode::Invalid));
        assert_eq!(code(&badge("\n")), Some(ErrorCode::Invalid));
        assert!(!parses(
            json!({"req": "widget_badge", "widget": "w", "text": "1000", "tone": "neutral"})
        ));
        let history = PluginRequest::HistoryQuery {
            text: Some(text("a\u{0}b")),
            limit: 1,
        };
        assert_eq!(code(&history), Some(ErrorCode::Invalid));
    }

    #[test]
    fn page_posts_name_a_frame_by_its_identifier_or_none() {
        let post = |frame: Option<&str>| PluginRequest::PagePost {
            tab: 3,
            frame: frame.map(text),
            data: text("any \u{0} text, quotes \" and </script> included"),
        };
        assert_eq!(code(&post(None)), None);
        assert_eq!(code(&post(Some("8E3C1F0A9B2D4E5F6A7B8C9D0E1F2A3B"))), None);
        for bad in ["", "8E3C-1F", "../x", " 8E3C", "8E3C\n", "ÉCOLE", "a;b"] {
            assert_eq!(code(&post(Some(bad))), Some(ErrorCode::Invalid), "{bad:?}");
        }
        // The data's limit holds at decoding, in characters.
        let at = "é".repeat(MAX_PAGE_MESSAGE);
        assert!(parses(json!({"req": "page_post", "tab": 1, "data": at})));
        let past = "a".repeat(MAX_PAGE_MESSAGE + 1);
        assert!(!parses(json!({"req": "page_post", "tab": 1, "data": past})));
        let long_frame = "A".repeat(MAX_FRAME_ID + 1);
        assert!(!parses(
            json!({"req": "page_post", "tab": 1, "frame": long_frame, "data": ""})
        ));
        assert!(!parses(json!({"req": "page_post", "tab": 1})));
    }

    #[test]
    fn theme_ids_must_have_the_theme_crates_form() {
        let apply = |id: &str| PluginRequest::ThemeApply { theme: text(id) };
        for good in [
            "org.example.dusk",
            "org.example.e2e-night",
            "a.b",
            "org.example.v2",
        ] {
            assert_eq!(code(&apply(good)), None, "{good:?}");
        }
        for bad in [
            "",
            "dusk",
            "org..example",
            ".org.example",
            "org.example.",
            "Org.Example.Dusk",
            "org.example.dusk night",
            "org.example/dusk",
            "org.example.d\u{fc}sk",
            "org.example.dusk\n",
            "org.example.\u{202E}dusk",
        ] {
            assert_eq!(code(&apply(bad)), Some(ErrorCode::Invalid), "{bad:?}");
        }
        assert!(!parses(
            json!({"req": "theme_apply", "theme": "a.".repeat(65)})
        ));
        assert!(!parses(json!({"req": "theme_apply"})));
    }

    #[test]
    fn suggestion_rows_have_a_key_or_an_https_address() {
        let row = |key_: Option<&str>, url: Option<&str>| SuggestionRow {
            title: text("Row"),
            detail: None,
            icon: None,
            score: None,
            key: key_.map(key),
            url: url.map(text),
        };
        let rows = |rows: Vec<SuggestionRow>| PluginRequest::OmniboxSuggestions {
            input: 1,
            rows: list(rows),
        };
        assert_eq!(
            code(&rows(vec![
                row(Some("a"), None),
                row(None, Some("https://a.example/"))
            ])),
            None
        );
        for bad in [
            row(Some("a"), Some("https://a.example/")),
            row(None, None),
            row(None, Some("http://a.example/")),
            row(None, Some("javascript:alert(1)")),
        ] {
            assert_eq!(
                code(&rows(vec![bad.clone()])),
                Some(ErrorCode::Invalid),
                "{bad:?}"
            );
        }
        let seven = vec![json!({"title": "t", "key": "k"}); MAX_SUGGESTIONS + 1];
        assert!(!parses(
            json!({"req": "omnibox_suggestions", "input": 1, "rows": seven})
        ));
    }

    #[test]
    fn suggestion_scores_run_from_0_to_100_and_default_to_50() {
        let request = |row: serde_json::Value| {
            serde_json::from_value::<PluginRequest>(
                json!({"req": "omnibox_suggestions", "input": 1, "rows": [row]}),
            )
        };
        for (score, valid) in [
            (0, true),
            (1, true),
            (99, true),
            (100, true),
            (101, false),
            (255, false),
        ] {
            let parsed = request(json!({"title": "t", "key": "k", "score": score})).unwrap();
            assert_eq!(code(&parsed).is_none(), valid, "{score}");
        }
        // As for every optional field of the protocol, null is the same as no score.
        let PluginRequest::OmniboxSuggestions { rows, .. } =
            request(json!({"title": "t", "key": "k", "score": null})).unwrap()
        else {
            panic!("not omnibox_suggestions");
        };
        assert_eq!(rows.iter().next().unwrap().score_or_default(), 50);
        for bad in [json!(-1), json!(256), json!(50.5), json!("50")] {
            assert!(
                request(json!({"title": "t", "key": "k", "score": bad.clone()})).is_err(),
                "{bad}"
            );
        }
        let PluginRequest::OmniboxSuggestions { rows, .. } =
            request(json!({"title": "t", "key": "k"})).unwrap()
        else {
            panic!("not omnibox_suggestions");
        };
        let row = rows.iter().next().unwrap();
        assert_eq!(row.score, None);
        assert_eq!(row.score_or_default(), 50);
    }

    #[test]
    fn suggestion_icons_decode_from_messages_of_both_forms() {
        let icon = |value: serde_json::Value| {
            serde_json::from_value::<SuggestionRow>(
                json!({"title": "t", "key": "k", "icon": value}),
            )
            .map(|row| row.icon.map(|icon| icon.package_path().map(str::to_owned)))
        };
        // An icon name, as rows before package icons carried it.
        assert_eq!(icon(json!("search")).unwrap(), Some(None));
        assert_eq!(
            icon(json!("icons/row.png")).unwrap(),
            Some(Some("icons/row.png".to_owned()))
        );
        for bad in [
            json!("../row.png"),
            json!("Row"),
            json!("row.svg"),
            json!(7),
        ] {
            assert!(icon(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn event_kinds_are_listed_once() {
        let set = |kinds| PluginRequest::EventsSet { kinds: list(kinds) };
        assert_eq!(code(&set(EventKind::ALL.to_vec())), None);
        assert_eq!(
            code(&set(vec![EventKind::TabCreated, EventKind::TabCreated])),
            Some(ErrorCode::Invalid)
        );
        let too_many = vec![json!("tab.created"); EventKind::COUNT + 1];
        assert!(!parses(json!({"req": "events_set", "kinds": too_many})));
        assert!(!parses(
            json!({"req": "events_set", "kinds": ["Tab.Created"]})
        ));
    }

    #[test]
    fn sensitive_requests_are_not_defined_yet() {
        for req in [
            "automation_session_start",
            "automation_click",
            "credentials_pick",
            "credentials_fill",
        ] {
            assert!(!parses(json!({"req": req})), "{req}");
        }
    }

    #[test]
    fn refusals_become_errors_with_their_code() {
        let refusal = tab_open("javascript:x").validate().unwrap_err();
        let error = Error::from(refusal.clone());
        assert_eq!(error.code, ErrorCode::Invalid);
        assert_eq!(error.detail.as_str(), refusal.detail);
        // Details never repeat the request's values.
        assert!(!refusal.detail.contains("javascript"));
    }

    #[test]
    fn guest_calls_decode_strictly() {
        let call = json!({"call": 1, "request": {"req": "config_get"}});
        assert!(serde_json::from_value::<GuestCall>(call).is_ok());
        for bad in [
            json!({"call": 1, "request": {"req": "config_get"}, "extra": 1}),
            json!({"call": 4_294_967_296u64, "request": {"req": "config_get"}}),
            json!({"call": -1, "request": {"req": "config_get"}}),
            json!({"request": {"req": "config_get"}}),
        ] {
            assert!(
                serde_json::from_value::<GuestCall>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }
}
