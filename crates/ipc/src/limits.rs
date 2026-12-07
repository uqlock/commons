//! Every limit of the protocol, in one place.
//!
//! Each value is the one the plugin documents give (`docs/plugins/`), named after what it
//! bounds. Where a document gives none, the value is the strictest that serves the
//! documented use, and its comment says so. Lengths of text are counted in characters
//! (Unicode scalar values) unless the name ends in `BYTES`.

/// Largest value of a message frame's length field: the kind, flags, reserved bytes and
/// the JSON body together (`docs/plugins/ipc.md`, section 2).
pub const MAX_MESSAGE_FRAME: u32 = 256 * 1024;
/// Largest value of an attachment frame's length field.
pub const MAX_ATTACHMENT_FRAME: u32 = 8 * 1024 * 1024;
/// Bytes after the length field that are not the body: kind, flags and reserved.
pub const FRAME_PREFIX: u32 = 4;
/// Longest JSON body of a message frame.
pub const MAX_MESSAGE_BYTES: u32 = MAX_MESSAGE_FRAME - FRAME_PREFIX;
/// Longest attachment. The length field counts the four bytes before the body, so an
/// attachment is four bytes short of 8 MiB.
pub const MAX_ATTACHMENT_BYTES: u32 = MAX_ATTACHMENT_FRAME - FRAME_PREFIX;

/// Largest WebAssembly module a `load` carries (process-model, section 6: modules are
/// capped at 8 MiB; an attachment holds at most this).
pub const MAX_MODULE_BYTES: u32 = MAX_ATTACHMENT_BYTES;
/// Largest `net_fetch` request body (storage-and-network, section 2.2).
pub const MAX_REQUEST_BODY_BYTES: u32 = 1024 * 1024;
/// Largest `net_fetch` response body delivered in one reply (storage-and-network,
/// section 2.2).
pub const MAX_RESPONSE_BODY_BYTES: u32 = 4 * 1024 * 1024;
/// Largest streamed response chunk (`net_chunk`).
pub const MAX_NET_CHUNK_BYTES: u32 = 64 * 1024;

/// The protocol version both sides must speak (ipc, section 8). Version 2 added the
/// answers that carry values (`value`, `config`, `keys`, `usage`, `tabs`, `tab`,
/// `opened`, `workspaces`, `groups`, `created`): a host of version 1 would refuse them
/// as unknown, so the versions cannot mix.
pub const PROTOCOL: u32 = 2;

/// Calls one instance may have outstanding (ipc, section 3). Enforced by the host and
/// the browser, which count calls; no single message can exceed it.
pub const MAX_OUTSTANDING_CALLS: usize = 32;
/// Events in one `events` delivery (ipc, section 4.3).
pub const MAX_EVENTS: usize = 64;
/// Worker threads a host may run: two in the shared host, one in a dedicated host
/// (process-model, section 4). Also the most entries of a `pong`.
pub const MAX_WORKERS: usize = 2;
/// Largest inbox a host may be told to keep per instance (process-model, section 4).
pub const MAX_INBOX: u32 = 64;
/// Largest linear memory of an instance, in MiB (process-model, section 6).
pub const MAX_MEMORY_MIB: u32 = 64;

/// Longest guest log line (ipc, section 4.2).
pub const MAX_LOG_TEXT: usize = 2_000;
/// Longest error detail (ipc, section 4.4).
pub const MAX_ERROR_DETAIL: usize = 200;
/// Longest runtime name or version in `ready`. Not documented; a name and a version
/// number need far less.
pub const MAX_RUNTIME_TEXT: usize = 64;
/// Longest name of a missing import in `load_failed`. Not documented; the ABI's own
/// import names are under 20 characters.
pub const MAX_IMPORT_NAME: usize = 128;

/// Shortest opaque token (gesture tokens, session ids, element refs, login handles):
/// 128 random bits in base64url (ipc, section 3).
pub const MIN_TOKEN: usize = 22;
/// Longest opaque token: 256 bits in base64url.
pub const MAX_TOKEN: usize = 43;
/// Longest key: component keys, modal, timer and data source ids, command names
/// (components, section 5: keys of the id alphabet, at most 64).
pub const MAX_KEY: usize = 64;
/// Longest widget id (widgets, section 1).
pub const MAX_WIDGET_ID: usize = 32;
/// Longest widget instance key. Chosen by the browser; not documented beyond "random",
/// so this allows a token or a tab id with room to spare.
pub const MAX_INSTANCE_KEY: usize = 64;
/// Longest icon or colour name of the browser's sets. Not documented; the sets' names
/// are single short words.
pub const MAX_ICON_NAME: usize = 32;
/// Longest placement name (`sidebar.top`, `titlebar.trailing`). Not documented; the
/// catalog's names are under 20 characters.
pub const MAX_PLACEMENT: usize = 32;
/// Longest capability name: `net:` and a host name of at most 253 characters.
pub const MAX_CAPABILITY_NAME: usize = 4 + 253;
/// Capability names in `start` or `grants_changed`. Not documented; the catalog has
/// fewer than 20 names besides `net:` hosts.
pub const MAX_GRANTED: usize = 64;
/// Placed widget copies listed in `start`. Not documented; the placement catalog's
/// per-plugin limits add up to fewer.
pub const MAX_PLACED_WIDGETS: usize = 64;
/// Longest locale tag (RFC 5646, section 4.4.1: 35 characters suffice for any tag).
pub const MAX_LOCALE: usize = 35;
/// Longest plugin id (packages, section 2: 3 to 64 bytes).
pub const MAX_PLUGIN_ID: usize = 64;

/// Longest URL in any message. Not documented. A message must fit in 256 KiB with up
/// to 64 events in it, so URLs cannot have Chromium's 2 MiB; longer addresses are not
/// sent (`events::Location::of`).
pub const MAX_URL: usize = 8_192;
/// Longest page title in any message. Not documented; titles are shown cut far shorter.
pub const MAX_PAGE_TITLE: usize = 1_024;
/// Longest workspace or group name. Not documented.
pub const MAX_NAME: usize = 256;
/// Longest download file name: the 255 bytes most Linux file systems allow.
pub const MAX_FILE_NAME: usize = 255;

/// Deepest nesting of a free-form JSON value (configuration, stored values, trees). A
/// component tree of depth 12 (components, section 1) nests about 40 levels of JSON.
pub const MAX_JSON_DEPTH: usize = 64;
/// Largest component tree or patch, serialized (components, section 1).
pub const MAX_TREE_BYTES: usize = 192 * 1024;
/// Longest storage key, in bytes (storage-and-network, section 1.3).
pub const MAX_STORAGE_KEY_BYTES: usize = 128;
/// Largest stored value, serialized (storage-and-network, section 1.3).
pub const MAX_STORAGE_VALUE_BYTES: usize = 64 * 1024;
/// Most keys one `storage_list` returns (storage-and-network, section 1.3).
pub const MAX_STORAGE_LIST: u32 = 1_000;
/// Tabs in one `tabs` answer. Not documented: the browser also stops adding tabs before
/// the answer outgrows a message and says there are `more`.
pub const MAX_LISTED_TABS: usize = 1_000;
/// Workspaces in one `workspaces` answer. Not documented.
pub const MAX_LISTED_WORKSPACES: usize = 256;
/// Groups in one `groups` answer. Not documented.
pub const MAX_LISTED_GROUPS: usize = 1_000;
/// Downloads in one `downloads` answer: the newest are kept. Not documented; small
/// enough that entries with the longest names and origins still fit one message.
pub const MAX_LISTED_DOWNLOADS: usize = 100;
/// Rows one `history_query` returns (host-api, section 3.2).
pub const MAX_HISTORY_ROWS: u32 = 100;
/// Longest history search text. Not documented.
pub const MAX_HISTORY_TEXT: usize = 256;

/// Longest badge text (host-api, section 3.1).
pub const MAX_BADGE: usize = 3;
/// Items in a plugin menu, submenu items included (components, section 6.2).
pub const MAX_MENU_ITEMS: usize = 50;
/// Longest menu item title (components, section 6.2).
pub const MAX_MENU_TITLE: usize = 64;
/// Longest notice text. Not documented; a status-area notice is one short line.
pub const MAX_NOTIFY_TEXT: usize = 200;
/// Buttons on one notice. Not documented.
pub const MAX_NOTIFY_ACTIONS: usize = 2;
/// Longest notice button title. Not documented.
pub const MAX_NOTIFY_ACTION_TITLE: usize = 32;
/// Rows of address-bar suggestions (widgets, section 3.4).
pub const MAX_SUGGESTIONS: usize = 6;
/// Longest suggestion title (widgets, section 3.4).
pub const MAX_SUGGESTION_TITLE: usize = 80;
/// Longest suggestion detail (widgets, section 3.4).
pub const MAX_SUGGESTION_DETAIL: usize = 120;
/// Highest suggestion score; a row without one counts as [`DEFAULT_SUGGESTION_SCORE`]
/// (ADR 0075).
pub const MAX_SUGGESTION_SCORE: u8 = 100;
/// The score of a suggestion row that names none (ADR 0075).
pub const DEFAULT_SUGGESTION_SCORE: u8 = 50;
/// Longest package path a suggestion row's icon may name: the package's own limit
/// (`package::path::MAX_PATH`).
pub const MAX_ICON_PATH: usize = 128;
/// Most segments of that path (`package::path::MAX_SEGMENTS`).
pub const MAX_ICON_PATH_SEGMENTS: usize = 4;
/// Longest keyword-mode address-bar text sent to a plugin. Not documented.
pub const MAX_OMNIBOX_TEXT: usize = 2_048;
/// Longest theme id in `theme_apply`: the theme crate's longest id (`theme::ID_LEN`).
pub const MAX_THEME_ID: usize = 128;
/// Longest message between a plugin's content scripts and its logic, in characters:
/// 16,384 characters are at most 64 KiB of UTF-8 (ADR 0035, "Messages"), and even
/// escaped as JSON they fit a message frame.
pub const MAX_PAGE_MESSAGE: usize = 16_384;
/// Longest frame identifier in `page_message` and `page_post`: DevTools frame ids are
/// 32 hexadecimal digits; the bound leaves room should their form change.
pub const MAX_FRAME_ID: usize = 64;
/// Longest clipboard text, in characters: 16,384 characters are at most 64 KiB of
/// UTF-8 (host-api, section 3.2: at most 64 KiB).
pub const MAX_CLIPBOARD_TEXT: usize = 16_384;
/// Longest selected text a command receives. Not documented; the same bound as the
/// clipboard.
pub const MAX_SELECTION_TEXT: usize = 16_384;
/// Longest text a `text_input` control sends (components, section 1).
pub const MAX_INPUT_TEXT: usize = 1_000;
/// Tabs one drop on a plugin control carries. Not documented.
pub const MAX_DROPPED_TABS: usize = 100;
/// Longest page dialog text reported to an agent (automation, section 7).
pub const MAX_DIALOG_TEXT: usize = 500;

/// Request headers of one `net_fetch` (storage-and-network, section 2.2).
pub const MAX_REQUEST_HEADERS: usize = 32;
/// Request header names and values together, in bytes (storage-and-network, section
/// 2.2).
pub const MAX_REQUEST_HEADER_BYTES: usize = 8 * 1024;
/// Response headers delivered with a `net_response`. Not documented.
pub const MAX_RESPONSE_HEADERS: usize = 128;
/// Longest header name. Not documented.
pub const MAX_HEADER_NAME: usize = 64;
/// Longest header value: the request headers' total.
pub const MAX_HEADER_VALUE: usize = 8 * 1024;

/// Shortest timer delay or interval any request may ask for. Outside agent sessions the
/// minimum is 60 s (host-api, section 3.1); whether a session is active is the
/// browser's to check, so the message itself is only held to the session minimum.
pub const MIN_TIMER_MS: u64 = 1_000;
