#!/usr/bin/env python3
"""ZabTerm - A Textual-based Zabbix alerts monitor."""

from __future__ import annotations

import asyncio
import configparser
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import httpx
from jeepney import DBusAddress, MessageType, new_method_call
from jeepney.io.asyncio import open_dbus_router
from rich.markup import escape
from textual.app import App, ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.reactive import reactive
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets import Button, DataTable, Footer, Header, Input, Static

NOTIFICATIONS_ADDRESS = DBusAddress(
    "/org/freedesktop/Notifications",
    bus_name="org.freedesktop.Notifications",
    interface="org.freedesktop.Notifications",
)

NOTIFICATION_URGENCY = {"low": 0, "normal": 1, "critical": 2}

NOTIFICATION_TIMEOUT = 5.0

ASSETS_DIR = Path(__file__).resolve().parent / "assets"

try:
    from importlib.metadata import version as _pkg_version

    __version__ = _pkg_version("zabterm")
except Exception:
    __version__ = "1.0.0"


class ZabbixAPIError(Exception):
    """Raised when the Zabbix API returns an error."""


class _AuthExpired(ZabbixAPIError):
    """Raised when the session token is rejected and a re-login may help."""


def _safe_int(value: Any, default: int = 0) -> int:
    """Convert API/config values (usually strings) to int without raising."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_priority(value: Any) -> int:
    """Coerce a Zabbix severity to 0-5; unknown/out-of-range becomes 0."""
    priority = _safe_int(value, 0)
    return priority if 0 <= priority <= 5 else 0


def notification_icon() -> str:
    """Return the packaged notification icon path, or "" when missing."""
    icon = ASSETS_DIR / "zabterm.png"
    return str(icon) if icon.is_file() else ""


def _row_key_value(row_key) -> Optional[str]:
    """Normalize a DataTable row key to a plain string trigger id."""
    if row_key is None:
        return None
    value = getattr(row_key, "value", row_key)
    if value is None:
        return None
    return str(value)


def load_wallust_theme() -> Optional[Theme]:
    """Load a Textual Theme from wallust colors in ~/.cache/wal/colors.json."""
    wal_path = Path.home() / ".cache" / "wal" / "colors.json"
    if not wal_path.exists():
        return None

    try:
        with wal_path.open("r") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return None

    if not isinstance(data, dict):
        return None

    special = data.get("special", {})
    colors = data.get("colors", {})
    if not isinstance(special, dict) or not isinstance(colors, dict):
        return None

    background = special.get("background")
    foreground = special.get("foreground")

    if not background or not foreground:
        return None

    # Map wallust colorN palette to Textual theme colors
    try:
        return Theme(
            name="wallust",
            primary=colors.get("color4", "#757E97"),
            secondary=colors.get("color5", "#80899A"),
            accent=colors.get("color3", "#7B7585"),
            foreground=foreground,
            background=background,
            success=colors.get("color2", "#8C7A5D"),
            warning=colors.get("color11", "#948CA0"),
            error=colors.get("color1", "#6F7888"),
            surface=colors.get("color0", "#403F40"),
            panel=colors.get("color8", "#9B9DA1"),
            dark=True,
        )
    except Exception:
        # A malformed colors.json (bad hex values etc.) must not crash startup.
        return None


class ZabbixAPI:
    """Simple async Zabbix API client with caching."""

    def __init__(
        self,
        url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        verify_ssl: bool = True,
    ):
        self.url = url.rstrip("/") + "/api_jsonrpc.php"
        self.username = username
        self.password = password
        # An empty api_key (e.g. "api_key =" in config) counts as absent.
        self.api_key = api_key.strip() if isinstance(api_key, str) else api_key
        if not self.api_key:
            self.api_key = None
        self.verify_ssl = verify_ssl
        self.auth_token = None
        self.use_api_key = self.api_key is not None

        # Cache for user macros (rarely change)
        self._macros_cache = {}
        self._macros_cache_time = {}
        self._macros_cache_ttl = 300  # 5 minutes

        # Cache for trigger data (short-lived), keyed by request parameters
        # so different severity/ack filters never serve each other's results.
        self._triggers_cache = None
        self._triggers_cache_key = None
        self._triggers_cache_time = 0
        self._triggers_cache_ttl = 5  # 5 seconds minimum between fetches

    async def _request_once(self, method: str, params: Optional[dict] = None) -> Any:
        """Make a single async API request (no re-login retry)."""
        payload = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}

        # Authenticate via the Authorization header. The legacy "auth"
        # request property is deprecated since Zabbix 7.0 and rejected
        # outright from 7.4 ("unexpected parameter auth"), so it must
        # never be sent (Bearer header is supported since 6.2).
        headers = {}
        token = self.api_key or self.auth_token
        if token and method != "user.login":
            headers = {"Authorization": f"Bearer {token}"}

        try:
            async with httpx.AsyncClient(verify=self.verify_ssl) as client:
                response = await client.post(
                    self.url, json=payload, headers=headers, timeout=10.0
                )
                try:
                    response.raise_for_status()
                except httpx.HTTPStatusError as e:
                    if e.response is not None and e.response.status_code in (401, 403):
                        raise _AuthExpired(
                            f"Authorization failed (HTTP {e.response.status_code})"
                        ) from e
                    raise
        except _AuthExpired:
            raise
        except httpx.HTTPError as e:
            raise ZabbixAPIError(f"Connection error: {e}") from e

        try:
            result = response.json()
        except ValueError as e:
            raise ZabbixAPIError(
                "Invalid response from Zabbix server (not JSON)"
            ) from e

        if not isinstance(result, dict):
            raise ZabbixAPIError("Invalid response from Zabbix server")

        if "error" in result:
            error = result["error"] or {}
            if isinstance(error, dict):
                detail = f"{error.get('message', '')} {error.get('data', '')}".lower()
            else:
                detail = str(error).lower()
            if any(
                marker in detail
                for marker in (
                    "not authorized",
                    "session terminated",
                    "invalid session",
                    "authorization failure",
                )
            ):
                raise _AuthExpired(f"API Error: {error}")
            raise ZabbixAPIError(f"API Error: {error}")

        return result.get("result")

    async def _request(self, method: str, params: Optional[dict] = None) -> Any:
        """Make async API request, re-logging in once if the session expired.

        Session tokens from user.login expire after the server-side
        session timeout; without this a long-running monitor would
        error on every refresh until restarted. API-key auth cannot
        re-login (and permanent tokens do not expire), so it is not
        retried.
        """
        try:
            return await self._request_once(method, params)
        except _AuthExpired as e:
            if self.use_api_key or method == "user.login":
                raise ZabbixAPIError(str(e)) from e
            await self.login()
            try:
                return await self._request_once(method, params)
            except _AuthExpired as retry_error:
                raise ZabbixAPIError(str(retry_error)) from retry_error

    async def login(self):
        """Authenticate with Zabbix."""
        if self.use_api_key:
            return
        token = await self._request_once(
            "user.login", {"username": self.username, "password": self.password}
        )
        if not token or not isinstance(token, str):
            raise ZabbixAPIError("Login failed: server returned no session token")
        self.auth_token = token

    async def get_triggers(
        self,
        min_severity: int = 0,
        only_unacknowledged: bool = False,
        force: bool = False,
    ):
        """Get active triggers (alerts) with caching."""
        current_time = time.time()
        cache_key = (min_severity, only_unacknowledged)

        # Return cached data if available for these exact parameters
        # and not expired
        if (
            not force
            and self._triggers_cache is not None
            and self._triggers_cache_key == cache_key
        ):
            age = current_time - self._triggers_cache_time
            if age < self._triggers_cache_ttl:
                return self._triggers_cache

        params = {
            "output": "extend",
            "selectHosts": ["hostid", "host", "name", "status"],
            "selectLastEvent": "extend",
            "selectItems": ["itemid", "name", "key_", "lastvalue"],
            "selectFunctions": ["function", "parameter"],
            "selectTags": "extend",
            "filter": {"value": 1},
            "min_severity": min_severity,
            "sortfield": "lastchange",
            "sortorder": "DESC",
            "monitored": True,
            "active": True,
            "skipDependent": True,
            "expandDescription": True,
            "expandName": True,
            "expandExpression": True,
            "expandData": True,
        }

        if only_unacknowledged:
            params["withLastEventUnacknowledged"] = True

        result = await self._request("trigger.get", params)
        if result is None:
            result = []

        # Update cache (timestamp at completion, not request start)
        self._triggers_cache = result
        self._triggers_cache_key = cache_key
        self._triggers_cache_time = time.time()

        return result

    async def get_user_macros(self, hostids: Optional[list] = None):
        """Get user macros for hosts and global macros with caching."""
        current_time = time.time()
        cache_key = "global" if not hostids else ",".join(sorted(map(str, hostids)))

        # Check cache
        if cache_key in self._macros_cache:
            age = current_time - self._macros_cache_time.get(cache_key, 0)
            if age < self._macros_cache_ttl:
                return self._macros_cache[cache_key]

        macros = {}
        complete = True

        # Get global macros - always fetch these
        try:
            global_params = {"output": ["macro", "value"], "globalmacro": True}
            global_macros = await self._request("usermacro.get", global_params)
            for m in global_macros or []:
                if m.get("macro") is not None:
                    macros[m["macro"]] = m.get("value", "")
        except Exception:
            complete = False

        # Get host-level macros if hostids provided (these override global)
        if hostids:
            try:
                host_params = {"output": ["macro", "value"], "hostids": hostids}
                host_macros = await self._request("usermacro.get", host_params)
                for m in host_macros or []:
                    if m.get("macro") is not None:
                        macros[m["macro"]] = m.get("value", "")
            except Exception:
                complete = False

        # Only cache complete results: caching a partial/empty result
        # after a transient failure would hide macros for the full TTL.
        if complete:
            self._macros_cache[cache_key] = macros
            self._macros_cache_time[cache_key] = time.time()

        return macros

    async def acknowledge_event(
        self, eventid: str, message: str = "Closed via ZabTerm"
    ):
        """Acknowledge and close an event."""
        # action is a bitmask: 1=close, 2=acknowledge, 4=add message, 8=change severity
        # To close a problem: close (1) + acknowledge (2) + message (4)
        # Combined: action=7 (1+2+4)
        params = {
            "eventids": [eventid],  # Must be array
            "action": 7,  # 1 (close) + 2 (acknowledge) + 4 (add message)
            "message": message,
        }
        result = await self._request("event.acknowledge", params)
        self._triggers_cache = None
        return result

    async def acknowledge_only(self, eventid: str):
        """Acknowledge an event without closing."""
        params = {
            "eventids": [eventid],  # Must be array
            "action": 2,  # 2 = acknowledge event
        }
        result = await self._request("event.acknowledge", params)
        self._triggers_cache = None
        return result

    async def add_message_to_event(self, eventid: str, message: str):
        """Add a message to an event."""
        params = {
            "eventids": [eventid],  # Must be array
            "action": 6,  # 2 (acknowledge) + 4 (add message)
            "message": message,
        }
        result = await self._request("event.acknowledge", params)
        self._triggers_cache = None
        return result

    async def get_event_acknowledges(self, eventid: str):
        """Get acknowledgment history for an event."""
        params = {
            "eventids": [eventid],  # Must be array
            "selectAcknowledges": "extend",
            "output": ["eventid"],
        }
        result = await self._request("event.get", params)
        if isinstance(result, list) and result:
            return result[0].get("acknowledges", []) or []
        return []


class StatsBar(Static):
    """Display statistics bar."""

    total_alerts = reactive(0)
    critical = reactive(0)
    high = reactive(0)
    average = reactive(0)
    warning = reactive(0)
    refreshing = reactive(False)

    def render(self) -> str:
        spinner = ""
        if self.refreshing:
            spinners = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
            spinner = f" {spinners[int(time.time() * 10) % len(spinners)]}"

        return (
            f"Total: {self.total_alerts} | "
            f"[bold red]Critical: {self.critical}[/] | "
            f"[red]High: {self.high}[/] | "
            f"[yellow]Average: {self.average}[/] | "
            f"[dim yellow]Warning: {self.warning}[/]"
            f"{spinner}"
        )






class MessageInputScreen(ModalScreen):
    """Screen for entering a message for an alert."""

    CSS = """
    MessageInputScreen {
        align: center middle;
    }

    #message-dialog {
        width: 60;
        height: auto;
        background: $surface;
        border: thick $primary;
        padding: 1 2;
    }

    #message-title {
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #message-input {
        width: 100%;
        margin-bottom: 1;
    }

    #button-container {
        layout: horizontal;
        height: auto;
        align: center middle;
    }

    Button {
        margin: 0 1;
    }
    """

    BINDINGS = [
        ("escape", "cancel", "Cancel"),
    ]

    def __init__(self, prompt: str = "Enter message:"):
        super().__init__()
        self.prompt = prompt

    def compose(self) -> ComposeResult:
        """Create child widgets."""
        with Container(id="message-dialog"):
            yield Static(self.prompt, id="message-title")
            yield Input(placeholder="Type your message here...", id="message-input")
            with Horizontal(id="button-container"):
                yield Button("Submit", variant="primary", id="submit-btn")
                yield Button("Cancel", variant="default", id="cancel-btn")

    def on_mount(self) -> None:
        """Focus the input when mounted."""
        self.query_one("#message-input", Input).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses."""
        if event.button.id == "submit-btn":
            message = self.query_one("#message-input", Input).value
            if message.strip():
                self.dismiss(message)
            else:
                self.app.notify("Message cannot be empty", severity="warning")
        else:
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Handle Enter key in input."""
        if event.value.strip():
            self.dismiss(event.value)
        else:
            self.app.notify("Message cannot be empty", severity="warning")

    def action_cancel(self) -> None:
        """Cancel action."""
        self.dismiss(None)


class ZabTerm(App):
    """Textual application for Zabbix monitoring."""

    CSS = """
    Screen {
        background: $surface;
    }

    StatsBar {
        dock: top;
        height: 1;
        background: $boost;
        color: $text;
        padding: 0 1;
    }

    #main-container {
        layout: horizontal;
        height: 100%;
    }

    #left-panel {
        width: 65%;
        layout: vertical;
    }

    #detail-panel {
        width: 35%;
        border: thick $success;
    }

    #detail-title {
        dock: top;
        height: 1;
        background: $success;
        content-align: center middle;
        text-style: bold;
    }

    #detail-content-widget {
        height: 100%;
        overflow-y: auto;
        padding: 1;
    }

    #critical-container {
        height: 60%;
        border: solid $primary;
    }

    #info-container {
        height: 40%;
        border: solid $accent;
    }

    .panel-title {
        dock: top;
        height: 1;
        background: $boost;
        content-align: center middle;
        text-style: bold;
    }

    DataTable {
        height: 100%;
    }

    .severity-0 { color: gray; }
    .severity-1 { color: white; }
    .severity-2 { color: yellow; }
    .severity-3 { color: orange; }
    .severity-4 { color: red; }
    .severity-5 { color: red; text-style: bold; }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("r", "refresh", "Refresh"),
        ("tab", "switch_table", "Switch Table"),
        ("ctrl+x", "close_alert", "Close Alert"),
        ("ctrl+a", "ack_alert", "Acknowledge"),
        ("ctrl+m", "message_alert", "Add Message"),
    ]

    def __init__(self, config_path: str = "config.ini"):
        super().__init__()
        self.config = self.load_config(config_path)
        self.zabbix = None
        self.stats_bar = StatsBar()
        self.triggers_cache = {}
        self.known_critical_alerts = set()  # Track critical alert IDs we've seen
        self.initial_load = True  # Flag to skip notifications on first load
        # Persist selected trigger ids (plain strings) across refreshes so a
        # table rebuild cannot silently drop the user's place in the list.
        self.last_selected_trigger_id: Optional[str] = None
        self.last_critical_trigger_id: Optional[str] = None
        self.last_info_trigger_id: Optional[str] = None
        # While True, ignore DataTable highlight events caused by clear/re-add
        # so they do not overwrite selection or the detail pane mid-refresh.
        self._restoring_selection = False
        self._refresh_lock = asyncio.Lock()
        self._detail_generation = 0
        # Cache of hostid-tuple -> (template ids, timestamp) for detail lookups
        self._template_cache: dict = {}
        self._wal_path = Path.home() / ".cache" / "wal" / "colors.json"
        self._wal_mtime = 0.0
        self._wal_registered = False

    def load_config(self, config_path: str) -> configparser.ConfigParser:
        """Load and validate configuration from INI file.

        Raises SystemExit with a readable message on any problem.
        (App.exit() cannot be used here: it is called before the app
        is running and does not stop construction.)
        """
        # interpolation=None: passwords/URLs containing "%" must not be
        # treated as interpolation syntax (which crashes on read).
        config = configparser.ConfigParser(interpolation=None)

        if not Path(config_path).exists():
            raise SystemExit(f"Config file not found: {config_path}")

        try:
            config.read(config_path)
        except configparser.Error as e:
            raise SystemExit(f"Invalid config file {config_path}: {e}") from e

        def _value(section: str, option: str) -> Optional[str]:
            """Stripped option value, or None when absent/empty."""
            if not config.has_option(section, option):
                return None
            value = config.get(section, option, raw=True).strip()
            return value or None

        if not _value("zabbix", "url"):
            raise SystemExit("Missing config: [zabbix] url")

        has_api_key = _value("zabbix", "api_key") is not None
        has_credentials = (
            _value("zabbix", "username") is not None
            and _value("zabbix", "password") is not None
        )

        if not has_api_key and not has_credentials:
            raise SystemExit("Must provide either api_key or username+password")

        # Fail fast on malformed typed values instead of crashing (or
        # silently misbehaving) later in the refresh loop.
        def _validate_ints(section: str, option: str, minimum, maximum=None):
            if not config.has_option(section, option):
                return
            raw = config.get(section, option, raw=True).strip()
            try:
                value = int(raw)
            except ValueError:
                raise SystemExit(
                    f"Invalid config: [{section}] {option} = {raw!r} "
                    f"(must be an integer)"
                ) from None
            if value < minimum or (maximum is not None and value > maximum):
                bound = f"{minimum}-{maximum}" if maximum is not None else f">= {minimum}"
                raise SystemExit(
                    f"Invalid config: [{section}] {option} = {value} "
                    f"(must be {bound})"
                )

        def _validate_bool(section: str, option: str):
            if not config.has_option(section, option):
                return
            raw = config.get(section, option, raw=True).strip()
            if raw.lower() not in ("1", "yes", "true", "on", "0", "no", "false", "off"):
                raise SystemExit(
                    f"Invalid config: [{section}] {option} = {raw!r} "
                    f"(must be true/false)"
                )

        _validate_ints("zabbix", "refresh_interval", 1)
        _validate_ints("display", "refresh_interval", 1)
        _validate_ints("display", "severity_filter", 0, 5)
        _validate_ints("display", "max_alerts", 0)
        _validate_bool("zabbix", "verify_ssl")
        _validate_bool("display", "show_acknowledged")
        _validate_bool("notifications", "enable")

        return config

    def compose(self) -> ComposeResult:
        """Create child widgets."""
        yield Header()
        yield self.stats_bar
        with Horizontal(id="main-container"):
            with Vertical(id="left-panel"):
                with Vertical(id="critical-container"):
                    yield Static("Critical & High Priority", classes="panel-title")
                    yield DataTable(id="critical-table")
                with Vertical(id="info-container"):
                    yield Static("Information & Low Priority", classes="panel-title")
                    yield DataTable(id="info-table")
            with Vertical(id="detail-panel"):
                yield Static("Alert Details", id="detail-title")
                yield Static(
                    "Select an alert to view details...", id="detail-content-widget"
                )
        yield Footer()

    def on_mount(self) -> None:
        """Set up the application on mount."""
        # Register and activate wallust theme if available
        wallust_theme = load_wallust_theme()
        if wallust_theme:
            self.register_theme(wallust_theme)
            self.theme = "wallust"
            self._wal_registered = True
            try:
                self._wal_mtime = self._wal_path.stat().st_mtime
            except OSError:
                self._wal_mtime = 0.0
        # Always poll so a theme that appears after startup is picked up
        self.set_interval(2, self._check_wallust_theme)

        critical_table = self.query_one("#critical-table", DataTable)
        info_table = self.query_one("#info-table", DataTable)

        critical_table.cursor_type = "row"
        info_table.cursor_type = "row"

        for table in [critical_table, info_table]:
            table.add_columns(
                "Severity", "Host", "Alert", "Status", "Last Change", "Ack"
            )

        verify_ssl = self.config.getboolean("zabbix", "verify_ssl", fallback=True)
        api_key = self.config.get("zabbix", "api_key", fallback=None)
        if isinstance(api_key, str):
            api_key = api_key.strip() or None

        if api_key:
            self.zabbix = ZabbixAPI(
                self.config.get("zabbix", "url"), api_key=api_key, verify_ssl=verify_ssl
            )
        else:
            self.zabbix = ZabbixAPI(
                self.config.get("zabbix", "url"),
                username=self.config.get("zabbix", "username"),
                password=self.config.get("zabbix", "password"),
                verify_ssl=verify_ssl,
            )

        # Initial login and data fetch
        self.run_worker(self._async_init(), exclusive=True)

        # Set up periodic refresh. Documented location is [zabbix];
        # [display] is still honored for existing configs.
        if self.config.has_option("zabbix", "refresh_interval"):
            refresh_interval = self.config.getint("zabbix", "refresh_interval")
        elif self.config.has_option("display", "refresh_interval"):
            refresh_interval = self.config.getint("display", "refresh_interval")
        else:
            refresh_interval = 10
        self.set_interval(refresh_interval, self.refresh_data)

        # Update spinner animation 10 times per second when refreshing
        self.set_interval(0.1, self._update_spinner)

    async def _async_init(self):
        """Async initialization."""
        try:
            assert self.zabbix is not None
            await self.zabbix.login()
            await self._do_refresh()
        except Exception as e:
            self.notify(f"Error connecting to Zabbix: {e}", severity="error")

    async def send_desktop_notification(
        self, title: str, message: str, urgency: str = "normal"
    ) -> None:
        """Send a desktop notification over D-Bus.

        Failures (no session bus, no notification daemon, slow daemon) are
        logged and otherwise ignored so monitoring keeps working.
        """
        icon = notification_icon()
        hints: dict = {"urgency": ("y", NOTIFICATION_URGENCY.get(urgency, 1))}
        if icon:
            # Standard hint understood by most daemons (and by Quickshell on
            # Omarchy, which only accepts theme names in app_icon).
            hints["image-path"] = ("s", icon)

        notification = new_method_call(
            NOTIFICATIONS_ADDRESS,
            "Notify",
            "susssasa{sv}i",
            (
                "ZabTerm",
                0,  # replaces_id: always create a new notification
                icon,
                title,
                message,
                [],  # actions
                hints,
                -1,  # expire_timeout: use the daemon's default
            ),
        )

        try:
            async with open_dbus_router(bus="SESSION") as router:
                reply = await asyncio.wait_for(
                    router.send_and_get_reply(notification),
                    timeout=NOTIFICATION_TIMEOUT,
                )
            if reply.header.message_type is MessageType.error:
                self.log(f"Desktop notification rejected: {reply.body[0]}")
        except Exception as e:
            self.log(f"Desktop notification failed: {e}")

    def send_terminal_bell(self) -> None:
        """Send a bell signal to the terminal (tmux will flag it with attention).

        Uses Textual's bell(), which writes through the terminal driver;
        writing "\\a" to stdout directly would interleave with the
        screen Textual is drawing.
        """
        self.bell()

    def _update_spinner(self) -> None:
        """Update spinner animation."""
        if self.stats_bar.refreshing:
            self.stats_bar.refresh()

    def _check_wallust_theme(self) -> None:
        """Poll wallust colors.json and refresh theme if it changed."""
        try:
            mtime = self._wal_path.stat().st_mtime
        except OSError:
            return
        if mtime == self._wal_mtime:
            return
        self._wal_mtime = mtime
        new_theme = load_wallust_theme()
        if new_theme:
            self.register_theme(new_theme)
            if self.theme == "wallust":
                self.refresh_css(animate=False)
            elif not self._wal_registered:
                # Theme appeared after startup: activate it, as at startup
                self._wal_registered = True
                self.theme = "wallust"

    def action_refresh(self) -> None:
        """Manual refresh action - bypasses cache."""
        self.refresh_data(force=True)

    def action_switch_table(self) -> None:
        """Switch focus between critical and info tables."""
        critical_table = self.query_one("#critical-table", DataTable)
        info_table = self.query_one("#info-table", DataTable)

        if critical_table.has_focus:
            if info_table.row_count > 0:
                info_table.focus()
                # Update detail pane with info table's current selection
                if info_table.cursor_row is not None and info_table.cursor_row < len(
                    info_table.ordered_rows
                ):
                    row_key = info_table.ordered_rows[info_table.cursor_row].key
                    self.show_detail_in_pane(row_key)
        else:
            if critical_table.row_count > 0:
                critical_table.focus()
                # Update detail pane with critical table's current selection
                if (
                    critical_table.cursor_row is not None
                    and critical_table.cursor_row < len(critical_table.ordered_rows)
                ):
                    row_key = critical_table.ordered_rows[critical_table.cursor_row].key
                    self.show_detail_in_pane(row_key)

    def _selected_trigger(self):
        """Return (trigger, event_id, acknowledged) for the focused table.

        Returns None (after notifying the user) when there is no usable
        selection. Shared by the close/ack/message actions.
        """
        critical_table = self.query_one("#critical-table", DataTable)
        info_table = self.query_one("#info-table", DataTable)

        active_table = critical_table if critical_table.has_focus else info_table

        if active_table.cursor_row is None or active_table.row_count == 0:
            self.notify("No alert selected", severity="warning")
            return None

        if active_table.cursor_row >= len(active_table.ordered_rows):
            self.notify("Invalid selection", severity="warning")
            return None

        trigger_id = _row_key_value(
            active_table.ordered_rows[active_table.cursor_row].key
        )

        if trigger_id is None or trigger_id not in self.triggers_cache:
            self.notify("Alert not found in cache", severity="error")
            return None

        trigger = self.triggers_cache[trigger_id]

        last_event = trigger.get("lastEvent", {})
        if isinstance(last_event, list):
            last_event = last_event[0] if last_event else {}
        if not isinstance(last_event, dict):
            last_event = {}

        event_id = last_event.get("eventid")
        if not event_id:
            self.notify("No event ID found for this alert", severity="error")
            return None

        acknowledged = str(last_event.get("acknowledged", "0")) == "1"
        return trigger, event_id, acknowledged

    def action_close_alert(self) -> None:
        """Close (acknowledge) the selected alert."""
        selected = self._selected_trigger()
        if selected is None:
            return
        trigger, event_id, acknowledged = selected

        if acknowledged:
            self.notify("Alert is already acknowledged", severity="info")
            # Still try to close it

        # Close the alert asynchronously
        self.run_worker(self._close_alert_async(event_id, trigger))

    def action_ack_alert(self) -> None:
        """Acknowledge the selected alert."""
        selected = self._selected_trigger()
        if selected is None:
            return
        trigger, event_id, acknowledged = selected

        if acknowledged:
            self.notify("Alert is already acknowledged", severity="info")
            return

        # Acknowledge the alert asynchronously
        self.run_worker(self._ack_alert_async(event_id, trigger))

    def action_message_alert(self) -> None:
        """Add a message to the selected alert."""
        selected = self._selected_trigger()
        if selected is None:
            return
        trigger, event_id, _acknowledged = selected

        # Show message input screen
        def handle_message(message: Optional[str]) -> None:
            if message:
                self.run_worker(self._add_message_async(event_id, message, trigger))

        self.push_screen(MessageInputScreen("Add message to alert:"), handle_message)

    def refresh_data(self, force: bool = False) -> None:
        """Trigger async data refresh."""
        self.run_worker(self._do_refresh(force=force), exclusive=True)

    async def _close_alert_async(self, event_id: str, trigger: dict) -> None:
        """Async method to close an alert."""
        try:
            host_name = (
                trigger["hosts"][0]["name"] if trigger.get("hosts") else "Unknown"
            )
            description = trigger.get("description", "Unknown")

            assert self.zabbix is not None
            await self.zabbix.acknowledge_event(event_id)

            # Escape markup characters in the notification message
            self.notify(
                f"Closed alert: {escape(host_name)} - {escape(description)}",
                severity="information",
            )

            # Refresh data to update the display
            await self._do_refresh(force=True)

        except Exception as e:
            self.notify(f"Failed to close alert: {escape(str(e))}", severity="error")

    async def _ack_alert_async(self, event_id: str, trigger: dict) -> None:
        """Async method to acknowledge an alert."""
        try:
            host_name = (
                trigger["hosts"][0]["name"] if trigger.get("hosts") else "Unknown"
            )
            description = trigger.get("description", "Unknown")

            assert self.zabbix is not None
            await self.zabbix.acknowledge_only(event_id)

            self.notify(
                f"Acknowledged: {escape(host_name)} - {escape(description)}",
                severity="information",
            )

            # Refresh data to update the display
            await self._do_refresh(force=True)

        except Exception as e:
            self.notify(
                f"Failed to acknowledge alert: {escape(str(e))}", severity="error"
            )

    async def _add_message_async(
        self, event_id: str, message: str, trigger: dict
    ) -> None:
        """Async method to add a message to an alert."""
        try:
            host_name = (
                trigger["hosts"][0]["name"] if trigger.get("hosts") else "Unknown"
            )
            description = trigger.get("description", "Unknown")

            assert self.zabbix is not None
            await self.zabbix.add_message_to_event(event_id, message)

            self.notify(
                f"Message added to: {escape(host_name)} - {escape(description)}",
                severity="information",
            )

            # Refresh data to update the display
            await self._do_refresh(force=True)

        except Exception as e:
            self.notify(f"Failed to add message: {escape(str(e))}", severity="error")

    def _remember_selection(self, table_id: Optional[str], row_key) -> None:
        """Record the user's selected trigger id for a table."""
        trigger_id = _row_key_value(row_key)
        if not trigger_id:
            return
        self.last_selected_trigger_id = trigger_id
        if table_id == "critical-table":
            self.last_critical_trigger_id = trigger_id
        elif table_id == "info-table":
            self.last_info_trigger_id = trigger_id

    def _snapshot_table_selection(
        self, table: DataTable
    ) -> tuple[Optional[str], Optional[int]]:
        """Capture the currently highlighted row as (trigger_id, cursor_row)."""
        if table.row_count <= 0:
            return None, None
        cursor_row = table.cursor_row
        if cursor_row is None or cursor_row >= len(table.ordered_rows):
            return None, cursor_row
        trigger_id = _row_key_value(table.ordered_rows[cursor_row].key)
        return trigger_id, cursor_row

    def _restore_table_cursor(
        self,
        table: DataTable,
        trigger_id: Optional[str],
        fallback_row: Optional[int],
    ) -> bool:
        """Restore cursor to a trigger id, or fall back to a row index.

        Returns True if the trigger id was found and selected.
        """
        if table.row_count <= 0:
            return False

        if trigger_id is not None:
            for idx, row in enumerate(table.ordered_rows):
                if _row_key_value(row.key) == trigger_id:
                    table.move_cursor(row=idx)
                    return True

        if fallback_row is not None:
            table.move_cursor(row=min(fallback_row, table.row_count - 1))
        return False

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Handle row selection - update detail pane."""
        if self._restoring_selection:
            return
        self._remember_selection(event.data_table.id, event.row_key)
        self.show_detail_in_pane(event.row_key)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Handle row highlight - update detail pane as cursor moves."""
        # Ignore programmatic highlights from clear/re-add during refresh so we
        # do not treat the temporary top-row flash as the user's selection.
        if self._restoring_selection:
            return
        # Only update if the event is from the currently focused table
        if not (event.row_key and event.data_table.has_focus):
            return

        # DataTable posts a highlight for row 0 when the first row is re-added
        # after clear(); that message is often delivered only after we have
        # already moved the cursor back. Ignore highlights that no longer match
        # the live cursor so selection cannot snap to the top alert.
        table = event.data_table
        event_key = _row_key_value(event.row_key)
        if table.row_count > 0 and table.cursor_row < len(table.ordered_rows):
            current_key = _row_key_value(table.ordered_rows[table.cursor_row].key)
            if (
                current_key is not None
                and event_key is not None
                and current_key != event_key
            ):
                return

        self._remember_selection(table.id, event.row_key)
        self.show_detail_in_pane(event.row_key)

    def show_detail_in_pane(self, row_key) -> None:
        """Update the detail pane with trigger information."""
        trigger_id = _row_key_value(row_key)
        if trigger_id is None or trigger_id not in self.triggers_cache:
            return

        trigger = self.triggers_cache[trigger_id]

        # Fetch macros async; exclusive so a slower earlier fetch cannot
        # overwrite a newer selection (e.g. top-row flash during refresh).
        self._detail_generation += 1
        generation = self._detail_generation
        self.run_worker(
            self._fetch_and_show_details(trigger, generation),
            exclusive=True,
            group="detail-pane",
        )

    async def _fetch_and_show_details(
        self, trigger: dict, generation: int
    ) -> None:
        """Fetch macros and update detail pane."""
        hosts = trigger.get("hosts") or []
        hostids = [
            host["hostid"]
            for host in hosts
            if isinstance(host, dict) and host.get("hostid")
        ]
        user_macros = {}
        acknowledges = []

        try:
            assert self.zabbix is not None
            # Get global and host-level macros
            user_macros = await self.zabbix.get_user_macros(hostids)

            # Also get template-level macros for the hosts (all hosts,
            # not just the first). Template ids are cached briefly so
            # cursor movement does not issue a host.get per row.
            if hostids:
                cache_key = tuple(sorted(str(h) for h in hostids))
                cached = self._template_cache.get(cache_key)
                if cached is not None and time.time() - cached[1] < 300:
                    template_ids = cached[0]
                else:
                    host_data = await self.zabbix._request(
                        "host.get",
                        {
                            "output": ["hostid"],
                            "hostids": hostids,
                            "selectParentTemplates": ["templateid"],
                        },
                    )
                    template_ids = []
                    for entry in host_data or []:
                        for t in entry.get("parentTemplates") or []:
                            if t.get("templateid"):
                                template_ids.append(t["templateid"])
                    template_ids = list(dict.fromkeys(template_ids))
                    self._template_cache[cache_key] = (template_ids, time.time())

                if template_ids:
                    # Fetch macros from templates - templates are stored as hostids
                    template_macros = await self.zabbix._request(
                        "usermacro.get",
                        {
                            "output": ["macro", "value"],
                            "hostids": template_ids,  # Use hostids for templates
                        },
                    )
                    # Add template macros (host/global macros take precedence)
                    for m in template_macros or []:
                        if m.get("macro") is not None and m["macro"] not in user_macros:
                            user_macros[m["macro"]] = m.get("value", "")

            # Get event acknowledgments
            last_event = trigger.get("lastEvent", {})
            if isinstance(last_event, list):
                last_event = last_event[0] if last_event else {}
            if not isinstance(last_event, dict):
                last_event = {}
            event_id = last_event.get("eventid")
            if event_id:
                acknowledges = await self.zabbix.get_event_acknowledges(event_id)

        except Exception as e:
            self.log(f"Error fetching macros: {e}")

        # Drop stale results if the user moved on while we were fetching
        if generation != self._detail_generation:
            return

        detail_widget = self.query_one("#detail-content-widget", Static)
        try:
            detail_widget.update(
                self._format_trigger_details(trigger, user_macros, acknowledges)
            )
        except Exception as e:
            self.log(f"Error formatting trigger details: {e}")
            detail_widget.update("Failed to load alert details.")

    def _format_trigger_details(
        self, trigger: dict, user_macros: dict, acknowledges: list = None
    ) -> str:
        """Format trigger details for display."""
        if acknowledges is None:
            acknowledges = []

        priority_names = {
            0: "Not classified",
            1: "Information",
            2: "Warning",
            3: "Average",
            4: "High",
            5: "Disaster",
        }

        priority = _safe_priority(trigger.get("priority", 0))
        severity = priority_names.get(priority, "Unknown")

        hosts = trigger.get("hosts") or []
        host_info = hosts[0] if hosts and isinstance(hosts[0], dict) else {}
        host_name = str(host_info.get("name") or "Unknown")
        host_id = str(host_info.get("host") or "Unknown")
        host_status = "Enabled" if str(host_info.get("status")) == "0" else "Disabled"

        last_event = trigger.get("lastEvent", {})
        if isinstance(last_event, list):
            last_event = last_event[0] if last_event else {}
        if not isinstance(last_event, dict):
            last_event = {}

        acknowledged = str(last_event.get("acknowledged", "0")) == "1"
        event_id = last_event.get("eventid") or "N/A"
        event_time = _safe_int(last_event.get("clock", 0))
        event_time_str = (
            datetime.fromtimestamp(event_time).strftime("%Y-%m-%d %H:%M:%S")
            if event_time > 0
            else "N/A"
        )
        event_opdata = str(last_event.get("opdata") or "")

        last_change = _safe_int(trigger.get("lastchange", 0))
        last_change_str = (
            datetime.fromtimestamp(last_change).strftime("%Y-%m-%d %H:%M:%S")
            if last_change > 0
            else "N/A"
        )

        if last_change > 0:
            duration = max(0, int(time.time()) - last_change)
            hours, remainder = divmod(duration, 3600)
            minutes, seconds = divmod(remainder, 60)
            duration_str = f"{hours}h {minutes}m {seconds}s"
        else:
            duration_str = "N/A"

        trigger_url = str(trigger.get("url") or "").strip()
        comments = str(trigger.get("comments") or "").strip()
        # Normalize expression - Zabbix escapes square brackets with backslashes
        # but Rich's escape() doesn't understand this, so we unescape them first
        expression = (
            str(trigger.get("expression") or "N/A")
            .strip()
            .replace("\\[", "[")
            .replace("\\]", "]")
        )
        error = str(trigger.get("error") or "").strip()

        # Get items early for macro replacement
        items = [i for i in (trigger.get("items") or []) if isinstance(i, dict)]

        def _sub(pattern, value, text):
            # Replacement via function so backslashes/group refs in the
            # value (e.g. Windows paths from macros) are inserted
            # literally instead of crashing re.sub or being interpreted.
            replacement = "" if value is None else str(value)
            return re.sub(pattern, lambda _m: replacement, text)

        # Replace built-in Zabbix macros with actual values
        if items:
            item_value = items[0].get("lastvalue", "")
            comments = _sub(r"\{ITEM\.(?:LAST)?VALUE\d*\}", item_value, comments)

        # Replace host macros
        comments = _sub(r"\{HOST\.NAME\}", host_name, comments)
        comments = _sub(r"\{HOST\.HOST\}", host_id, comments)

        # Replace event macros
        if event_opdata and "{" not in event_opdata:
            comments = _sub(r"\{EVENT\.OPDATA\}", event_opdata, comments)

        # Replace user-defined macros
        for macro, value in user_macros.items():
            # Handle both {$MACRO} and {$MACRO:"context"} formats
            # Escape the full macro and create a pattern that matches with optional context
            if macro.endswith("}"):
                base_macro = macro[:-1]  # Remove the closing brace
                pattern = re.escape(base_macro) + r"(?::[^}]+)?\}"
                comments = _sub(pattern, value, comments)
            else:
                # If macro doesn't end with }, just do a direct replacement
                comments = _sub(re.escape(macro), value, comments)

        tags = [t for t in (trigger.get("tags") or []) if isinstance(t, dict)]
        tags_str = (
            ", ".join(
                [
                    f"{escape(str(t.get('tag', '')))}:{escape(str(t.get('value', '')))}"
                    for t in tags
                ]
            )
            if tags
            else "None"
        )

        items_info = []
        current_values = []
        for item in items[:3]:
            item_name = str(item.get("name") or "Unknown")
            last_value = item.get("lastvalue", "N/A")
            items_info.append(f"  • {escape(item_name)}: {escape(str(last_value))}")
            if "pused" in str(item.get("key_") or "") or "percent" in item_name.lower():
                try:
                    val = float(last_value)
                    current_values.append(f"{val:.1f}%")
                except (ValueError, TypeError):
                    pass
        items_str = "\n".join(items_info) if items_info else "  None"

        current_value_str = ", ".join(current_values) if current_values else None

        details = f"""[bold yellow]Trigger Information[/bold yellow]

[cyan]ID:[/cyan] {trigger.get("triggerid", "N/A")}
[cyan]Description:[/cyan]
{escape(trigger.get("description", "N/A"))}

[cyan]Severity:[/cyan] {severity}
[cyan]Duration:[/cyan] {duration_str}"""

        if current_value_str:
            details += f"\n[cyan]Current:[/cyan] {current_value_str}"

        details += f"""

[bold yellow]Host Information[/bold yellow]
[cyan]Name:[/cyan] {escape(host_name)}
[cyan]ID:[/cyan] {escape(host_id)}
[cyan]Status:[/cyan] {host_status}

[bold yellow]Event Information[/bold yellow]
[cyan]Event ID:[/cyan] {escape(str(event_id))}
[cyan]Time:[/cyan] {event_time_str}
[cyan]Last Change:[/cyan] {last_change_str}
[cyan]Ack:[/cyan] {"Yes ✓" if acknowledged else "No ✗"}

[bold yellow]Expression[/bold yellow]
{escape(expression)}"""

        if error:
            details += f"\n\n[bold red]Error:[/bold red]\n{escape(error)}"

        if trigger_url:
            details += f"\n\n[cyan]URL:[/cyan] {escape(trigger_url)}"

        if comments:
            details += f"\n\n[bold yellow]Comments[/bold yellow]\n{escape(comments)}"

        if tags_str != "None":
            details += f"\n\n[bold yellow]Tags[/bold yellow]\n{tags_str}"

        if acknowledges:
            details += "\n\n[bold yellow]Acknowledgments[/bold yellow]"
            for ack in acknowledges:
                if not isinstance(ack, dict):
                    continue
                ack_time = _safe_int(ack.get("clock", 0))
                ack_time_str = (
                    datetime.fromtimestamp(ack_time).strftime("%Y-%m-%d %H:%M:%S")
                    if ack_time > 0
                    else "N/A"
                )
                ack_user = str(
                    ack.get("name") or ack.get("username") or "Unknown"
                )
                ack_message = str(ack.get("message") or "")
                ack_action = _safe_int(ack.get("action", 0))

                # Decode action flags (event.acknowledge bitmask:
                # 1 close, 2 acknowledge, 4 message, 8 severity,
                # 16 unacknowledge, 32 suppress, 64 unsuppress)
                action_parts = [
                    label
                    for bit, label in (
                        (1, "Closed"),
                        (2, "Acknowledged"),
                        (4, "Message added"),
                        (8, "Severity changed"),
                        (16, "Unacknowledged"),
                        (32, "Suppressed"),
                        (64, "Unsuppressed"),
                    )
                    if ack_action & bit
                ]

                action_str = ", ".join(action_parts) if action_parts else ""

                # Build the acknowledgment line
                details += f"\n  • [{ack_time_str}] {escape(ack_user)}"
                if action_str:
                    details += f" - {action_str}"

                # Always show message if present (on same line for short messages, new line for longer ones)
                if ack_message:
                    if len(ack_message) < 60 and "\n" not in ack_message:
                        details += f": {escape(ack_message)}"
                    else:
                        details += f"\n    [dim]→[/dim] {escape(ack_message)}"

        if items_info:
            details += f"\n\n[bold yellow]Items[/bold yellow]\n{items_str}"

        return details

    async def _do_refresh(self, force: bool = False) -> None:
        """Async data refresh."""
        # Serialize refreshes so a second run cannot snapshot the cursor while
        # another refresh has already cleared the tables (which resets to row 0).
        async with self._refresh_lock:
            await self._do_refresh_locked(force=force)

    async def _do_refresh_locked(self, force: bool = False) -> None:
        """Refresh implementation; caller must hold ``_refresh_lock``."""
        self.stats_bar.refreshing = True

        critical_table = self.query_one("#critical-table", DataTable)
        info_table = self.query_one("#info-table", DataTable)

        try:
            min_severity = self.config.getint("display", "severity_filter", fallback=0)
            show_ack = self.config.getboolean(
                "display", "show_acknowledged", fallback=True
            )

            assert self.zabbix is not None
            triggers = await self.zabbix.get_triggers(
                min_severity=min_severity, only_unacknowledged=not show_ack, force=force
            )

            # Normalize and validate BEFORE touching the tables: a
            # malformed trigger must never blank the display (the
            # previous code cleared the tables first, then crashed on
            # e.g. an out-of-range priority).
            normalized = []
            for t in triggers or []:
                if not isinstance(t, dict):
                    continue
                tid = t.get("triggerid")
                if tid is None or str(tid) == "":
                    continue
                t["triggerid"] = str(tid)
                if not isinstance(t.get("hosts"), list):
                    t["hosts"] = []
                t["description"] = str(t.get("description") or "Unknown")
                normalized.append(t)
            triggers = normalized

            # Apply configured ordering, then the display cap
            sort_by = (
                self.config.get("display", "sort_by", fallback="lastchange")
                .strip()
                .lower()
            )

            def _lastchange(t):
                return _safe_int(t.get("lastchange", 0))

            if sort_by == "priority":
                triggers.sort(
                    key=lambda t: (_safe_priority(t.get("priority")), _lastchange(t)),
                    reverse=True,
                )
            else:
                triggers.sort(key=_lastchange, reverse=True)

            max_alerts = self.config.getint("display", "max_alerts", fallback=0)
            if max_alerts > 0:
                triggers = triggers[:max_alerts]

            # Counts, pane split, and new-critical detection computed
            # from the validated list (notifications are sent later,
            # after the tables have been repopulated).
            severity_counts = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0, 5: 0}
            critical_triggers = []
            info_triggers = []
            for trigger in triggers:
                priority = _safe_priority(trigger.get("priority"))
                severity_counts[priority] += 1
                if priority >= 2:
                    critical_triggers.append(trigger)
                else:
                    info_triggers.append(trigger)

            current_critical_ids = {
                t["triggerid"]
                for t in triggers
                if _safe_priority(t.get("priority")) >= 4
            }
            new_critical_alerts = (
                set() if self.initial_load else current_critical_ids - self.known_critical_alerts
            )
            was_initial_load = self.initial_load

            # Snapshot selection AFTER the network call and IMMEDIATELY before
            # clear(), so we capture the latest cursor and never observe the
            # transient row-0 state left by a previous clear.
            focused_table_id = self.focused.id if self.focused is not None else None

            critical_selected_id, critical_cursor_row = self._snapshot_table_selection(
                critical_table
            )
            info_selected_id, info_cursor_row = self._snapshot_table_selection(
                info_table
            )

            # Prefer the durable per-table selection recorded from user input;
            # fall back to whatever the cursor is on right now.
            if self.last_critical_trigger_id is not None:
                critical_selected_id = self.last_critical_trigger_id
            if self.last_info_trigger_id is not None:
                info_selected_id = self.last_info_trigger_id

            if focused_table_id == "critical-table" and critical_selected_id:
                self.last_selected_trigger_id = critical_selected_id
            elif focused_table_id == "info-table" and info_selected_id:
                self.last_selected_trigger_id = info_selected_id

            # Suppress highlight handlers while tables are rebuilt: DataTable
            # re-highlights row 0 as soon as the first row is re-added, which
            # would otherwise look like the user selected the top alert.
            self._restoring_selection = True
            try:
                critical_table.clear()
                info_table.clear()
            except Exception:
                self._restoring_selection = False
                raise

            # Don't clear triggers_cache yet - we need it for the detail pane
            new_triggers_cache = {}

            severity_names = {
                0: ("Not classified", "gray"),
                1: ("Information", "white"),
                2: ("Warning", "yellow"),
                3: ("Average", "orange"),
                4: ("High", "red"),
                5: ("Disaster", "bold red"),
            }



            def _add_rows(table, pane_triggers):
                for trigger in pane_triggers:
                    priority = _safe_priority(trigger.get("priority"))
                    trigger_id = trigger["triggerid"]
                    new_triggers_cache[trigger_id] = trigger

                    sev_name, sev_color = severity_names.get(
                        priority, ("Unknown", "white")
                    )

                    hosts = trigger.get("hosts") or []
                    host0 = hosts[0] if hosts and isinstance(hosts[0], dict) else {}
                    host_name = str(host0.get("name") or "Unknown")
                    description = str(trigger.get("description") or "Unknown")

                    # Truncate description to fit on screen
                    if len(description) > 60:
                        description = description[:57] + "..."

                    last_event = trigger.get("lastEvent", {})
                    if isinstance(last_event, list):
                        last_event = last_event[0] if last_event else {}
                    if not isinstance(last_event, dict):
                        last_event = {}

                    acknowledged = str(last_event.get("acknowledged", "0")) == "1"
                    ack_status = "✓" if acknowledged else "✗"

                    last_change = _safe_int(trigger.get("lastchange", 0))
                    time_str = (
                        datetime.fromtimestamp(last_change).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                        if last_change > 0
                        else "N/A"
                    )

                    table.add_row(
                        f"[{sev_color}]{sev_name}[/]",
                        escape(host_name),
                        escape(description),
                        "PROBLEM",
                        time_str,
                        ack_status,
                        key=trigger_id,
                    )

            _add_rows(critical_table, critical_triggers)
            _add_rows(info_table, info_triggers)

            # Now update the triggers cache after all rows are added
            self.triggers_cache = new_triggers_cache

            # Restore each table's cursor by trigger id so reordering (sort by
            # lastchange) keeps the same alert selected.
            critical_restored = self._restore_table_cursor(
                critical_table, critical_selected_id, critical_cursor_row
            )
            info_restored = self._restore_table_cursor(
                info_table, info_selected_id, info_cursor_row
            )

            # Drop remembered ids that no longer exist in the result set
            if critical_selected_id and not critical_restored:
                if self.last_critical_trigger_id == critical_selected_id:
                    self.last_critical_trigger_id = (
                        _row_key_value(
                            critical_table.ordered_rows[critical_table.cursor_row].key
                        )
                        if critical_table.row_count > 0
                        else None
                    )
            if info_selected_id and not info_restored:
                if self.last_info_trigger_id == info_selected_id:
                    self.last_info_trigger_id = (
                        _row_key_value(
                            info_table.ordered_rows[info_table.cursor_row].key
                        )
                        if info_table.row_count > 0
                        else None
                    )

            # Restore focus to the table that had it before refresh
            if focused_table_id is not None:
                if (
                    focused_table_id == "critical-table"
                    and critical_table.row_count > 0
                ):
                    critical_table.focus()
                elif focused_table_id == "info-table" and info_table.row_count > 0:
                    info_table.focus()

            # Keep _restoring_selection set until after the next refresh so any
            # RowHighlighted messages posted during clear/re-add (the top-row
            # flash) are ignored. Then apply the real detail pane update.
            detail_trigger_id = None
            if focused_table_id == "critical-table":
                if critical_restored:
                    detail_trigger_id = critical_selected_id
                elif critical_table.row_count > 0:
                    detail_trigger_id = _row_key_value(
                        critical_table.ordered_rows[critical_table.cursor_row].key
                    )
            elif focused_table_id == "info-table":
                if info_restored:
                    detail_trigger_id = info_selected_id
                elif info_table.row_count > 0:
                    detail_trigger_id = _row_key_value(
                        info_table.ordered_rows[info_table.cursor_row].key
                    )

            self.call_after_refresh(
                self._finish_selection_restore,
                focused_table_id,
                detail_trigger_id,
            )

            self.stats_bar.total_alerts = len(triggers)
            self.stats_bar.critical = severity_counts[5]
            self.stats_bar.high = severity_counts[4]
            self.stats_bar.average = severity_counts[3]
            self.stats_bar.warning = severity_counts[2]
            self.stats_bar.refreshing = False

            # Calculate cache age
            assert self.zabbix is not None
            cache_age = time.time() - getattr(
                self.zabbix, "_triggers_cache_time", 0
            )
            cache_indicator = " [cached]" if cache_age < 1 else ""

            self.sub_title = (
                f"Last update: {datetime.now().strftime('%H:%M:%S')}{cache_indicator}"
            )

            # Notify about new critical alerts only after the tables
            # above have been repopulated (previously the tables sat
            # blank while notifications were sent one by one), and
            # skip the initial load to avoid a startup flood.
            self.known_critical_alerts = current_critical_ids
            self.initial_load = False
            if new_critical_alerts and not was_initial_load:
                # Terminal bell flags the tmux window regardless of
                # desktop-notification settings
                self.send_terminal_bell()

                notifications_enabled = self.config.getboolean(
                    "notifications", "enable", fallback=True
                )
                if notifications_enabled:
                    by_id = {t["triggerid"]: t for t in triggers}
                    sends = []
                    for trigger_id in new_critical_alerts:
                        trigger = by_id.get(trigger_id)
                        if not trigger:
                            continue
                        priority = _safe_priority(trigger.get("priority"))
                        hosts = trigger.get("hosts") or []
                        host0 = (
                            hosts[0] if hosts and isinstance(hosts[0], dict) else {}
                        )
                        host_name = str(host0.get("name") or "Unknown")
                        description = str(trigger.get("description") or "Unknown")
                        severity = {4: "High", 5: "Disaster"}.get(
                            priority, "Critical"
                        )
                        urgency = "critical" if priority == 5 else "normal"
                        sends.append(
                            self.send_desktop_notification(
                                f"Zabbix Alert: {severity}",
                                f"{host_name}: {description}",
                                urgency=urgency,
                            )
                        )
                    if sends:
                        await asyncio.gather(*sends)

        except Exception as e:
            self._restoring_selection = False
            self.stats_bar.refreshing = False
            self.notify(f"Error fetching data: {e}", severity="error")

    def _finish_selection_restore(
        self,
        focused_table_id: Optional[str],
        detail_trigger_id: Optional[str],
    ) -> None:
        """Clear the restore guard and sync the detail pane after a refresh."""
        self._restoring_selection = False

        if detail_trigger_id is None:
            # Nothing selected any more (e.g. all alerts cleared):
            # don't leave stale details of a vanished alert on screen
            try:
                self.query_one("#detail-content-widget", Static).update(
                    "Select an alert to view details..."
                )
            except Exception:
                pass
            return

        self.last_selected_trigger_id = detail_trigger_id
        if focused_table_id == "critical-table":
            self.last_critical_trigger_id = detail_trigger_id
        elif focused_table_id == "info-table":
            self.last_info_trigger_id = detail_trigger_id

        self.show_detail_in_pane(detail_trigger_id)


def main():
    """Entry point."""
    import os
    import argparse

    # Set process title for better identification in task managers
    try:
        import setproctitle

        setproctitle.setproctitle("zabterm")
    except ImportError:
        pass  # setproctitle not available, continue anyway

    # Set xterm terminal title
    sys.stdout.write("\033]0;zabterm\007")
    sys.stdout.flush()

    # Fix tmux rendering issues by ensuring proper color support
    if os.environ.get("TMUX"):
        # We're running inside tmux
        # Force 256 color support if not already set
        if "TERM" in os.environ and "256color" not in os.environ["TERM"]:
            # Try to use screen-256color or tmux-256color
            if "screen" in os.environ["TERM"]:
                os.environ["TERM"] = "screen-256color"
            elif "tmux" in os.environ["TERM"]:
                os.environ["TERM"] = "tmux-256color"
            else:
                os.environ["TERM"] = "xterm-256color"

    parser = argparse.ArgumentParser(
        description="ZabTerm - Terminal-based Zabbix alerts monitor",
        epilog="Config file is searched in: ./config.ini, ~/.config/zabterm/config.ini, ~/.zabterm.ini",
    )
    parser.add_argument(
        "config",
        nargs="?",
        help="Path to config file (optional if config exists in standard location)",
    )
    parser.add_argument(
        "--version", action="version", version=f"zabterm {__version__}"
    )

    args = parser.parse_args()

    # Look for config in multiple locations
    if args.config:
        config_file = args.config
    else:
        config_locations = [
            "config.ini",  # Current directory
            os.path.expanduser("~/.config/zabterm/config.ini"),  # XDG config
            os.path.expanduser("~/.zabterm.ini"),  # Home directory
            os.path.join(os.path.dirname(__file__), "config.ini"),  # Package directory
        ]

        config_file = None
        for location in config_locations:
            if os.path.exists(location):
                config_file = location
                break

        if not config_file:
            print("Error: No config file found. Please create one at:")
            print("  ~/.config/zabterm/config.ini")
            print("or provide path as argument: zabterm /path/to/config.ini")
            print(
                "\nExample config (config.ini.example) can be found in the zabterm source directory."
            )
            sys.exit(1)

    app = ZabTerm(config_path=config_file)
    app.run()


if __name__ == "__main__":
    main()
