"""NiceGUI appearance preferences stored by the shared local config backend."""
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ui.i18n import DEFAULT_LOCALE, LANGUAGE_CONFIG_KEY, LANGUAGE_NAMES, normalize_locale
from utils.config import load_config, save_config

DESKTOP_LANGUAGE_KEY = 'nicegui_ui_language'
DESKTOP_THEME_KEY = 'nicegui_theme'
DESKTOP_CLOSE_ACTION_KEY = 'nicegui_close_action'
DEFAULT_CLOSE_ACTION = 'tray'
DEFAULT_THEME = 'default'
THEME_LABELS = MappingProxyType({
    DEFAULT_THEME: '默认',
    'dark-green': '绿色 (暗绿)',
    'warm-yellow': '深色暖黄',
    'light-blue': '浅色蓝',
    'light-green': '浅色绿',
})
_LEGACY_THEME_IDS = {label: theme for theme, label in THEME_LABELS.items()}


@dataclass(frozen=True)
class DesktopPreferences:
    locale: str = DEFAULT_LOCALE
    theme: str = DEFAULT_THEME


def normalize_theme(value: object) -> str:
    if isinstance(value, str):
        return value if value in THEME_LABELS else _LEGACY_THEME_IDS.get(value, DEFAULT_THEME)
    return DEFAULT_THEME


def desktop_close_action(config: Mapping[str, object]) -> str:
    """Honor an explicit exit preference; otherwise default to the system tray."""
    return 'exit' if config.get(DESKTOP_CLOSE_ACTION_KEY) == 'exit' else DEFAULT_CLOSE_ACTION


def desktop_preferences_from_config(config: Mapping[str, object]) -> DesktopPreferences:
    """Inherit legacy selections when unset, without modifying the legacy keys."""
    return DesktopPreferences(
        locale=normalize_locale(config.get(DESKTOP_LANGUAGE_KEY, config.get(LANGUAGE_CONFIG_KEY))),
        theme=normalize_theme(config.get(DESKTOP_THEME_KEY, config.get('theme'))),
    )


def load_desktop_preferences() -> DesktopPreferences:
    """Read startup choices without creating or writing a settings file."""
    try:
        return desktop_preferences_from_config(load_config(strict=True))
    except (OSError, UnicodeError, ValueError):
        return DesktopPreferences()


def save_desktop_preferences(locale: object, theme: object) -> bool:
    """Save only valid canonical IDs; don't change the currently active UI."""
    if not isinstance(locale, str) or locale not in LANGUAGE_NAMES:
        return False
    if not isinstance(theme, str) or theme not in THEME_LABELS:
        return False
    try:
        return save_config({DESKTOP_LANGUAGE_KEY: locale, DESKTOP_THEME_KEY: theme}, strict=True) is True
    except (OSError, UnicodeError, ValueError):
        return False
