"""Shared visual design tokens for Trailmark.

Single source of truth for the GUI stylesheet *and* the HTML report palette.
The two used to carry independent hardcoded copies of the same colors and
drifted apart; both now read from :data:`PALETTE`.
"""

from __future__ import annotations

from string import Template

# Dark palette (slate surfaces, soft indigo accent). Contrast between text
# and the darkest surface is > 10:1; muted text stays above 4.5:1.
PALETTE = {
    "bg": "#101318",            # window background
    "surface": "#161b22",       # panels, toolbar, tables
    "surface_alt": "#1b212b",   # inputs, alternating rows
    "raised": "#1f2631",        # menus, popovers, buttons
    "hover": "#252d3a",         # hover fills
    "border": "#272f3c",        # hairline borders
    "border_strong": "#3a4457", # focused/hovered borders, scrollbar handles
    "text": "#dde3ee",
    "muted": "#949eb0",
    "faint": "#606b7e",
    "accent": "#7aa2f7",        # primary accent (soft indigo)
    "accent_soft": "#1e3054",   # accent-tinted fills (menu selection, chips)
    "accent_dim": "#24395e",    # table selection
    "danger": "#f7768e",
    "danger_bg": "#3a2430",     # suspicious row background
    "danger_text": "#ffc2ca",   # suspicious row foreground
    "warn": "#e0af68",
    "ok": "#9ece6a",
}


_QSS = Template("""
* { outline: 0; }

QMainWindow, QDialog { background-color: $bg; }
QWidget {
    background-color: $bg;
    color: $text;
    font-family: 'Segoe UI Variable Text', 'Segoe UI', sans-serif;
    font-size: 12px;
}
QToolTip {
    background-color: $raised;
    color: $text;
    border: 1px solid $border_strong;
    border-radius: 4px;
    padding: 6px 8px;
}

/* ---- Menu bar & menus -------------------------------------------------- */
QMenuBar { background-color: $surface; border-bottom: 1px solid $border; padding: 2px 6px; }
QMenuBar::item { background: transparent; padding: 4px 10px; border-radius: 5px; }
QMenuBar::item:selected { background-color: $hover; }
QMenu {
    background-color: $raised;
    border: 1px solid $border_strong;
    border-radius: 6px;
    padding: 5px;
}
QMenu::item { padding: 6px 26px 6px 12px; border-radius: 4px; background: transparent; }
QMenu::item:selected { background-color: $accent_soft; color: #ffffff; }
QMenu::item:disabled { color: $faint; }
QMenu::separator { height: 1px; background-color: $border; margin: 5px 8px; }

/* ---- Toolbars ----------------------------------------------------------- */
QToolBar { background-color: $surface; border: none; border-bottom: 1px solid $border; padding: 5px 8px; }
QToolBar::separator { background-color: $border; width: 1px; margin: 4px 6px; }
QToolBar QLabel { background: transparent; color: $muted; }
QToolButton { background: transparent; color: $text; border: none; border-radius: 6px; padding: 5px 8px; }
QToolButton:hover { background-color: $hover; }
QToolButton:pressed, QToolButton:checked { background-color: $accent_soft; color: #ffffff; }

/* ---- Inputs -------------------------------------------------------------- */
QLineEdit, QComboBox, QDateTimeEdit {
    background-color: $surface_alt;
    color: $text;
    border: 1px solid $border;
    border-radius: 6px;
    padding: 5px 9px;
    selection-background-color: $accent;
    selection-color: #0c0f14;
}
QLineEdit:hover, QComboBox:hover, QDateTimeEdit:hover { border-color: $border_strong; }
QLineEdit:focus, QComboBox:focus, QDateTimeEdit:focus { border-color: $accent; background-color: $surface; }
QLineEdit:disabled, QComboBox:disabled, QDateTimeEdit:disabled { color: $faint; border-color: $border; background-color: $surface; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView {
    background-color: $raised;
    color: $text;
    border: 1px solid $border_strong;
    border-radius: 6px;
    padding: 4px;
    selection-background-color: $accent_soft;
    selection-color: #ffffff;
}
QDateTimeEdit::up-button, QDateTimeEdit::down-button { background: transparent; border: none; width: 16px; }

QPlainTextEdit, QTextBrowser {
    background-color: $surface;
    color: $text;
    border: 1px solid $border;
    border-radius: 8px;
    padding: 4px;
    selection-background-color: $accent;
    selection-color: #0c0f14;
}

/* ---- Buttons & checkboxes ------------------------------------------------ */
QPushButton {
    background-color: $raised;
    color: $text;
    border: 1px solid $border;
    border-radius: 6px;
    padding: 5px 14px;
}
QPushButton:hover { background-color: $hover; border-color: $border_strong; }
QPushButton:pressed { background-color: $accent_soft; border-color: $accent; }
QPushButton:disabled { color: $faint; }

QCheckBox { spacing: 7px; background: transparent; color: $muted; }
QCheckBox:hover { color: $text; }
QCheckBox:disabled { color: $faint; }
QCheckBox::indicator {
    width: 15px; height: 15px;
    border-radius: 4px;
    border: 1px solid $border_strong;
    background-color: $surface_alt;
}
QCheckBox::indicator:hover { border-color: $accent; }
QCheckBox::indicator:checked { background-color: $accent; border-color: $accent; }
QCheckBox::indicator:disabled { border-color: $border; background-color: $surface; }

/* ---- Tables & lists ------------------------------------------------------ */
QTableView, QListWidget, QTreeView {
    background-color: $surface;
    alternate-background-color: $surface_alt;
    border: 1px solid $border;
    border-radius: 8px;
    selection-background-color: $accent_dim;
    selection-color: #ffffff;
    gridline-color: transparent;
}
QListWidget::item { padding: 6px 8px; border-radius: 4px; }
QHeaderView { background: transparent; border: none; }
QHeaderView::section {
    background-color: $surface;
    color: $muted;
    font-size: 11px;
    font-weight: 600;
    padding: 7px 8px;
    border: none;
    border-bottom: 1px solid $border;
    border-right: 1px solid $surface_alt;
}
QHeaderView::section:hover { color: $text; background-color: $surface_alt; }
QTableCornerButton::section { background-color: $surface; border: none; }

/* ---- Splitters & scrollbars ---------------------------------------------- */
QSplitter::handle { background-color: transparent; }
QSplitter::handle:horizontal { width: 5px; }
QSplitter::handle:vertical { height: 5px; }
QSplitter::handle:hover { background-color: $accent_soft; }

QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background-color: $border_strong; border-radius: 4px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background-color: $faint; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background-color: $border_strong; border-radius: 4px; min-width: 28px; }
QScrollBar::handle:horizontal:hover { background-color: $faint; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0px; height: 0px; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

/* ---- Status bar & progress ------------------------------------------------ */
QStatusBar { background-color: $surface; color: $muted; border-top: 1px solid $border; }
QStatusBar QLabel { background: transparent; color: $muted; }
QStatusBar::item { border: none; }
QProgressBar { background-color: $surface_alt; border: none; border-radius: 4px; max-height: 8px; }
QProgressBar::chunk { background-color: $accent; border-radius: 4px; }

/* ---- Named roles ----------------------------------------------------------- */
QLabel#sectionLabel {
    background: transparent;
    color: $faint;
    font-size: 10px;
    font-weight: 700;
    padding: 6px 2px 3px 2px;
}
QLabel#statsLabel { background: transparent; color: $muted; font-size: 11px; padding: 2px; }

QPushButton#chipAccent, QPushButton#chipDanger, QPushButton#chipNeutral,
QPushButton#chipInclude, QPushButton#chipExclude {
    background: transparent;
    color: $muted;
    border: 1px solid $border;
    border-radius: 10px;
    padding: 2px 11px;
    font-size: 11px;
}
QPushButton#chipAccent:hover, QPushButton#chipDanger:hover, QPushButton#chipNeutral:hover {
    color: $text;
    border-color: $border_strong;
    background-color: $hover;
}
QPushButton#chipAccent:checked { background-color: $accent_soft; border-color: $accent; color: #ffffff; }
QPushButton#chipDanger:checked { background-color: $danger_bg; border-color: $danger; color: #ffffff; }
QPushButton#chipInclude { background-color: $accent_soft; border-color: $accent; color: #dbe7ff; }
QPushButton#chipExclude { background-color: $danger_bg; border-color: $danger; color: $danger_text; }
QPushButton#chipInclude:hover, QPushButton#chipExclude:hover { background-color: $hover; color: #ffffff; }
""")


def build_stylesheet() -> str:
    """Return the application-wide Qt stylesheet rendered from the palette."""
    return _QSS.substitute(PALETTE)
