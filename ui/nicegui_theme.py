"""Local Material 3-inspired design tokens for the NiceGUI desktop UI."""
from nicegui import ui


ALERT_SURFACE = '#fbfdff'
ALERT_INK = '#192337'
ALERT_MUTED = '#4e5c72'
ALERT_BORDER = '#dbe3f0'
ALERT_PRIMARY = '#24569e'
ALERT_TINT = '#d9e8ff'
ALERT_FONT = 'Microsoft YaHei UI'
ALERT_BODY_SIZE = 14
ALERT_TITLE_SIZE = 20


_CSS = """
:root {
  color-scheme: light;
  scrollbar-gutter: stable;
  --vw-ink: #192337; --vw-muted: #4e5c72; --vw-border: #dbe3f0;
  --vw-bg: #f1f5fc; --vw-primary: #24569e; --vw-picked: #d9e8ff;
}
body { background: var(--vw-bg); color: var(--vw-ink); font-family: 'Segoe UI', 'Microsoft YaHei UI', sans-serif; }
.nicegui-content { padding: 0; gap: 0; }
.vw-top { background: #f9fbff; color: var(--vw-ink); border-bottom: 1px solid var(--vw-border); }
.vw-logo { display: grid; place-items: center; width: 38px; height: 38px; border-radius: 14px; background: var(--vw-picked); color: #174377; }
.vw-shell { display: flex; align-items: flex-start; width: 100%; min-height: calc(100vh - 64px); }
.vw-nav { position: sticky; top: 80px; flex: 0 0 180px; min-height: calc(100vh - 80px); padding: 18px 10px; gap: 6px; }
.vw-nav-btn { width: 100%; padding-inline: 12px; justify-content: flex-start; color: var(--vw-muted); text-align: left; }
.vw-nav-btn .q-btn__content { justify-content: flex-start; flex-wrap: nowrap; white-space: nowrap; gap: 8px; }
.vw-nav-btn .q-btn__content > .q-icon { flex: 0 0 auto; margin-inline: 0; }
.vw-nav-active { background: var(--vw-picked); color: #143e74; }
.vw-workspace { flex: 1; min-width: 0; max-width: 1360px; width: 100%; margin: 0 auto; padding: 24px clamp(16px, 3vw, 42px) 40px; }
.vw-tool-btn { max-width: 100%; min-width: 0; }
.vw-tool-btn .q-btn__content { flex-wrap: nowrap; gap: 8px; }
.vw-tool-btn .vw-tool-icon { flex: 0 0 20px; width: 20px; overflow: hidden; }
.vw-tool-btn .vw-tool-label { min-width: 0; white-space: normal; overflow-wrap: anywhere; }
.vw-card { width: 100%; border: 1px solid var(--vw-border); border-radius: 22px; background: #fbfdff; box-shadow: none; padding: 20px; }
.vw-hero { background: linear-gradient(120deg, #dceafe, #edf4ff 70%); border-color: #cedff7; padding: clamp(22px, 4vw, 44px); }
.vw-title { font-size: clamp(25px, 3.6vw, 40px); line-height: 1.22; letter-spacing: -.025em; font-weight: 700; }
.vw-muted { color: var(--vw-muted); }
.vw-kicker { font-size: 12px; font-weight: 700; letter-spacing: .14em; color: #244c82; }
.vw-pills { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); width: 100%; gap: 12px; }
.vw-pill { background: #fbfdff; border-radius: 18px; border: 1px solid var(--vw-border); min-width: 0; padding: 14px; }
.vw-log { border-radius: 12px; background: #eef3fb; color: #26374e; padding: 8px 12px; }
.vw-log .q-scrollarea__content { width: 100%; overflow-wrap: anywhere; }
.vw-alert { max-width: min(480px, calc(100vw - 36px)); }
.vw-popup-dialog .q-dialog__inner { justify-content: flex-end; padding: 16px; }
.vw-alert-title { font-size: 20px; font-weight: 650; line-height: 1.3; }
.vw-alert-icon { box-sizing: content-box; background: var(--vw-picked); color: var(--vw-primary); border-radius: 14px; padding: 8px; }
@media (max-width: 800px) {
  .vw-nav { flex-basis: 172px; }
  .vw-workspace { padding-inline: 14px; }
}
"""


_PALETTES = {
    'light-blue': ('#dbeeff', '#185c9e', '#d1e6fb', '#eff7ff', '#b8d5ef'),
    'light-green': ('#e8f4e9', '#256743', '#cdebd2', '#f7fff8', '#bdd9c3'),
    'dark-green': ('#151f1a', '#7ac598', '#284635', '#202e28', '#3e5549'),
    'warm-yellow': ('#251f16', '#edc675', '#57442a', '#352a1c', '#655339'),
}


def apply_theme(theme='default'):
    palette = _PALETTES.get(theme)
    dark = theme in ('dark-green', 'warm-yellow')
    ui.dark_mode(dark)
    ui.colors(primary=palette[1] if palette else '#24569e', secondary='#4c61a0', accent='#315e97',
              positive='#237252', negative='#b3261e', info='#28638b', warning='#a95900')
    ui.add_css(_CSS)
    if palette:
        bg, primary, picked, surface, border = palette
        ink, muted = ('#f0eee5', '#cdc9bd') if dark else ('#192337', '#4e5c72')
        ui.add_css(f'''
:root {{ color-scheme: {'dark' if dark else 'light'}; --vw-bg: {bg}; --vw-primary: {primary};
  --vw-picked: {picked}; --vw-border: {border}; --vw-ink: {ink}; --vw-muted: {muted}; }}
.vw-card, .vw-top, .vw-pill {{ background: {surface}; }}
.vw-hero, .vw-log {{ background: {picked}; color: {ink}; }}
.vw-logo, .vw-nav-active, .vw-kicker {{ color: {primary}; }}
''')
