"""Self-contained, font-independent artwork for the cleanup cards."""

from base64 import b64encode
from functools import lru_cache


def _tile(color, drawing):
    return f'<rect x="5" y="5" width="86" height="86" rx="23" fill="{color}"/>' + drawing


def _disc(color):
    return f'<circle cx="48" cy="48" r="44" fill="{color}"/>'


_ELEPHANT = '''
<defs>
  <linearGradient id="hide" x2=".4" y2="1">
    <stop stop-color="#13777a"/><stop offset="1" stop-color="#00353e"/>
  </linearGradient>
  <linearGradient id="ear" x2="1" y2=".6">
    <stop stop-color="#41c2b0"/><stop offset="1" stop-color="#08777a"/>
  </linearGradient>
</defs>
<path fill="#00343a" d="M22 49h38v32H48l-3-18-9 1-1 17H23z"/>
<path d="M17 39Q6 42 6 60" fill="none" stroke="#07545a" stroke-width="4"/>
<path fill="url(#hide)" d="M9 84l3-31Q14 26 40 30C48 15 69 15 76 30
  C81 43 88 37 85 26L78 18Q77 15 82 13C95 17 99 43 86 52
  Q78 57 71 52Q70 61 64 65L65 84H49Q47 70 42 66Q35 64 29 68L26 84Z"/>
<path fill="#002e36" d="M61 29C34 12 20 39 38 55Q45 62 51 57Z"/>
<path fill="url(#ear)" d="M58 27C34 15 22 37 41 52Q48 58 52 48Z"/>
<path fill="#85e3d1" d="M34 39Q31 23 53 27Q37 28 34 39"/>
<path fill="#fff6dc" d="M64 51Q74 62 86 56Q75 70 62 59Z"/>
<circle cx="66" cy="39" r="4.5"/><circle cx="67" cy="40" r="2.8" fill="#012f35"/>
<path d="M60 32l9 2" stroke="#013f43" stroke-width="3.8"/>
<path fill="#29908a" d="M17 84a4 4 0 0 1 8 0M55 84a4 4 0 0 1 8 0"/>
'''

_CLOCK = '''
<defs><linearGradient id="sky" x2=".2" y2="1">
  <stop stop-color="#58caff"/><stop offset="1" stop-color="#1461ec"/>
</linearGradient></defs>
<circle cx="48" cy="48" r="44" fill="url(#sky)"/>
<circle cx="48" cy="48" r="33" fill="none" stroke="white" stroke-width="5"/>
<path d="M48 27V49L63 58" stroke="white" stroke-width="7" fill="none"/>
<circle cx="48" cy="49" r="4.8"/>
'''

_CHROME = (
    _disc('#26a55a')
    + '<path fill="#ed4339" d="M10 26A44 44 0 0 1 86 26H48L29 59Z"/>'
    '<path fill="#fcbb10" d="M48 26H86A44 44 0 0 1 48 92L67 59Z"/>'
    '<circle cx="48" cy="48" r="21"/><circle cx="48" cy="48" r="17" fill="#2285f5"/>'
)

_EDGE = '''
<defs><linearGradient id="wave" x1="0" y1="1" x2="1" y2="0">
  <stop stop-color="#1379ee"/><stop offset=".55" stop-color="#04bbdb"/>
  <stop offset="1" stop-color="#4ae68b"/>
</linearGradient></defs>
<path fill="#1050ae" d="M35 36C12 61 50 86 86 67A44 44 0 0 1 5 48Z"/>
<path fill="#1185e6" d="M5 48Q24 15 53 35C22 36 19 80 57 91A44 44 0 0 1 5 48"/>
<path fill="url(#wave)" d="M4 51C3-9 91-12 92 41C92 70 48 69 45 49
  C68 62 71 26 40 26Q17 26 4 51"/>
'''

_CODE = (
    '<path fill="#0865ae" d="M6 29L17 21L79 64L69 87L6 37Z"/>'
    '<path fill="#168ef0" d="M6 59L69 9L80 31L17 75L6 67Z"/>'
    '<path fill="#25b1fa" d="M69 9L90 18V78L69 87Z"/>'
)

_APPS = (
    '<rect x="7" y="7" width="37" height="37" rx="10" fill="#377efa"/>'
    '<rect x="52" y="7" width="37" height="37" rx="18" fill="#ffa737"/>'
    '<rect x="7" y="52" width="37" height="37" rx="10" fill="#19c1a3"/>'
    '<rect x="52" y="52" width="37" height="37" rx="10" fill="#9267f7"/>'
)

_ART = {
    'gradle': _ELEPHANT,
    '临时': _CLOCK,
    'chrome': _CHROME,
    'chromium': _CHROME.replace('#26a55a', '#497cc9').replace('#ed4339', '#80adeb')
                       .replace('#fcbb10', '#bbdcff'),
    'edge': _EDGE,
    'vs code insiders': _CODE.replace('#0865ae', '#006550').replace('#168ef0', '#12ad88')
                             .replace('#25b1fa', '#41d9a7'),
    'vs code': _CODE,
    '微信': _tile('#09c968',
        '<path d="M23 56C-2 33 37 6 59 28L64 36Q37 35 35 59L31 59L21 65Z"/>'
        '<path d="M74 69C96 49 57 26 42 49Q29 73 64 73L77 78Z"/>'
        '<g fill="#079952"><circle cx="30" cy="36" r="3.5"/><circle cx="47" cy="36" r="3.5"/>'
        '<circle cx="53" cy="54" r="3"/><circle cx="68" cy="54" r="3"/></g>'),
    '图形': _tile('#634be2',
        '<rect x="16" y="20" width="64" height="50" rx="7" fill="#a0dfff"/>'
        '<circle cx="33" cy="35" r="8" fill="#ffe882"/>'
        '<path fill="#326cef" d="M16 60L34 46L59 70H22Q16 70 16 60"/>'
        '<path fill="#0dd0ac" d="M34 70L62 35L80 56V63Q80 70 73 70Z"/>'
        '<path stroke="white" stroke-width="5" d="M35 78H61"/>'),
    '系统日志': (
        '<path fill="#418df4" d="M16 7H59L81 29V89H16Z"/>'
        '<path fill="#b4ebff" d="M59 7V29H81Z"/>'
        '<path stroke="white" stroke-width="6" d="M30 42H66M30 56H66M30 70H51"/>'),
    '开发': _tile('#263b63',
        '<path fill="none" stroke="#60e6d8" stroke-width="7" d="M31 33L16 48L31 63M65 33L80 48L65 63"/>'
        '<path stroke="white" stroke-width="7" d="M54 24L42 72"/>'),
    'windows': '<path fill="#1387ef" d="M6 17L41 12V45H6ZM46 11L90 5V45H46ZM6 50H41V84L6 79ZM46 50H90V91L46 85Z"/>',
    'onedrive': (
        '<circle cx="56" cy="40" r="28" fill="#1053b7"/>'
        '<path fill="#1687e4" d="M25 79A22 22 0 1 1 39 39L78 76Z"/>'
        '<path fill="#36bdf4" d="M25 79L61 47A18 18 0 1 1 74 79Z"/>'),
    'zoom': _disc('#278aff') + '<path d="M17 33H47Q57 33 57 43V64H27Q17 64 17 54ZM62 42L78 32V65L62 55Z"/>',
    '必剪': _tile('#ff6195', '<path d="M21 25L49 44L75 25V40L60 50L75 60V75L21 40ZM21 60L34 51L45 59L21 75Z"/>'),
    'discord': _tile('#5865f2',
        '<path d="M16 63Q16 42 27 29L39 25L42 31H54L57 25L69 29Q80 42 80 63L66 71L60 64H36L30 71Z"/>'
        '<g fill="#5865f2"><ellipse cx="36" cy="49" rx="5" ry="7"/><ellipse cx="60" cy="49" rx="5" ry="7"/></g>'),
    'spotify': _disc('#1ed760') + (
        '<path fill="none" stroke="#132527" stroke-width="7" '
        'd="M20 34Q48 24 76 39M24 49Q48 41 71 54M28 63Q48 57 66 67"/>'),
    'obsidian': (
        '<path fill="#48349a" d="M12 67L24 28L56 4L82 56L61 92L25 86Z"/>'
        '<path fill="#9672ff" d="M24 28L56 4L47 49L61 92Z"/>'
        '<path fill="#6947d6" d="M47 49L56 4L82 56Z"/>'),
    'notion': _tile('#20242b', '<path d="M23 73V24H36L62 59V24H72V73H60L33 37V73Z"/>'),
    'opera': '<ellipse cx="48" cy="48" rx="31" ry="36" fill="none" stroke="#f12147" stroke-width="16"/>',
    'vivaldi': _tile('#ed3742', '<path d="M16 26H35L49 55L63 26H81L57 71Q49 82 41 71Z"/>'),
    'firefox': (
        _disc('#ff8324') + '<circle cx="48" cy="51" r="29" fill="#6740dd"/>'
        '<path fill="#ffbe30" d="M8 29L21 10L26 23L45 30L26 46Q36 76 65 59C44 93 3 72 8 29"/>'
        '<path fill="#fa4732" d="M54 4Q74 28 70 52Q66 78 30 88C87 108 119 26 54 4"/>'),
    'pnpm': ''.join(f'<rect x="{8 + i % 3 * 28}" y="{8 + i // 3 * 28}" width="24" height="24" '
                    f'fill="{color}"/>' for i, color in enumerate(
                        ['#f7ac23'] * 3 + ['none', '#414348', '#f7ac23'] + ['#414348'] * 3)),
    'npm': _tile('#cd3334', '<path d="M24 72V24H72V72H56V37H40V72Z"/>'),
    'pip': (
        '<path fill="#3677aa" d="M26 27V18Q26 6 48 6T70 18V34Q70 46 58 46H33Q20 46 20 67Q5 67 5 48T17 30H48V27Z"/>'
        '<path fill="#ffc634" d="M70 69V78Q70 90 48 90T26 78V62Q26 50 38 50H63Q76 50 76 29Q91 29 91 48T79 66H48V69Z"/>'
        '<circle cx="38" cy="17" r="4"/><circle cx="58" cy="79" r="4"/>'),
    'slack': ''.join(
        f'<g transform="rotate({i * 90} 48 48)" fill="{color}">'
        '<rect x="8" y="29" width="37" height="16" rx="8"/>'
        '<path d="M45 24H37A8 8 0 1 1 45 16Z"/></g>'
        for i, color in enumerate(('#39c5f0', '#22b27d', '#edaf22', '#e31b60'))),
    'brave': (
        '<path fill="#ff5924" d="M6 30L19 10L30 13L38 6H58L66 13L77 10L90 30L78 70L48 92L18 70Z"/>'
        '<path d="M22 33L33 21H63L74 33L61 37L56 50L66 57L48 77L30 57L40 50L35 37Z"/>'
        '<path fill="#e9431c" d="M37 54H59L48 64Z"/>'),
    '夸克': _tile('#3476ff',
        '<circle cx="45" cy="45" r="24" fill="none" stroke="white" stroke-width="10"/>'
        '<path stroke="#8bf5ff" stroke-width="10" d="M54 54L74 74"/>'),
    'nuget': (
        '<rect x="21" y="21" width="70" height="70" rx="21" fill="#1264b3"/>'
        '<circle cx="13" cy="13" r="9" fill="#1264b3"/><circle cx="40" cy="40" r="8"/>'
        '<circle cx="65" cy="65" r="15"/>'),
    '其他应用': _APPS,
}


_ALIASES = {
    '临时': ('temp',), '微信': ('wechat', 'weixin'), 'vs code': ('vscode', 'visual studio code'),
    '图形': ('directx', '着色器', 'nvidia', 'amd', 'gpu'), '系统日志': ('转储', '错误报告'),
    '开发': ('maven', 'go', 'rust', 'cargo', 'uv', 'yarn', 'playwright', '.net', 'visual studio'),
    'chromium': ('浏览器', 'ego lite'),
}


@lru_cache(maxsize=128)
def icon_uri(name: str) -> str:
    """Return a local SVG image source for a group or an individual rule title."""
    title = name.partition('·')[0].strip().casefold()
    art = next((svg for key, svg in _ART.items() if key in title), None)
    if art is None:
        art = next((_ART[key] for key, aliases in _ALIASES.items()
                    if title.startswith(aliases)), _APPS)
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" width="192" height="192" '
           'viewBox="0 0 96 96" fill="white" stroke-linecap="round" stroke-linejoin="round">'
           + art + '</svg>')
    return 'data:image/svg+xml;base64,' + b64encode(svg.encode('ascii')).decode('ascii')
