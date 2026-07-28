"""Self-contained HTML report generation.

The output is a single file with no external requests of any kind -- no CDN,
no fonts, no analytics.  That matters here for two reasons: the report is
opened on machines that have no internet route, and it contains a map of every
privileged account on the host, which must not be beaconed anywhere.

Colours follow a validated palette: a reserved status ramp for severity
(never reused for series data) and a single blue sequential ramp for
magnitude.  Severity is never carried by colour alone -- every chip pairs the
colour with a glyph and a word.
"""

import datetime
import html
import json

from .models import SEVERITIES, severity_rank

SEVERITY_ORDER = list(reversed(SEVERITIES))   # critical -> info
SEVERITY_GLYPH = {
    "critical": "◆",   # filled diamond
    "high": "▲",       # filled triangle
    "medium": "●",     # filled circle
    "low": "▪",        # small square
    "info": "○",       # hollow circle
}

STATUS_GLYPH = {
    "expired": "◆",
    "expiring": "▲",
    "active": "●",
    "permanent": "◇",
    "undated": "○",
}

STATUS_TEXT = {
    "expired": "Expired",
    "expiring": "Expiring",
    "active": "Active",
    "permanent": "Permanent (declared)",
    "undated": "No expiry recorded",
}


def esc(text):
    return html.escape("" if text is None else str(text), quote=True)


def redact_command(command, redact=True):
    """Shorten a *logged* command to binary + first argument.

    Argument vectors captured at runtime routinely contain passwords, tokens
    and connection strings (``mysql -phunter2``, ``curl -H "Authorization:
    ..."``). This report gets emailed and archived, so the full vector is
    withheld by default; ``--no-redact-commands`` restores it for an
    investigation where the arguments are the point.

    This applies only to commands recovered from logs and session records.
    Commands quoted from sudoers itself are configuration, not runtime input,
    and are always shown in full -- redacting those would hide the very thing
    being audited.
    """
    if not command:
        return "—"
    if not redact:
        return command
    from .activity import normalise_command
    shortened = normalise_command(command)
    return shortened + " …" if shortened != command.strip() else shortened


# --------------------------------------------------------------------------
# style + behaviour (inlined, no external assets)
# --------------------------------------------------------------------------

CSS = """
:root {
  color-scheme: light;
  --surface-1: #fcfcfb;
  --plane: #f9f9f7;
  --text-primary: #0b0b0b;
  --text-secondary: #52514e;
  --text-muted: #898781;
  --grid: #e1e0d9;
  --axis: #c3c2b7;
  --border: rgba(11,11,11,0.10);
  --series-1: #2a78d6;
  --seq-100: #cde2fb;
  --seq-250: #86b6ef;
  --seq-450: #2a78d6;
  --seq-600: #184f95;
  --good: #0ca30c;
  --warning: #fab219;
  --serious: #ec835a;
  --critical: #d03b3b;
  --shadow: 0 1px 2px rgba(11,11,11,0.05), 0 8px 24px rgba(11,11,11,0.04);
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) {
    color-scheme: dark;
    --surface-1: #1a1a19;
    --plane: #0d0d0d;
    --text-primary: #ffffff;
    --text-secondary: #c3c2b7;
    --text-muted: #898781;
    --grid: #2c2c2a;
    --axis: #383835;
    --border: rgba(255,255,255,0.10);
    --series-1: #3987e5;
    --seq-100: #0d366b;
    --seq-250: #184f95;
    --seq-450: #3987e5;
    --seq-600: #86b6ef;
    --shadow: none;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --surface-1: #1a1a19;
  --plane: #0d0d0d;
  --text-primary: #ffffff;
  --text-secondary: #c3c2b7;
  --text-muted: #898781;
  --grid: #2c2c2a;
  --axis: #383835;
  --border: rgba(255,255,255,0.10);
  --series-1: #3987e5;
  --seq-100: #0d366b;
  --seq-250: #184f95;
  --seq-450: #3987e5;
  --seq-600: #86b6ef;
  --shadow: none;
}

* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  background: var(--plane);
  color: var(--text-primary);
  font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
}
.wrap { max-width: 1240px; margin: 0 auto; padding: 32px 24px 96px; }

header.masthead { margin-bottom: 28px; }
.eyebrow {
  font-size: 12px; letter-spacing: .08em; text-transform: uppercase;
  color: var(--text-muted); font-weight: 600;
}
h1 { font-size: 30px; line-height: 1.2; margin: 6px 0 10px; font-weight: 650; }
.subtitle { color: var(--text-secondary); margin: 0; }
.meta-row {
  display: flex; flex-wrap: wrap; gap: 8px 20px; margin-top: 14px;
  font-size: 13px; color: var(--text-secondary);
}
.meta-row b { color: var(--text-primary); font-weight: 600; }

.toolbar {
  position: sticky; top: 0; z-index: 20; margin: 0 -24px 24px;
  padding: 10px 24px; background: var(--plane);
  border-bottom: 1px solid var(--border);
  display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
}
nav.tabs { display: flex; flex-wrap: wrap; gap: 2px; flex: 1 1 auto; }
nav.tabs button {
  font: inherit; font-size: 13.5px; color: var(--text-secondary);
  background: transparent; border: 0; border-radius: 7px;
  padding: 7px 12px; cursor: pointer;
}
nav.tabs button:hover { background: var(--surface-1); color: var(--text-primary); }
nav.tabs button[aria-selected="true"] {
  background: var(--surface-1); color: var(--text-primary); font-weight: 600;
  box-shadow: inset 0 0 0 1px var(--border);
}
.theme-toggle {
  font: inherit; font-size: 13px; padding: 7px 12px; cursor: pointer;
  border-radius: 7px; border: 1px solid var(--border);
  background: var(--surface-1); color: var(--text-secondary);
}

section.panel { display: none; }
section.panel.active { display: block; }
h2 { font-size: 19px; margin: 32px 0 4px; font-weight: 640; }
h2:first-child { margin-top: 0; }
h3 { font-size: 15px; margin: 24px 0 8px; font-weight: 620; }
.hint { color: var(--text-secondary); font-size: 13.5px; margin: 0 0 16px; max-width: 78ch; }

.card {
  background: var(--surface-1); border: 1px solid var(--border);
  border-radius: 12px; padding: 18px 20px; box-shadow: var(--shadow);
  margin-bottom: 16px;
}

.tiles {
  display: grid; gap: 12px; margin-bottom: 20px;
  grid-template-columns: repeat(auto-fit, minmax(158px, 1fr));
}
.tile {
  background: var(--surface-1); border: 1px solid var(--border);
  border-radius: 12px; padding: 14px 16px; box-shadow: var(--shadow);
}
.tile .label { font-size: 12.5px; color: var(--text-secondary); }
.tile .value { font-size: 30px; font-weight: 640; line-height: 1.15; margin-top: 4px; }
.tile .note { font-size: 12px; color: var(--text-muted); margin-top: 2px; }
.tile.hero .value { font-size: 48px; }
.tile.alert { box-shadow: inset 3px 0 0 var(--critical), var(--shadow); }
.tile.warn  { box-shadow: inset 3px 0 0 var(--warning), var(--shadow); }
.tile.ok    { box-shadow: inset 3px 0 0 var(--good), var(--shadow); }

.chip {
  display: inline-flex; align-items: center; gap: 5px; white-space: nowrap;
  font-size: 11.5px; font-weight: 600; padding: 2px 8px; border-radius: 999px;
  border: 1px solid var(--border); color: var(--text-primary);
  background: var(--plane);
}
.chip .dot { font-size: 9px; line-height: 1; }
.chip.critical .dot { color: var(--critical); }
.chip.high .dot { color: var(--serious); }
.chip.medium .dot { color: var(--warning); }
.chip.low .dot { color: var(--series-1); }
.chip.info .dot { color: var(--text-muted); }
.chip.expired .dot { color: var(--critical); }
.chip.expiring .dot { color: var(--warning); }
.chip.active .dot { color: var(--good); }
.chip.permanent .dot { color: var(--good); }
.chip.undated .dot { color: var(--text-muted); }

.filters { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
.filters input[type="search"] {
  font: inherit; font-size: 13.5px; padding: 7px 11px; min-width: 240px;
  border-radius: 8px; border: 1px solid var(--border);
  background: var(--surface-1); color: var(--text-primary);
}
.filters button {
  font: inherit; font-size: 12.5px; padding: 6px 11px; cursor: pointer;
  border-radius: 999px; border: 1px solid var(--border);
  background: var(--surface-1); color: var(--text-secondary);
}
.filters button[aria-pressed="true"] {
  color: var(--text-primary); font-weight: 600;
  box-shadow: inset 0 0 0 1px var(--text-muted);
}
.count-note { font-size: 12.5px; color: var(--text-muted); margin-left: auto; }

.table-scroll { overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); background: var(--surface-1); }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; }
th, td { text-align: left; padding: 9px 12px; vertical-align: top; }
thead th {
  position: sticky; top: 0; background: var(--surface-1); z-index: 1;
  font-size: 12px; text-transform: uppercase; letter-spacing: .05em;
  color: var(--text-muted); font-weight: 600;
  border-bottom: 1px solid var(--grid); white-space: nowrap; cursor: pointer;
}
thead th.nosort { cursor: default; }
tbody tr { border-top: 1px solid var(--grid); }
tbody tr:first-child { border-top: 0; }
tbody tr:hover { background: var(--plane); }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
td.mono, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.muted { color: var(--text-muted); }
.secondary { color: var(--text-secondary); }

.finding { border-top: 1px solid var(--grid); padding: 14px 0; }
.finding:first-of-type { border-top: 0; }
.finding-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline; }
.finding-title { font-weight: 620; }
.finding-body { color: var(--text-secondary); margin: 6px 0 0; max-width: 90ch; }
.finding-fix { margin: 6px 0 0; font-size: 13px; }
.finding-fix b { font-weight: 600; }
.src { font-size: 12px; color: var(--text-muted); font-family: ui-monospace, Menlo, Consolas, monospace; }

.bar-track { background: var(--grid); border-radius: 999px; height: 6px; width: 100%; min-width: 60px; }
.bar-fill { background: var(--seq-450); border-radius: 999px; height: 6px; display: block; }
.bar-fill.tone-critical { background: var(--critical); }
.bar-fill.tone-high { background: var(--serious); }
.bar-fill.tone-medium { background: var(--warning); }
.bar-fill.tone-low { background: var(--series-1); }
.bar-fill.tone-info { background: var(--axis); }

pre.rule {
  margin: 0; padding: 10px 12px; overflow-x: auto; border-radius: 8px;
  background: var(--plane); border: 1px solid var(--border);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px; line-height: 1.5; white-space: pre;
}
details.file { margin-bottom: 12px; }
details.file > summary {
  cursor: pointer; padding: 10px 14px; border-radius: 10px;
  background: var(--surface-1); border: 1px solid var(--border);
  font-weight: 600; font-size: 14px;
}
details.file[open] > summary { border-radius: 10px 10px 0 0; }
details.file > div {
  border: 1px solid var(--border); border-top: 0; border-radius: 0 0 10px 10px;
  padding: 14px; background: var(--surface-1);
}

svg.chart { display: block; width: 100%; height: auto; overflow: visible; }
svg.chart text { font: 11px system-ui, -apple-system, sans-serif; fill: var(--text-muted); }
svg.chart .gridline { stroke: var(--grid); stroke-width: 1; }
svg.chart .baseline { stroke: var(--axis); stroke-width: 1; }
svg.chart .bar { fill: var(--seq-450); }
svg.chart .bar.past { fill: var(--critical); }
svg.chart .bar:hover { fill: var(--seq-600); }
svg.chart .value-label { fill: var(--text-secondary); font-variant-numeric: tabular-nums; }
.empty { color: var(--text-muted); font-size: 13.5px; padding: 18px 0; }

footer.colophon {
  margin-top: 48px; padding-top: 20px; border-top: 1px solid var(--border);
  font-size: 12.5px; color: var(--text-muted);
}
@media print {
  .toolbar, .filters, .theme-toggle { display: none !important; }
  section.panel { display: block !important; page-break-before: always; }
  .card, .tile { box-shadow: none; }
}
"""

JS = """
(function () {
  var root = document.documentElement;

  var stored = null;
  try { stored = window.localStorage.getItem('sat-theme'); } catch (e) {}
  if (stored) { root.setAttribute('data-theme', stored); }

  var toggle = document.getElementById('theme-toggle');
  if (toggle) {
    toggle.addEventListener('click', function () {
      var dark = root.getAttribute('data-theme') === 'dark' ||
        (!root.getAttribute('data-theme') &&
         window.matchMedia('(prefers-color-scheme: dark)').matches);
      var next = dark ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { window.localStorage.setItem('sat-theme', next); } catch (e) {}
    });
  }

  var tabs = Array.prototype.slice.call(document.querySelectorAll('nav.tabs button'));
  function show(name) {
    tabs.forEach(function (t) {
      t.setAttribute('aria-selected', String(t.dataset.tab === name));
    });
    Array.prototype.forEach.call(document.querySelectorAll('section.panel'), function (p) {
      p.classList.toggle('active', p.id === 'panel-' + name);
    });
    if (window.location.hash !== '#' + name) {
      history.replaceState(null, '', '#' + name);
    }
  }
  tabs.forEach(function (t) {
    t.addEventListener('click', function () { show(t.dataset.tab); });
  });
  var initial = (window.location.hash || '').replace('#', '');
  show(tabs.some(function (t) { return t.dataset.tab === initial; }) ? initial : tabs[0].dataset.tab);

  // Text + severity filtering, shared by every filterable list.
  Array.prototype.forEach.call(document.querySelectorAll('[data-filter-scope]'), function (scope) {
    var box = scope.querySelector('input[type="search"]');
    var levelButtons = Array.prototype.slice.call(scope.querySelectorAll('button[data-level]'));
    var items = Array.prototype.slice.call(scope.querySelectorAll('[data-haystack]'));
    var note = scope.querySelector('.count-note');
    var active = {};
    levelButtons.forEach(function (b) { active[b.dataset.level] = b.getAttribute('aria-pressed') === 'true'; });

    function apply() {
      var needle = (box && box.value || '').toLowerCase().trim();
      var anyLevel = levelButtons.some(function (b) { return active[b.dataset.level]; });
      var shown = 0;
      items.forEach(function (item) {
        var textOk = !needle || item.dataset.haystack.indexOf(needle) !== -1;
        var levelOk = !anyLevel || !item.dataset.level || active[item.dataset.level];
        var ok = textOk && levelOk;
        item.style.display = ok ? '' : 'none';
        if (ok) { shown++; }
      });
      if (note) { note.textContent = shown + ' of ' + items.length + ' shown'; }
    }
    if (box) { box.addEventListener('input', apply); }
    levelButtons.forEach(function (b) {
      b.addEventListener('click', function () {
        active[b.dataset.level] = !active[b.dataset.level];
        b.setAttribute('aria-pressed', String(active[b.dataset.level]));
        apply();
      });
    });
    apply();
  });

  // Column sorting.
  Array.prototype.forEach.call(document.querySelectorAll('table[data-sortable]'), function (table) {
    var headers = Array.prototype.slice.call(table.tHead.rows[0].cells);
    headers.forEach(function (th, index) {
      if (th.classList.contains('nosort')) { return; }
      var descending = false;
      th.addEventListener('click', function () {
        descending = !descending;
        var body = table.tBodies[0];
        var rows = Array.prototype.slice.call(body.rows);
        rows.sort(function (a, b) {
          var av = a.cells[index].dataset.sort;
          var bv = b.cells[index].dataset.sort;
          if (av === undefined) { av = a.cells[index].textContent.trim(); }
          if (bv === undefined) { bv = b.cells[index].textContent.trim(); }
          var an = parseFloat(av), bn = parseFloat(bv);
          var cmp = (!isNaN(an) && !isNaN(bn)) ? an - bn : av.localeCompare(bv);
          return descending ? -cmp : cmp;
        });
        rows.forEach(function (r) { body.appendChild(r); });
      });
    });
  });
})();
"""


# --------------------------------------------------------------------------
# small chart builders (inline SVG, no library)
# --------------------------------------------------------------------------

def column_chart(pairs, width=1000, height=170, label_every=None):
    """A single-series column chart: [(label, value), ...]."""
    if not pairs:
        return '<p class="empty">No activity in the selected window.</p>'
    pad_left, pad_right, pad_top, pad_bottom = 44, 8, 12, 26
    plot_w = width - pad_left - pad_right
    plot_h = height - pad_top - pad_bottom
    peak = max(v for _l, v in pairs) or 1
    ceiling = _nice_ceiling(peak)
    slot = plot_w / float(len(pairs))
    bar_w = max(1.0, min(24.0, slot - 2.0))
    if label_every is None:
        label_every = max(1, len(pairs) // 12)

    out = ['<svg class="chart" viewBox="0 0 %d %d" role="img" '
           'preserveAspectRatio="none" aria-label="sudo commands per day">' % (width, height)]
    for step in range(0, 3):
        value = ceiling * step / 2.0
        y = pad_top + plot_h - (value / ceiling) * plot_h
        out.append('<line class="gridline" x1="%d" y1="%.1f" x2="%d" y2="%.1f"/>'
                   % (pad_left, y, width - pad_right, y))
        out.append('<text x="%d" y="%.1f" text-anchor="end">%s</text>'
                   % (pad_left - 8, y + 3.5, _compact(value)))
    for index, (label, value) in enumerate(pairs):
        h = (value / float(ceiling)) * plot_h
        x = pad_left + index * slot + (slot - bar_w) / 2.0
        y = pad_top + plot_h - h
        radius = min(4.0, bar_w / 2.0, max(0.0, h))
        out.append(
            '<path class="bar" d="%s"><title>%s: %d</title></path>'
            % (_top_rounded_path(x, y, bar_w, h, radius), esc(label), value))
        if index % label_every == 0:
            out.append('<text x="%.1f" y="%d" text-anchor="middle">%s</text>'
                       % (x + bar_w / 2.0, height - 8, esc(label)))
    out.append('<line class="baseline" x1="%d" y1="%.1f" x2="%d" y2="%.1f"/>'
               % (pad_left, pad_top + plot_h, width - pad_right, pad_top + plot_h))
    out.append('</svg>')
    return "".join(out)


def _top_rounded_path(x, y, w, h, r):
    """Bar with a 4px rounded data-end and a square baseline."""
    if h <= 0:
        return "M%.2f %.2f h%.2f" % (x, y, w)
    r = min(r, w / 2.0, h)
    return ("M%.2f %.2f v%.2f a%.2f %.2f 0 0 1 %.2f %.2f h%.2f "
            "a%.2f %.2f 0 0 1 %.2f %.2f v%.2f z"
            % (x, y + h, -(h - r), r, r, r, -r, w - 2 * r, r, r, r, r, h - r))


def horizontal_bars(pairs, max_rows=15, unit="", tones=None):
    """A ranked horizontal bar list with the value labelled at the tip.

    ``tones`` optionally supplies a per-row status token (``critical``,
    ``high``, ...). It is used only where the rows *are* a status scale --
    never to colour ordinary series data.
    """
    if not pairs:
        return '<p class="empty">Nothing recorded.</p>'
    rows = pairs[:max_rows]
    peak = max(v for _l, v in rows) or 1
    out = ['<table><tbody>']
    for index, (label, value) in enumerate(rows):
        pct = 100.0 * value / peak
        tone = (tones[index] if tones and index < len(tones) else None)
        cell = ('<span class="chip %s"><span class="dot" aria-hidden="true">%s'
                '</span>%s</span>' % (esc(tone), SEVERITY_GLYPH.get(tone, "○"),
                                      esc(label))) if tone else \
               ('<span class="mono">%s</span>' % esc(label))
        out.append(
            '<tr><td style="width:46%%">%s</td>'
            '<td style="width:40%%"><span class="bar-track">'
            '<span class="bar-fill%s" style="width:%.1f%%"></span></span></td>'
            '<td class="num" style="width:14%%">%s%s</td></tr>'
            % (cell, (" tone-" + tone) if tone else "", pct,
               _compact(value), esc(unit)))
    out.append("</tbody></table>")
    return '<div class="table-scroll">%s</div>' % "".join(out)


def _nice_ceiling(value):
    if value <= 5:
        return 5
    magnitude = 10 ** (len(str(int(value))) - 1)
    for step in (1, 2, 2.5, 5, 10):
        if value <= magnitude * step:
            return magnitude * step
    return magnitude * 10


def _compact(value):
    value = float(value)
    if value >= 1000000:
        return "%.1fM" % (value / 1000000.0)
    if value >= 1000:
        return "%.1fK" % (value / 1000.0)
    if value == int(value):
        return "%d" % int(value)
    return "%.1f" % value


# --------------------------------------------------------------------------
# report assembly
# --------------------------------------------------------------------------

def _chip(kind, text=None):
    # Severity and status never travel as colour alone: every chip pairs the
    # hue with a distinct glyph and the word itself.
    glyph = SEVERITY_GLYPH.get(kind) or STATUS_GLYPH.get(kind, "○")
    if text is None:
        text = STATUS_TEXT.get(kind, kind.title())
    return ('<span class="chip %s"><span class="dot" aria-hidden="true">%s</span>%s</span>'
            % (esc(kind), glyph, esc(text)))


def _tile(label, value, note=None, flavour=None, hero=False):
    classes = "tile"
    if flavour:
        classes += " " + flavour
    if hero:
        classes += " hero"
    return ('<div class="%s"><div class="label">%s</div>'
            '<div class="value">%s</div>%s</div>'
            % (classes, esc(label), esc(value),
               '<div class="note">%s</div>' % esc(note) if note else ""))


def _source_link(source):
    if source is None:
        return '<span class="src">&mdash;</span>'
    return '<span class="src">%s</span>' % esc(str(source))


def build_report(context):
    """Render the full HTML document.

    ``context`` is the dict assembled by :mod:`sudotracker.cli`.
    """
    analysis = context["analysis"]
    parsed = context["parsed"]
    activity = context.get("activity")
    stats = analysis.stats
    host = context.get("hostname", "unknown-host")
    generated = context.get("generated", datetime.datetime.now())
    redact = context.get("redact_commands", True)

    parts = ['<div class="wrap">']
    parts.append(_masthead(context, host, generated, stats))
    parts.append(_toolbar())
    parts.append(_panel_overview(context, analysis, activity, stats))
    parts.append(_panel_people(analysis, activity, context))
    parts.append(_panel_findings(analysis))
    parts.append(_panel_expiry(analysis, context))
    parts.append(_panel_activity(activity, redact))
    parts.append(_panel_recordings(analysis, context.get("iolog"), parsed, redact))
    parts.append(_panel_rules(parsed, analysis))
    parts.append(_panel_config(parsed))
    parts.append(_panel_method(context, parsed, activity))
    parts.append(_colophon(context, generated))
    parts.append("</div>")

    return (
        '<!doctype html>\n<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="robots" content="noindex, nofollow">\n'
        '<title>sudo access report — %s</title>\n'
        '<style>%s</style>\n</head>\n<body>\n%s\n<script>%s</script>\n'
        '</body>\n</html>\n'
        % (esc(host), CSS, "".join(parts), JS))


def _masthead(context, host, generated, stats):
    window = context.get("activity_days", 0)
    return (
        '<header class="masthead">'
        '<div class="eyebrow">Privileged access review</div>'
        '<h1>sudo access on %s</h1>'
        '<p class="subtitle">Who holds root, who granted it, when it lapses, '
        'and what they have actually run.</p>'
        '<div class="meta-row">'
        '<span>Generated <b>%s</b></span>'
        '<span>Scope <b>%d sudoers file%s</b></span>'
        '<span>Activity window <b>%d days</b></span>'
        '<span>Mode <b>read-only</b></span>'
        '</div></header>'
        % (esc(host), esc(generated.strftime("%Y-%m-%d %H:%M")),
           stats.get("files", 0), "" if stats.get("files") == 1 else "s", window))


def _toolbar():
    tabs = [("overview", "Overview"), ("people", "Who has access"),
            ("findings", "Findings"), ("expiry", "Expiry"),
            ("activity", "Activity"), ("recordings", "Recordings"),
            ("rules", "Rules"), ("config", "Aliases &amp; defaults"),
            ("method", "Method")]
    buttons = "".join(
        '<button role="tab" data-tab="%s" aria-selected="false">%s</button>' % (key, label)
        for key, label in tabs)
    return ('<div class="toolbar"><nav class="tabs" role="tablist">%s</nav>'
            '<button class="theme-toggle" id="theme-toggle">Toggle theme</button>'
            '</div>' % buttons)


def _panel_overview(context, analysis, activity, stats):
    by_sev = stats.get("findings_by_severity", {})
    critical = by_sev.get("critical", 0)
    high = by_sev.get("high", 0)

    if critical:
        flavour, headline = "alert", "%d critical issue%s need attention" % (
            critical, "" if critical == 1 else "s")
    elif high:
        flavour, headline = "warn", "%d high-severity issue%s" % (
            high, "" if high == 1 else "s")
    else:
        flavour, headline = "ok", "No critical or high findings"

    tiles = [
        _tile("People with sudo", stats.get("people", 0),
              "resolved through groups and aliases", hero=True),
        _tile("Critical + high findings", critical + high, headline, flavour),
        _tile("Full-root grants", stats.get("full_root_grants", 0),
              "rules permitting ALL commands",
              "alert" if stats.get("full_root_grants") else None),
        _tile("Passwordless grants", stats.get("nopasswd_grants", 0),
              "NOPASSWD rules",
              "warn" if stats.get("nopasswd_grants") else None),
        _tile("Expired but still active", stats.get("expired_grants", 0),
              "sudo does not enforce expiry",
              "alert" if stats.get("expired_grants") else None),
        _tile("Expiring within 30 days", stats.get("expiring_grants", 0),
              "renew or let lapse",
              "warn" if stats.get("expiring_grants") else None),
        _tile("Unattributed grants", stats.get("unannotated_grants", 0),
              "no approver, ticket or expiry recorded"),
        _tile("sudo commands observed", stats.get("sudo_events", 0),
              "%d denied" % stats.get("sudo_denied", 0)),
        _tile("Grants with no audit trail", stats.get("unrecorded_grants", 0),
              "log shows the command, not what was done",
              "alert" if stats.get("unrecorded_grants") else "ok"),
        _tile("Sessions recorded", stats.get("sessions_recorded", 0),
              "replayable with sudoreplay"
              if stats.get("sessions_recorded")
              else "session recording is off"),
    ]

    severity_rows = [(level.title(), by_sev.get(level, 0)) for level in SEVERITY_ORDER]

    top = ('<h2>Where the risk is</h2>'
           '<p class="hint">Findings by severity. Severity is scored on what a '
           'grant lets someone actually do &mdash; a rule permitting one '
           '"harmless" binary that can spawn a shell is scored as full root, '
           'because that is what it is.</p>'
           '<div class="card">%s</div>'
           % horizontal_bars(severity_rows, tones=SEVERITY_ORDER))

    riskiest = sorted(
        analysis.people.items(),
        key=lambda kv: (-severity_rank(kv[1]["risk"]), kv[0]))[:12]
    rows = []
    for login, entry in riskiest:
        rows.append(
            '<tr><td class="mono">%s</td><td>%s</td><td>%s</td>'
            '<td class="num">%d</td><td>%s</td></tr>'
            % (esc(login), _chip(entry["risk"]),
               esc(", ".join(sorted(entry["via_groups"])) or "direct rule"),
               len(entry["grants"]),
               esc(entry["last_used"].strftime("%Y-%m-%d")
                   if entry["last_used"] else "never seen")))
    people_table = (
        '<h2>Highest-privilege accounts</h2>'
        '<p class="hint">Ranked by the worst grant each account holds.</p>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Account</th><th class="nosort">Risk</th>'
        '<th class="nosort">Granted via</th><th class="nosort">Grants</th>'
        '<th class="nosort">Last sudo use</th></tr></thead><tbody>%s</tbody>'
        '</table></div>' % ("".join(rows) or
                            '<tr><td colspan="5" class="empty">No sudo grants found.</td></tr>'))

    activity_block = ""
    if activity is not None and activity.daily:
        pairs = [(day.strftime("%d %b"), count) for day, count in activity.daily.items()]
        activity_block = (
            '<h2>sudo commands per day</h2>'
            '<p class="hint">Every accepted sudo invocation recovered from the '
            'auth logs, by day. Hover a column for the exact count.</p>'
            '<div class="card">%s</div>' % column_chart(pairs))

    return ('<section class="panel" id="panel-overview">'
            '<div class="tiles">%s</div>%s%s%s</section>'
            % ("".join(tiles), top, activity_block, people_table))


def _panel_people(analysis, activity, context):
    rows = []
    for login, entry in sorted(analysis.people.items()):
        grants = entry["grants"]
        # Prefer the authorising party; fall back to whoever made the edit.
        approvers = sorted(set(
            (g.rule.annotations.approver or g.rule.annotations.granted_by)
            for g in grants
            if g.rule.annotations.approver or g.rule.annotations.granted_by))
        tickets = sorted(set(
            g.rule.annotations.ticket for g in grants if g.rule.annotations.ticket))
        expiries = [g.rule.annotations.expires for g in grants
                    if g.rule.annotations.expires]
        commands = []
        for grant in grants:
            for spec in grant.rule.commands:
                if spec.negated:
                    continue
                text = spec.command
                if spec.nopasswd:
                    text += "  (NOPASSWD)"
                if text not in commands:
                    commands.append(text)
        if entry["status"] in ("undated", "permanent"):
            expires_text = ""
        elif expiries:
            expires_text = min(expiries).isoformat()
        else:
            expires_text = ""
        last_used = entry["last_used"]
        haystack = " ".join([
            login, entry["risk"], entry["status"],
            " ".join(entry["via_groups"]), " ".join(approvers),
            " ".join(tickets), " ".join(commands)]).lower()

        rows.append(
            '<tr data-haystack="%s" data-level="%s">'
            '<td class="mono" data-sort="%s">%s</td>'
            '<td data-sort="%d">%s</td>'
            '<td>%s</td>'
            '<td data-sort="%s">%s%s</td>'
            '<td>%s</td>'
            '<td>%s</td>'
            '<td class="mono">%s</td>'
            '<td class="num" data-sort="%s">%s</td>'
            '</tr>'
            % (esc(haystack), esc(entry["risk"]),
               esc(login), esc(login),
               severity_rank(entry["risk"]), _chip(entry["risk"]),
               esc(", ".join(sorted(entry["via_groups"])) or "direct rule"),
               esc(expires_text or "9999-12-31"), _chip(entry["status"]),
               ('<div class="src">%s</div>' % esc(expires_text)) if expires_text else "",
               esc(", ".join(approvers) or "—"),
               esc(", ".join(tickets) or "—"),
               _commands_cell(commands),
               esc(last_used.strftime("%Y-%m-%d") if last_used else "0"),
               esc(last_used.strftime("%Y-%m-%d") if last_used else "never")))

    buttons = "".join(
        '<button data-level="%s" aria-pressed="false">%s %s</button>'
        % (level, SEVERITY_GLYPH[level], level.title())
        for level in SEVERITY_ORDER)

    return (
        '<section class="panel" id="panel-people">'
        '<h2>Who has sudo, and on whose authority</h2>'
        '<p class="hint">One row per human account. Group and alias membership '
        'is expanded, so someone who gets sudo only through <code>%%wheel</code> '
        'appears here by name. Approver, ticket and expiry come from '
        '<code>@</code> annotations in the sudoers files &mdash; blank means '
        'nothing was recorded, not that nothing was approved.</p>'
        '<div data-filter-scope>'
        '<div class="filters">'
        '<input type="search" placeholder="Filter by account, group, command, ticket…" '
        'aria-label="Filter accounts">%s'
        '<span class="count-note"></span></div>'
        '<div class="table-scroll"><table data-sortable><thead><tr>'
        '<th>Account</th><th>Risk</th><th>Granted via</th><th>Validity</th>'
        '<th>Approved by</th><th>Ticket</th><th class="nosort">Permitted commands</th>'
        '<th>Last sudo use</th>'
        '</tr></thead><tbody>%s</tbody></table></div></div></section>'
        % (buttons, "".join(rows) or
           '<tr><td colspan="8" class="empty">No sudo grants were found.</td></tr>'))


def _commands_cell(commands, limit=4):
    if not commands:
        return '<span class="muted">&mdash;</span>'
    shown = [esc(c) for c in commands[:limit]]
    text = "<br>".join(shown)
    if len(commands) > limit:
        text += '<br><span class="muted">+%d more</span>' % (len(commands) - limit)
    return text


def _panel_findings(analysis):
    blocks = []
    for finding in analysis.findings:
        haystack = " ".join(filter(None, [
            finding.code, finding.title, finding.detail,
            finding.principal or "", str(finding.source or "")])).lower()
        blocks.append(
            '<div class="finding" data-haystack="%s" data-level="%s">'
            '<div class="finding-head">%s<span class="finding-title">%s</span>'
            '<span class="src">%s</span>%s</div>'
            '<p class="finding-body">%s</p>%s</div>'
            % (esc(haystack), esc(finding.severity),
               _chip(finding.severity), esc(finding.title),
               esc(finding.code),
               _source_link(finding.source),
               esc(finding.detail),
               '<p class="finding-fix"><b>Fix:</b> %s</p>' % esc(finding.remediation)
               if finding.remediation else ""))

    buttons = "".join(
        '<button data-level="%s" aria-pressed="false">%s %s</button>'
        % (level, SEVERITY_GLYPH[level], level.title())
        for level in SEVERITY_ORDER)

    return (
        '<section class="panel" id="panel-findings">'
        '<h2>Findings</h2>'
        '<p class="hint">Every observation, with the reason it matters and the '
        'change that resolves it. Nothing here has been altered on the host '
        '&mdash; these are recommendations for a human to apply through '
        '<code>visudo</code>.</p>'
        '<div data-filter-scope><div class="filters">'
        '<input type="search" placeholder="Filter findings…" aria-label="Filter findings">%s'
        '<span class="count-note"></span></div>'
        '<div class="card">%s</div></div></section>'
        % (buttons, "".join(blocks) or
           '<p class="empty">No findings. That is unusual &mdash; check that '
           'the sudoers files were readable.</p>'))


def _panel_expiry(analysis, context):
    today = analysis.today
    entries = []
    for grant in analysis.grants:
        expires = grant.rule.annotations.expires
        if expires is None:
            continue
        entries.append((expires, grant))
    entries.sort(key=lambda pair: pair[0])

    rows = []
    for expires, grant in entries:
        days = (expires - today).days
        state = "expired" if days < 0 else ("expiring" if days <= 30 else "active")
        rows.append(
            '<tr><td>%s</td><td class="mono">%s</td><td class="num">%d</td>'
            '<td class="mono">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
            % (_chip(state), esc(grant.principal), days,
               esc(expires.isoformat()),
               esc(grant.rule.annotations.approver
                   or grant.rule.annotations.granted_by or "—"),
               esc(grant.rule.annotations.ticket or "—"),
               _source_link(grant.rule.source)))

    # A grant declared permanent on purpose is not the same as one nobody
    # dated; only the latter belongs on the "nothing recorded" list.
    unannotated = [g for g in analysis.grants
                   if g.rule.annotations.expires is None
                   and not g.rule.annotations.permanent]

    # Days-past and days-remaining are opposite polarities, so they must not
    # share one hue: expired rows carry the critical tone and a negative
    # label, the rest read as time left.
    chart_pairs = []
    chart_tones = []
    for expires, grant in entries[:15]:
        days = (expires - today).days
        chart_pairs.append(("%s (%s)" % (grant.principal, expires.isoformat()),
                            abs(days)))
        chart_tones.append("critical" if days < 0
                           else ("medium" if days <= 30 else "low"))

    body = ""
    if entries:
        body += ('<div class="card"><p class="hint">Bar length is the number '
                 'of days; red is time <b>past</b> the recorded expiry, blue '
                 'is time remaining.</p>%s</div>'
                 '<div class="table-scroll"><table><thead><tr>'
                 '<th class="nosort">State</th><th class="nosort">Principal</th>'
                 '<th class="nosort">Days</th><th class="nosort">Expiry</th>'
                 '<th class="nosort">Approved by</th><th class="nosort">Ticket</th>'
                 '<th class="nosort">Defined at</th></tr></thead>'
                 '<tbody>%s</tbody></table></div>'
                 % (horizontal_bars(chart_pairs, unit=" d", tones=chart_tones),
                    "".join(rows)))
    else:
        body += ('<p class="empty">No grant in this sudoers tree records an '
                 'expiry date. Every one of them is permanent until somebody '
                 'remembers to remove it.</p>')

    body += (
        '<h3>Grants with no expiry recorded (%d)</h3>'
        '<p class="hint">These are not necessarily wrong &mdash; a platform '
        'team’s standing access is legitimately permanent. The point is '
        'that the file does not say so, and nobody can tell the difference '
        'between "permanent by decision" and "temporary, forgotten".</p>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Principal</th><th class="nosort">Commands</th>'
        '<th class="nosort">Defined at</th></tr></thead><tbody>%s</tbody></table></div>'
        % (len(unannotated),
           "".join(
               '<tr><td class="mono">%s</td><td class="mono">%s</td><td>%s</td></tr>'
               % (esc(g.principal),
                  esc(", ".join(c.command for c in g.rule.commands[:3])),
                  _source_link(g.rule.source))
               for g in unannotated[:200]) or
           '<tr><td colspan="3" class="empty">None &mdash; every grant is dated.</td></tr>'))

    return ('<section class="panel" id="panel-expiry">'
            '<h2>Validity and expiry</h2>'
            '<p class="hint">sudo has no concept of an expiry date: a rule '
            'written for a two-week migration keeps working for years. This '
            'view reads the <code>@expires</code> annotation and shows what '
            'should already have been removed.</p>%s</section>' % body)


def _panel_activity(activity, redact=True):
    if activity is None:
        return ('<section class="panel" id="panel-activity">'
                '<h2>sudo usage</h2>'
                '<p class="empty">Log collection was disabled for this run '
                '(<code>--no-activity</code>).</p></section>')

    user_rows = []
    for name, entry in activity.by_user.items():
        top = ", ".join("%s (%d)" % (c, n) for c, n in entry["commands"].most_common(3))
        user_rows.append(
            '<tr data-haystack="%s"><td class="mono">%s</td>'
            '<td class="num">%d</td><td class="num">%d</td><td class="num">%d</td>'
            '<td class="mono">%s</td><td>%s</td><td>%s</td></tr>'
            % (esc((name + " " + top).lower()), esc(name),
               entry["accepted"], entry["denied"], entry["auth_failures"],
               esc(top or "—"),
               esc(entry["first"].strftime("%Y-%m-%d") if entry["first"] else "—"),
               esc(entry["last"].strftime("%Y-%m-%d %H:%M") if entry["last"] else "—")))

    failure_rows = []
    for event in activity.failures[-150:][::-1]:
        failure_rows.append(
            '<tr><td>%s</td><td class="mono">%s</td><td>%s</td>'
            '<td class="mono">%s</td></tr>'
            % (esc(event.timestamp.strftime("%Y-%m-%d %H:%M")
                   if event.timestamp else "—"),
               esc(event.user), _chip("high", event.outcome),
               esc(redact_command(event.command, redact))))

    source_rows = "".join(
        '<tr><td class="mono">%s</td><td>%s</td><td class="num">%d</td>'
        '<td class="num">%d</td><td>%s</td></tr>'
        % (esc(s.name), esc(s.kind), s.lines_read, s.events,
           esc(s.error or "ok"))
        for s in activity.sources)

    daily_pairs = [(d.strftime("%d %b"), c) for d, c in activity.daily.items()]

    return (
        '<section class="panel" id="panel-activity">'
        '<h2>What was actually run</h2>'
        '<p class="hint">Recovered from the system auth logs. %s</p>'
        '<p class="hint">Bear in mind what sudo logs: the command it was '
        '<em>asked to run</em>, not what happened next. <code>sudo su -</code> '
        'is one line covering an entire root session. See the Recordings tab '
        'for which grants have that gap closed.</p>'
        '<div class="card">%s</div>'
        '<h3>Most-used commands</h3>%s'
        '<h3>Per-account usage</h3>'
        '<div data-filter-scope><div class="filters">'
        '<input type="search" placeholder="Filter accounts…" aria-label="Filter usage">'
        '<span class="count-note"></span></div>'
        '<div class="table-scroll"><table data-sortable><thead><tr>'
        '<th>Account</th><th>Accepted</th><th>Denied</th><th>Auth failures</th>'
        '<th class="nosort">Top commands</th><th>First seen</th><th>Last seen</th>'
        '</tr></thead><tbody>%s</tbody></table></div></div>'
        '<h3>Denied and failed attempts</h3>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">When</th><th class="nosort">Account</th>'
        '<th class="nosort">Outcome</th><th class="nosort">Command</th>'
        '</tr></thead><tbody>%s</tbody></table></div>'
        '<h3>Log sources read</h3>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Source</th><th class="nosort">Kind</th>'
        '<th class="nosort">Lines</th><th class="nosort">Events</th>'
        '<th class="nosort">Status</th></tr></thead><tbody>%s</tbody></table></div>'
        '</section>'
        % ("Commands are shown as binary plus first argument &mdash; full "
           "argument vectors routinely contain passwords and tokens, so they "
           "are withheld by default (<code>--no-redact-commands</code> shows "
           "them in full)." if redact else
           "Full command lines are shown (<code>--no-redact-commands</code>). "
           "These may contain passwords or tokens that were typed as "
           "arguments &mdash; handle this report accordingly.",
           column_chart(daily_pairs),
           horizontal_bars(activity.top_commands),
           "".join(user_rows) or
           '<tr><td colspan="7" class="empty">No sudo usage found in the window.</td></tr>',
           "".join(failure_rows) or
           '<tr><td colspan="4" class="empty">No denied or failed attempts.</td></tr>',
           source_rows))


def _panel_recordings(analysis, iolog, parsed, redact=True):
    """Session recordings: the only view that shows what happened *inside*
    a root shell."""
    from .analyze import global_log_output
    enabled, scoped = global_log_output(parsed)
    # Recording is also turned on per-rule with the LOG_OUTPUT tag, which is
    # the more common way to do it -- reporting only on Defaults would call a
    # host "not recording" while it is demonstrably recording.
    tagged = [rule for rule in parsed.rules
              if any(spec.tags.get("LOG_OUTPUT") and not spec.negated
                     for spec in rule.commands)]

    gaps = [f for f in analysis.findings if f.code == "NO_SESSION_RECORDING"]
    gap_rows = "".join(
        '<tr><td>%s</td><td class="mono">%s</td><td>%s</td><td>%s</td></tr>'
        % (_chip(f.severity), esc(f.principal or "—"),
           esc(f.detail.split(" may run ", 1)[-1].split(", and sudo")[0]
               if " may run " in f.detail else "—"),
           _source_link(f.source))
        for f in gaps)

    if iolog is None:
        session_block = ('<p class="empty">Session-recording discovery was '
                         'disabled for this run (<code>--no-iolog</code>).</p>')
    elif not iolog.exists:
        session_block = (
            '<p class="empty">No I/O log directory at <code>%s</code>. sudo is '
            'not recording sessions on this host, so nothing that happened '
            'inside a root shell can be reconstructed.</p>' % esc(iolog.directory))
    elif not iolog.sessions:
        session_block = (
            '<p class="empty">The I/O log directory <code>%s</code> exists but '
            'holds no sessions in the audited window.</p>' % esc(iolog.directory))
    else:
        rows = []
        for s in iolog.sessions[:500]:
            duration = ("%.0fs" % s.duration) if s.duration is not None else "—"
            rows.append(
                '<tr data-haystack="%s">'
                '<td>%s</td><td class="mono">%s</td><td class="mono">%s</td>'
                '<td class="mono">%s</td><td class="num">%s</td>'
                '<td class="mono">%s</td></tr>'
                % (esc(("%s %s" % (s.user or "", s.command or "")).lower()),
                   esc(s.timestamp.strftime("%Y-%m-%d %H:%M")
                       if s.timestamp else "—"),
                   esc(s.user or "—"),
                   esc(s.runas_user or "root"),
                   esc(redact_command(s.command, redact)),
                   esc(duration),
                   esc(s.replay_command)))
        session_block = (
            '<div data-filter-scope><div class="filters">'
            '<input type="search" placeholder="Filter sessions…" '
            'aria-label="Filter sessions"><span class="count-note"></span></div>'
            '<div class="table-scroll"><table data-sortable><thead><tr>'
            '<th>When</th><th>Account</th><th>Ran as</th>'
            '<th class="nosort">Command</th><th>Duration</th>'
            '<th class="nosort">Replay with</th>'
            '</tr></thead><tbody>%s</tbody></table></div></div>' % "".join(rows))

    if enabled:
        state = _chip("active", "Recording enabled for all sudo commands")
    elif tagged or scoped:
        state = _chip("expiring", "Recording enabled on %d rule%s only"
                      % (len(tagged) + len(scoped),
                         "" if len(tagged) + len(scoped) == 1 else "s"))
    else:
        state = _chip("expired", "Recording not enabled anywhere")

    if tagged:
        state += " " + _chip(
            "permanent",
            "%d rule%s carry LOG_OUTPUT" % (len(tagged),
                                            "" if len(tagged) == 1 else "s"))

    return (
        '<section class="panel" id="panel-recordings">'
        '<h2>Session recordings</h2>'
        '<p class="hint">%s</p>'
        '<p class="hint">sudo logs the command it was <em>asked</em> to run. '
        'That is enough for <code>systemctl restart nginx</code> and useless '
        'for <code>su -</code>: a root shell produces one log line no matter '
        'what is typed into it, and an editor logs the filename but not the '
        'edit nor the <code>:!bash</code> that escaped to a shell. '
        '<code>log_output</code> closes that gap by recording the whole '
        'terminal session, replayable with <code>sudoreplay</code>.</p>'
        '<h3>Recorded sessions</h3>%s'
        '<h3>Grants with no usable audit trail (%d)</h3>'
        '<p class="hint">These permit commands whose log entry does not show '
        'what was done. Adding <code>LOG_OUTPUT:</code> to the rule is the '
        'fix &mdash; it changes nothing about who may run what.</p>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Severity</th><th class="nosort">Principal</th>'
        '<th class="nosort">Commands</th><th class="nosort">Defined at</th>'
        '</tr></thead><tbody>%s</tbody></table></div>'
        '</section>'
        % (state, session_block, len(gaps),
           gap_rows or '<tr><td colspan="4" class="empty">Every opaque command '
                       'is covered by session recording.</td></tr>'))


def _panel_rules(parsed, analysis):
    by_file = {}
    for rule in parsed.rules:
        by_file.setdefault(rule.source.path, []).append(rule)

    blocks = []
    for info in parsed.files:
        rules = by_file.get(info.path, [])
        header = ('%s <span class="muted">&mdash; %d rule%s</span>'
                  % (esc(info.path), len(rules), "" if len(rules) == 1 else "s"))
        if info.unreadable:
            blocks.append(
                '<details class="file"><summary>%s %s</summary>'
                '<div><p class="empty">Not readable: %s</p></div></details>'
                % (header, _chip("high", "unreadable"), esc(info.unreadable)))
            continue
        meta = ('<p class="hint">Owner <b>%s:%s</b> &middot; mode <b>%s</b> '
                '&middot; modified <b>%s</b> &middot; sha256 '
                '<span class="mono">%s</span></p>'
                % (esc(info.owner), esc(info.group), esc(info.mode),
                   esc(info.mtime.strftime("%Y-%m-%d %H:%M") if info.mtime else "?"),
                   esc((info.sha256 or "")[:16])))
        rule_html = []
        for rule in rules:
            ann = rule.annotations
            bits = []
            if ann.approver:
                bits.append("approved by %s" % ann.approver)
            if ann.granted_by:
                bits.append("added by %s" % ann.granted_by)
            if ann.owner:
                bits.append("owned by %s" % ann.owner)
            if ann.ticket:
                bits.append("ticket %s" % ann.ticket)
            if ann.expires:
                bits.append("expires %s" % ann.expires.isoformat())
            if ann.reason:
                bits.append(ann.reason)
            rule_html.append(
                '<div style="margin-bottom:14px">'
                '<div class="src" style="margin-bottom:4px">%s</div>'
                '<pre class="rule">%s</pre>%s</div>'
                % (_source_link(rule.source), esc(rule.raw),
                   '<p class="hint" style="margin:6px 0 0">%s</p>' % esc(" · ".join(bits))
                   if bits else ""))
        blocks.append(
            '<details class="file"><summary>%s</summary><div>%s%s</div></details>'
            % (header, meta,
               "".join(rule_html) or '<p class="empty">No user specifications.</p>'))

    return ('<section class="panel" id="panel-rules">'
            '<h2>Rules as written</h2>'
            '<p class="hint">The source of truth, file by file, with the '
            'provenance of each file. Compare the hash against your '
            'configuration-management baseline to spot local edits.</p>'
            '%s</section>' % "".join(blocks))


def _panel_config(parsed):
    alias_rows = "".join(
        '<tr><td>%s</td><td class="mono">%s</td><td class="mono">%s</td><td>%s</td></tr>'
        % (esc(alias.kind), esc(alias.name), esc(", ".join(alias.members)),
           _source_link(alias.source))
        for alias in sorted(parsed.aliases.values(), key=lambda a: (a.kind, a.name)))

    default_rows = "".join(
        '<tr><td>%s</td><td class="mono">%s</td><td class="mono">%s</td><td>%s</td></tr>'
        % (esc(default.scope),
           esc(", ".join(default.binding) or "—"),
           esc(default.raw), _source_link(default.source))
        for default in parsed.defaults)

    return (
        '<section class="panel" id="panel-config">'
        '<h2>Aliases</h2>'
        '<p class="hint">Aliases are expanded throughout this report, but the '
        'definitions are listed here because an alias is where access quietly '
        'accumulates &mdash; adding one name to a <code>User_Alias</code> looks '
        'like a smaller change than adding a rule.</p>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Kind</th><th class="nosort">Name</th>'
        '<th class="nosort">Members</th><th class="nosort">Defined at</th>'
        '</tr></thead><tbody>%s</tbody></table></div>'
        '<h2>Defaults</h2>'
        '<p class="hint">Global sudo behaviour. A single <code>Defaults</code> '
        'line can undo the intent of every rule in the file.</p>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Scope</th><th class="nosort">Applies to</th>'
        '<th class="nosort">Setting</th><th class="nosort">Defined at</th>'
        '</tr></thead><tbody>%s</tbody></table></div></section>'
        % (alias_rows or '<tr><td colspan="4" class="empty">No aliases defined.</td></tr>',
           default_rows or '<tr><td colspan="4" class="empty">No Defaults lines.</td></tr>'))


def _panel_method(context, parsed, activity):
    notes = context.get("nameservice_notes", [])
    visudo = context.get("visudo")
    file_rows = "".join(
        '<tr><td class="mono">%s</td><td class="mono">%s</td><td>%s</td>'
        '<td class="num">%d</td><td class="mono">%s</td></tr>'
        % (esc(info.path), esc(info.mode or "—"),
           esc("%s:%s" % (info.owner, info.group)),
           info.rule_count, esc((info.sha256 or "")[:16] or "—"))
        for info in parsed.files)

    visudo_html = ""
    if visudo is not None:
        visudo_html = (
            '<h3>visudo syntax check</h3><pre class="rule">%s</pre>'
            % esc(visudo.strip() or "clean"))

    return (
        '<section class="panel" id="panel-method">'
        '<h2>How this report was produced</h2>'
        '<div class="card">'
        '<p class="hint"><b>Nothing on this host was modified.</b> Every file '
        'was opened read-only through a single audited code path; no file '
        'under <code>/etc</code> was opened for writing, renamed, chmod’ed '
        'or reloaded, and no sudo service was restarted. The only external '
        'commands this tool may run are <code>journalctl</code>, '
        '<code>getent</code> and <code>visudo -c</code> &mdash; all read-only, '
        'all executed without a shell.</p>'
        '<p class="hint"><b>Approver and expiry are a convention, not a sudo '
        'feature.</b> They are read from <code># @granted-by:</code> and '
        '<code># @expires:</code> comments above each rule. Comments are inert '
        'to sudo, so adopting the convention cannot change how any host '
        'authenticates. Where a rule carries no annotation, this report says '
        '"not recorded" rather than guessing.</p>'
        '<p class="hint"><b>Coverage limits worth stating.</b> Netgroups and '
        'LDAP-backed sudoers rules resolve at sudo time and cannot be fully '
        'enumerated from the filesystem; commands reached through a group this '
        'host cannot resolve will be under-reported. Log retention bounds the '
        'activity window &mdash; "never used" means "not seen in %d days of '
        'available logs", not "never".</p>'
        '</div>'
        '<h3>Files read</h3>'
        '<div class="table-scroll"><table><thead><tr>'
        '<th class="nosort">Path</th><th class="nosort">Mode</th>'
        '<th class="nosort">Owner</th><th class="nosort">Rules</th>'
        '<th class="nosort">sha256 (first 16)</th></tr></thead>'
        '<tbody>%s</tbody></table></div>'
        '%s'
        '<h3>Name resolution notes</h3>%s'
        '</section>'
        % (context.get("activity_days", 0), file_rows, visudo_html,
           ("<ul>%s</ul>" % "".join("<li class=\"hint\">%s</li>" % esc(n) for n in notes))
           if notes else '<p class="hint">No issues resolving users and groups.</p>'))


def _colophon(context, generated):
    from . import __version__
    return (
        '<footer class="colophon">'
        'sudo-access-tracker %s &middot; generated %s &middot; read-only audit '
        '&middot; contains privileged-account information &mdash; handle as '
        'confidential.'
        '</footer>' % (esc(__version__), esc(generated.strftime("%Y-%m-%d %H:%M:%S"))))


def build_json(context):
    """Machine-readable twin of the HTML report."""
    from . import __version__
    analysis = context["analysis"]
    redact = context.get("redact_commands", True)

    recording = context["iolog"].to_dict() if context.get("iolog") else None
    if recording and redact:
        # The JSON twin gets archived and fed to other tools, so it must not
        # be the copy that leaks a password typed as an argument.
        for session in recording["sessions"]:
            session["command"] = redact_command(session["command"], True)

    payload = {
        "schema": "sudo-access-tracker/1",
        "tool_version": __version__,
        "generated": context["generated"].isoformat(),
        "hostname": context.get("hostname"),
        "root": context.get("root", "/"),
        "activity_days": context.get("activity_days"),
        "sudoers": context["parsed"].to_dict(),
        "analysis": analysis.to_dict(),
        "activity": context["activity"].to_dict() if context.get("activity") else None,
        "session_recording": recording,
        "commands_redacted": redact,
        "nameservice_notes": context.get("nameservice_notes", []),
    }
    return json.dumps(payload, indent=2, sort_keys=False, default=str)
