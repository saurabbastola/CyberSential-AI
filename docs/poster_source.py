"""Generate the A1 landscape research poster as PDF, PNG and editable PPTX.

Every number on the poster is read from project outputs - nothing is typed in:
  models/metrics.json      written by `python -m src.train_model`
  docs/screenshots/*.png   captured from the running Streamlit dashboard
States handled automatically:
  * no metrics.json        -> results panels show clearly marked PLACEHOLDERS
  * synthetic training data -> every results panel carries a SYNTHETIC DEMO warning
  * CIC-IDS2017 training    -> results labelled as held-out CIC-IDS2017 test split

Run from the project root (re-run after retraining to refresh the poster):
    python docs/poster_source.py

One layout function draws onto two interchangeable canvases: MplCanvas
(matplotlib -> vector PDF + PNG) and PptxCanvas (python-pptx -> native,
editable shapes, text boxes and charts). docs/presentation_source.py reuses them.
"""
from __future__ import annotations

import json
import random
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from lxml import etree  # noqa: E402
from matplotlib import font_manager as fm  # noqa: E402
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Polygon, Rectangle  # noqa: E402
from pptx import Presentation  # noqa: E402
from pptx.chart.data import CategoryChartData  # noqa: E402
from pptx.dml.color import RGBColor  # noqa: E402
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION, XL_LABEL_POSITION  # noqa: E402
from pptx.enum.dml import MSO_LINE_DASH_STYLE  # noqa: E402
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE  # noqa: E402
from pptx.enum.text import MSO_ANCHOR, MSO_AUTO_SIZE, PP_ALIGN  # noqa: E402
from pptx.oxml.ns import qn  # noqa: E402
from pptx.util import Mm, Pt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SHOTS = DOCS / "screenshots"
METRICS = ROOT / "models" / "metrics.json"

W, H = 841.0, 594.0          # A1 landscape in mm
PT = 25.4 / 72               # 1 pt in mm

# ------------------------------------------------------------------- palette
BG = "#050b18"
HEADER_BG = "#081429"
CARD = "#0b1830"
CARD_EDGE = "#1c3a63"
TILE = "#10223f"
CYAN = "#22d3ee"
BLUE = "#3b82f6"
INDIGO = "#6366f1"
SLATE = "#64748b"
TEXT = "#dbe4f0"
MUTED = "#94a3b8"
WHITE = "#ffffff"
RED = "#f43f5e"
AMBER = "#f59e0b"
AMBER_BG = "#2e2106"

# ---------------------------------------------------------------------- fonts
_AVENIR = Path("/System/Library/Fonts/Avenir Next.ttc")
if _AVENIR.exists():
    fm.fontManager.addfont(str(_AVENIR))
    MPL_FONT = "Avenir Next"
else:  # Linux / Windows fallback, bundled with matplotlib
    MPL_FONT = "DejaVu Sans"
PPTX_FONT = "Calibri"        # ships with Microsoft Office on Windows and macOS
plt.rcParams["pdf.fonttype"] = 42  # embed TrueType so text stays selectable

_MFIG = plt.figure()
_RENDERER = _MFIG.canvas.get_renderer()


def text_width(s: str, size: float, bold: bool = False) -> float:
    """Rendered width of s in mm."""
    fp = fm.FontProperties(family=MPL_FONT, weight="bold" if bold else "normal", size=size)
    w, _, _ = _RENDERER.get_text_width_height_descent(s, fp, ismath=False)
    return w / _MFIG.dpi * 25.4


def wrap(s: str, size: float, bold: bool, max_w: float) -> list[str]:
    lines, cur = [], ""
    for word in s.split():
        trial = f"{cur} {word}".strip()
        if cur and text_width(trial, size, bold) > max_w:
            lines.append(cur)
            cur = word
        else:
            cur = trial
    return lines + [cur] if cur else (lines or [""])


def _paras(content, size, color, bold) -> list[dict]:
    items = [content] if isinstance(content, str) else content
    out = []
    for p in items:
        d = {"text": p} if isinstance(p, str) else dict(p)
        for k, v in (("size", size), ("color", color), ("bold", bold), ("bullet", False), ("italic", False)):
            d.setdefault(k, v)
        out.append(d)
    return out


def _hex(c: str) -> RGBColor:
    return RGBColor.from_string(c.lstrip("#"))


def _mix(c1: str, c2: str, t: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(a, b))


# ============================================================ matplotlib canvas
class MplCanvas:
    """Draws in mm with the origin at the top-left corner."""

    def __init__(self, w: float = W, h: float = H, bg: str = BG):
        self.w, self.h = w, h
        self.fig = plt.figure(figsize=(w / 25.4, h / 25.4), facecolor=bg)
        self.ax = self.fig.add_axes([0, 0, 1, 1])
        self.ax.set_xlim(0, w)
        self.ax.set_ylim(h, 0)
        self.ax.set_autoscale_on(False)
        self.ax.axis("off")
        self.ax.set_facecolor(bg)
        self._zorder = 1

    def _z(self):
        self._zorder += 1
        return self._zorder

    def rect(self, x, y, w, h, fill=None, edge=None, lw=0.0, radius=0.0, alpha=1.0, dash=False, name=None):
        kw = dict(facecolor=fill or "none", edgecolor=edge or "none", linewidth=lw if edge else 0,
                  alpha=alpha, zorder=self._z(), linestyle="--" if dash else "-")
        patch = (FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={radius}", **kw)
                 if radius else Rectangle((x, y), w, h, **kw))
        self.ax.add_patch(patch)

    def circle(self, cx, cy, r, fill=None, edge=None, lw=0.0, alpha=1.0, name=None):
        self.ax.add_patch(Circle((cx, cy), r, facecolor=fill or "none", edgecolor=edge or "none",
                                 linewidth=lw if edge else 0, alpha=alpha, zorder=self._z()))

    def line(self, x1, y1, x2, y2, color, lw=1.0, alpha=1.0, dash=False, name=None):
        self.ax.plot([x1, x2], [y1, y2], color=color, linewidth=lw, alpha=alpha,
                     linestyle="--" if dash else "-", zorder=self._z(), solid_capstyle="round")

    def arrow(self, x1, y1, x2, y2, color, lw=2.0, name=None):
        self.ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>", mutation_scale=6 + lw * 4,
                                          color=color, linewidth=lw, zorder=self._z(),
                                          shrinkA=0, shrinkB=0))

    def polygon(self, pts, fill=None, edge=None, lw=0.0, alpha=1.0, name=None):
        self.ax.add_patch(Polygon(pts, closed=True, facecolor=fill or "none", edgecolor=edge or "none",
                                  linewidth=lw if edge else 0, alpha=alpha, zorder=self._z()))

    def text(self, x, y, w, h, content, size=18, color=TEXT, bold=False, align="left", valign="top",
             line_spacing=1.28, space_after=None, name=None):
        paras = _paras(content, size, color, bold)
        laid, total = [], 0.0
        for i, p in enumerate(paras):
            indent = p["size"] * PT * 1.1 if p["bullet"] else 0
            lines = wrap(p["text"], p["size"], p["bold"], w - indent)
            lh = p["size"] * line_spacing * PT
            gap = 0 if i == len(paras) - 1 else (space_after if space_after is not None else p["size"] * 0.45) * PT
            laid.append((p, lines, lh, indent, gap))
            total += lh * len(lines) + gap
        cy = y + {"top": 0, "middle": (h - total) / 2, "bottom": h - total}[valign]
        for p, lines, lh, indent, gap in laid:
            if p["bullet"]:
                r = p["size"] * PT * 0.17
                self.circle(x + r + 0.3, cy + lh * 0.5, r, fill=p.get("bullet_color", CYAN))
            hx = {"left": x + indent, "center": x + w / 2, "right": x + w}[align]
            for ln in lines:
                self.ax.text(hx, cy + lh * 0.5, ln, ha=align, va="center",
                             fontsize=p["size"], color=p["color"], family=MPL_FONT,
                             weight="bold" if p["bold"] else "normal",
                             style="italic" if p["italic"] else "normal", zorder=self._z())
                cy += lh
            cy += gap
        return total

    def image(self, path, x, y, w, h, edge=None, lw=1.0, name=None):
        img = plt.imread(str(path))
        self.ax.imshow(img, extent=(x, x + w, y + h, y), aspect="auto", zorder=self._z(),
                       interpolation="lanczos")
        if edge:
            self.rect(x, y, w, h, edge=edge, lw=lw)

    def _inset(self, x, y, w, h):
        ax = self.fig.add_axes([x / self.w, 1 - (y + h) / self.h, w / self.w, h / self.h])
        ax.set_facecolor("none")
        for s in ax.spines.values():
            s.set_visible(False)
        ax.tick_params(colors=MUTED, labelsize=self._chart_font, length=0)
        return ax

    _chart_font = 13

    def column_chart(self, x, y, w, h, categories, series, ymax=1.0, fmt="{:.2f}", font=13, name=None):
        self._chart_font = font
        ax = self._inset(x + font * 0.75, y + font * 0.7, w - font * 0.75, h - font * 1.35)  # room for ticks/legend
        n = len(series)
        width = 0.8 / n
        for i, (label, values, color) in enumerate(series):
            xs = [j + (i - (n - 1) / 2) * width for j in range(len(categories))]
            bars = ax.bar(xs, values, width * 0.92, color=color, label=label, zorder=3)
            for b, v in zip(bars, values):
                ax.text(b.get_x() + b.get_width() / 2, v + ymax * 0.015, fmt.format(v), ha="center",
                        va="bottom", fontsize=font * 0.72, color=TEXT, family=MPL_FONT)
        ax.set_xticks(range(len(categories)), categories, family=MPL_FONT, color=TEXT, fontsize=font)
        ax.set_ylim(0, ymax * 1.12)
        ax.set_yticks([0, ymax * 0.25, ymax * 0.5, ymax * 0.75, ymax])
        ax.yaxis.grid(True, color=CARD_EDGE, linewidth=0.8, zorder=0)
        for t in ax.get_yticklabels():
            t.set_family(MPL_FONT)
        leg = ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=n, frameon=False,
                        prop={"family": MPL_FONT, "size": font * 0.9})
        for t in leg.get_texts():
            t.set_color(TEXT)

    def bar_chart(self, x, y, w, h, categories, values, color, fmt="{:,}", font=13, name=None):
        """Horizontal bars, largest on top."""
        self._chart_font = font
        lab = max(text_width(cat, font) for cat in categories) + 3
        ax = self._inset(x + lab, y, w - lab, h)
        ys = list(range(len(categories)))[::-1]
        ax.barh(ys, values, color=color, height=0.68, zorder=3)
        vmax = max(values) if values else 1
        for yy, v in zip(ys, values):
            ax.text(v + vmax * 0.02, yy, fmt.format(v), va="center", fontsize=font * 0.85, color=TEXT,
                    family=MPL_FONT)
        ax.set_yticks(ys, categories, family=MPL_FONT, color=TEXT, fontsize=font)
        ax.set_xlim(0, vmax * 1.22)
        ax.set_xticks([])

    def donut(self, x, y, w, h, labels, values, colors, center="", font=13, name=None):
        self._chart_font = font
        ax = self._inset(x, y, w, h)
        total = sum(values) or 1
        ax.pie(values, colors=colors, startangle=90, counterclock=False,
               wedgeprops=dict(width=0.36, edgecolor=CARD, linewidth=2),
               labels=[f"{lb}\n{v / total:.1%}" for lb, v in zip(labels, values)],
               labeldistance=1.17, textprops=dict(color=TEXT, fontsize=font, family=MPL_FONT))
        ax.text(0, 0, center, ha="center", va="center", color=TEXT, fontsize=font * 0.95, family=MPL_FONT,
                weight="bold")
        ax.set_aspect("equal")

    def save(self, pdf: Path | None = None, png: Path | None = None, dpi: int = 200):
        if pdf:
            self.fig.savefig(pdf, facecolor=self.fig.get_facecolor())
        if png:
            self.fig.savefig(png, dpi=dpi, facecolor=self.fig.get_facecolor())
        plt.close(self.fig)


# ================================================================ pptx canvas
_A = "http://schemas.openxmlformats.org/drawingml/2006/main"


def _set_alpha(fill_parent, alpha: float):
    if alpha >= 1:
        return
    for clr in fill_parent.iter(qn("a:srgbClr")):
        etree.SubElement(clr, qn("a:alpha"), val=str(int(alpha * 100000)))
        break


class PptxCanvas:
    """Same drawing API as MplCanvas, producing native PowerPoint objects on one slide."""

    def __init__(self, slide, w=W, h=H, bg=BG):
        self.slide, self.w, self.h = slide, w, h
        self.sh = slide.shapes
        slide.background.fill.solid()
        slide.background.fill.fore_color.rgb = _hex(bg)
        self._n = 0

    def _name(self, shape, name, kind):
        self._n += 1
        shape.name = name or f"{kind} {self._n}"

    def _style(self, shape, fill, edge, lw, alpha, dash=False):
        if fill:
            shape.fill.solid()
            shape.fill.fore_color.rgb = _hex(fill)
            _set_alpha(shape._element.spPr.find(qn("a:solidFill")), alpha)
        else:
            shape.fill.background()
        if edge:
            shape.line.color.rgb = _hex(edge)
            shape.line.width = Pt(lw)
            if dash:
                shape.line.dash_style = MSO_LINE_DASH_STYLE.DASH
        else:
            shape.line.fill.background()
        shape.shadow.inherit = False

    def rect(self, x, y, w, h, fill=None, edge=None, lw=0.0, radius=0.0, alpha=1.0, dash=False, name=None):
        kind = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
        s = self.sh.add_shape(kind, Mm(x), Mm(y), Mm(w), Mm(h))
        if radius:
            s.adjustments[0] = min(0.5, radius / min(w, h))
        self._style(s, fill, edge, lw, alpha, dash)
        self._name(s, name, "Box")
        return s

    def circle(self, cx, cy, r, fill=None, edge=None, lw=0.0, alpha=1.0, name=None):
        s = self.sh.add_shape(MSO_SHAPE.OVAL, Mm(cx - r), Mm(cy - r), Mm(2 * r), Mm(2 * r))
        self._style(s, fill, edge, lw, alpha)
        self._name(s, name, "Circle")
        return s

    def line(self, x1, y1, x2, y2, color, lw=1.0, alpha=1.0, dash=False, name=None):
        c = self.sh.add_connector(MSO_CONNECTOR.STRAIGHT, Mm(x1), Mm(y1), Mm(x2), Mm(y2))
        c.line.color.rgb = _hex(color)
        c.line.width = Pt(lw)
        if dash:
            c.line.dash_style = MSO_LINE_DASH_STYLE.DASH
        _set_alpha(c.line._get_or_add_ln(), alpha)
        self._name(c, name, "Line")
        return c

    def arrow(self, x1, y1, x2, y2, color, lw=2.0, name=None):
        c = self.line(x1, y1, x2, y2, color, lw, name=name or f"Arrow {self._n + 1}")
        etree.SubElement(c.line._get_or_add_ln(), qn("a:tailEnd"), type="triangle", w="med", len="med")
        return c

    def polygon(self, pts, fill=None, edge=None, lw=0.0, alpha=1.0, name=None):
        b = self.sh.build_freeform(Mm(pts[0][0]), Mm(pts[0][1]), scale=1.0)
        b.add_line_segments([(Mm(px), Mm(py)) for px, py in pts[1:]], close=True)
        s = b.convert_to_shape()
        self._style(s, fill, edge, lw, alpha)
        self._name(s, name, "Shape")
        return s

    def text(self, x, y, w, h, content, size=18, color=TEXT, bold=False, align="left", valign="top",
             line_spacing=1.28, space_after=None, name=None):
        tb = self.sh.add_textbox(Mm(x), Mm(y), Mm(w), Mm(h))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.auto_size = MSO_AUTO_SIZE.NONE
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
        tf.vertical_anchor = {"top": MSO_ANCHOR.TOP, "middle": MSO_ANCHOR.MIDDLE, "bottom": MSO_ANCHOR.BOTTOM}[valign]
        paras = _paras(content, size, color, bold)
        for i, p in enumerate(paras):
            para = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            para.alignment = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}[align]
            para.line_spacing = Pt(p["size"] * line_spacing)
            if i < len(paras) - 1:
                para.space_after = Pt(space_after if space_after is not None else p["size"] * 0.45)
            if p["bullet"]:
                ind = int(Mm(p["size"] * PT * 1.1))
                pPr = para._p.get_or_add_pPr()
                pPr.set("marL", str(ind))
                pPr.set("indent", str(-ind))
                buclr = etree.SubElement(pPr, qn("a:buClr"))
                etree.SubElement(buclr, qn("a:srgbClr"), val=p.get("bullet_color", CYAN).lstrip("#"))
                etree.SubElement(pPr, qn("a:buFont"), typeface="Arial")
                etree.SubElement(pPr, qn("a:buChar"), char="\u2022")
            run = para.add_run()
            run.text = p["text"]
            f = run.font
            f.size, f.bold, f.italic, f.name = Pt(p["size"]), p["bold"], p["italic"], PPTX_FONT
            f.color.rgb = _hex(p["color"])
        self._name(tb, name, "Text")
        return tb

    def image(self, path, x, y, w, h, edge=None, lw=1.0, name=None):
        pic = self.sh.add_picture(str(path), Mm(x), Mm(y), Mm(w), Mm(h))
        if edge:
            pic.line.color.rgb = _hex(edge)
            pic.line.width = Pt(lw)
        self._name(pic, name, "Picture")
        return pic

    # ---- native charts
    @staticmethod
    def _transparent(chart):
        cs = chart._chartSpace
        sp = cs.find(qn("c:spPr"))
        if sp is None:
            sp = etree.SubElement(cs, qn("c:spPr"))
            cs.remove(sp)
            cs.find(qn("c:chart")).addnext(sp)
        sp.append(etree.fromstring(f'<a:noFill xmlns:a="{_A}"/>'))
        sp.append(etree.fromstring(f'<a:ln xmlns:a="{_A}"><a:noFill/></a:ln>'))

    def _chart(self, kind, x, y, w, h, data, font):
        gf = self.sh.add_chart(kind, Mm(x), Mm(y), Mm(w), Mm(h), data)
        chart = gf.chart
        chart.has_title = False  # single-series charts otherwise get an automatic title
        self._transparent(chart)
        chart.font.size = Pt(font)
        chart.font.color.rgb = _hex(TEXT)
        chart.font.name = PPTX_FONT
        return gf, chart

    def column_chart(self, x, y, w, h, categories, series, ymax=1.0, fmt="{:.2f}", font=13, name=None):
        data = CategoryChartData()
        data.categories = categories
        for label, values, _ in series:
            data.add_series(label, [round(v, 4) for v in values])
        gf, chart = self._chart(XL_CHART_TYPE.COLUMN_CLUSTERED, x, y, w, h, data, font)
        chart.has_legend = True
        chart.legend.position = XL_LEGEND_POSITION.TOP
        chart.legend.include_in_layout = False
        plot = chart.plots[0]
        plot.gap_width = 60
        plot.has_data_labels = True
        plot.data_labels.number_format = "0.00"
        plot.data_labels.number_format_is_linked = False
        plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
        plot.data_labels.font.size = Pt(font * 0.72)
        for s, (_, _, color) in zip(plot.series, series):
            s.format.fill.solid()
            s.format.fill.fore_color.rgb = _hex(color)
        va = chart.value_axis
        va.maximum_scale, va.minimum_scale = ymax * 1.1, 0
        va.major_gridlines.format.line.color.rgb = _hex(CARD_EDGE)
        va.format.line.fill.background()
        va.tick_labels.font.color.rgb = _hex(MUTED)
        chart.category_axis.format.line.color.rgb = _hex(CARD_EDGE)
        self._name(gf, name, "Chart")
        return gf

    def bar_chart(self, x, y, w, h, categories, values, color, fmt="{:,}", font=13, name=None):
        data = CategoryChartData()
        data.categories = categories[::-1]
        data.add_series("Records", values[::-1])
        gf, chart = self._chart(XL_CHART_TYPE.BAR_CLUSTERED, x, y, w, h, data, font)
        chart.has_legend = False
        plot = chart.plots[0]
        plot.gap_width = 45
        plot.has_data_labels = True
        plot.data_labels.number_format = "#,##0"
        plot.data_labels.number_format_is_linked = False
        plot.data_labels.position = XL_LABEL_POSITION.OUTSIDE_END
        plot.series[0].format.fill.solid()
        plot.series[0].format.fill.fore_color.rgb = _hex(color)
        va = chart.value_axis
        va.visible = False
        va.has_major_gridlines = False
        chart.category_axis.format.line.fill.background()
        self._name(gf, name, "Chart")
        return gf

    def donut(self, x, y, w, h, labels, values, colors, center="", font=13, name=None):
        data = CategoryChartData()
        data.categories = labels
        data.add_series("Flows", values)
        gf, chart = self._chart(XL_CHART_TYPE.DOUGHNUT, x, y, w, h, data, font)
        chart.has_legend = True
        chart.legend.position = XL_LEGEND_POSITION.BOTTOM
        chart.legend.include_in_layout = False
        plot = chart.plots[0]
        plot.has_data_labels = True
        plot.data_labels.number_format = "0.0%"
        plot.data_labels.number_format_is_linked = False
        plot.data_labels.show_percentage = True
        plot.data_labels.show_value = False
        for pt_, color in zip(plot.series[0].points, colors):
            pt_.format.fill.solid()
            pt_.format.fill.fore_color.rgb = _hex(color)
        self._name(gf, name, "Chart")
        if center:
            self.text(x + w * 0.3, y + h * 0.36, w * 0.4, h * 0.2, center.split("\n"), size=font * 0.85,
                      bold=True, align="center", valign="middle", line_spacing=1.1, space_after=0)
        return gf


# ================================================================ data access
def load_data() -> dict:
    metrics = json.loads(METRICS.read_text()) if METRICS.exists() else None
    if metrics is None:
        state = "missing"
    elif metrics.get("data_source") == "synthetic":
        state = "synthetic"
    else:
        state = "real"
    return {"m": metrics, "state": state, "shots": {p.stem: p for p in sorted(SHOTS.glob("*.png"))},
            "tests": count_tests()}


def count_tests() -> int | None:
    """Number of collected pytest tests (None when pytest is unavailable)."""
    try:
        out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"], cwd=ROOT,
                             capture_output=True, text=True, timeout=120).stdout
        match = re.search(r"(\d+) tests? collected", out)
        return int(match.group(1)) if match else None
    except (OSError, subprocess.SubprocessError):
        return None


def results_banner(d: dict) -> tuple[str, str, str]:
    """(text, foreground, background) describing where the results come from."""
    m = d["m"]
    if d["state"] == "missing":
        return ("PLACEHOLDER - model not trained yet. Run `python -m src.train_model`, then regenerate "
                "this poster.", AMBER, AMBER_BG)
    if d["state"] == "synthetic":
        return (f"DEMO RESULTS - SYNTHETIC DATA. The model was trained on generated demo traffic "
                f"(test n = {m['test_size']:,}), not CIC-IDS2017. These figures show the pipeline "
                f"working, not real-world detection performance.", AMBER, AMBER_BG)
    return (f"Held-out {m['data_source']} test split: {m['test_size']:,} flows (random stratified 80/20, "
            f"seed {m['random_state']}). Random flow-level splits of CIC-IDS2017 are known to give "
            f"optimistic estimates [6].", CYAN, "#062a33")


def weakest_class(m: dict) -> tuple[str, float, int]:
    """Attack category with the lowest recall in the primary model's test report."""
    rep = m["models"][m["primary_model"]]["classification_report"]
    cls = min((c for c in m["classes"] if c != "BENIGN" and rep[c]["support"] > 0),
              key=lambda c: rep[c]["recall"])
    return cls, rep[cls]["recall"], int(rep[cls]["support"])


# ============================================================ drawing helpers
M, G = 15.0, 12.0
CW = (W - 2 * M - 3 * G) / 4
BODY_TOP, BODY_BOTTOM = 104.0, 578.0


def col(i: int) -> float:
    return M + i * (CW + G)


def card(c, x, y, w, h, num, title, title_size=25):
    c.rect(x, y, w, h, fill=CARD, edge=CARD_EDGE, lw=1.2, radius=4, name=f"Card {num} {title}")
    c.circle(x + 13, y + 12.5, 6.6, fill=CYAN, name=f"Badge {num}")
    c.text(x + 6.4, y + 5.9, 13.2, 13.2, str(num), size=18, bold=True, color=BG, align="center",
           valign="middle", line_spacing=1.0)
    c.text(x + 24, y + 4.5, w - 30, 16, title.upper(), size=title_size, bold=True, color=WHITE,
           valign="middle", line_spacing=1.0)
    return x + 9, y + 25, w - 18, h - 31


def badge(c, cx, cy, r, label, fill=TILE, edge=CYAN, size=14, color=CYAN):
    c.circle(cx, cy, r, fill=fill, edge=edge, lw=1.6)
    c.text(cx - r, cy - r, 2 * r, 2 * r, label, size=size, bold=True, color=color, align="center",
           valign="middle", line_spacing=1.0)


def network_motif(c, x0, y0, w, h, n=34, seed=7, alpha=0.22):
    rnd = random.Random(seed)
    nodes = [(x0 + rnd.random() * w, y0 + rnd.random() * h) for _ in range(n)]
    for i, (ax_, ay) in enumerate(nodes):
        for bx, by in nodes[i + 1:]:
            if (ax_ - bx) ** 2 + (ay - by) ** 2 < 46 ** 2:
                c.line(ax_, ay, bx, by, CYAN, lw=0.8, alpha=alpha * 0.8)
    for nx, ny in nodes:
        c.circle(nx, ny, rnd.choice([1.0, 1.4, 2.0]), fill=CYAN, alpha=min(1, alpha * 2.4))


def shield(c, cx, cy, s):
    """Shield + padlock emblem drawn from primitives (s = height in mm)."""
    w = s * 0.82
    pts = [(cx, cy - s / 2), (cx + w / 2, cy - s / 2 + s * 0.16), (cx + w / 2, cy + s * 0.02),
           (cx + w * 0.32, cy + s * 0.3), (cx, cy + s / 2), (cx - w * 0.32, cy + s * 0.3),
           (cx - w / 2, cy + s * 0.02), (cx - w / 2, cy - s / 2 + s * 0.16)]
    c.polygon(pts, fill="#0d2a4d", edge=CYAN, lw=3, name="Shield")
    c.circle(cx, cy - s * 0.04, s * 0.15, edge=CYAN, lw=3.5, name="Lock shackle")
    c.rect(cx - s * 0.2, cy - s * 0.02, s * 0.4, s * 0.27, fill=CYAN, radius=s * 0.03, name="Lock body")
    c.circle(cx, cy + s * 0.1, s * 0.035, fill="#0d2a4d", name="Keyhole")


def node_box(c, x, y, w, h, title, sub="", fill=TILE, edge=CYAN, ts=15, ss=12, dash=False):
    c.rect(x, y, w, h, fill=fill, edge=edge, lw=1.5, radius=2.5, dash=dash, name=f"Node {title}")
    paras = [{"text": title, "bold": True, "size": ts, "color": WHITE}]
    if sub:
        paras.append({"text": sub, "size": ss, "color": MUTED})
    c.text(x + 2.5, y + 1.5, w - 5, h - 3, paras, align="center", valign="middle", line_spacing=1.15,
           space_after=ts * 0.2)


def architecture(c, x, y, w, h, k=1.0):
    """Data-flow diagram. k scales fonts (1.0 = poster)."""
    ts, ss = 15 * k, 12 * k
    gap_x = w * 0.045
    bw3 = (w - 2 * gap_x) / 3
    rows = [0.0, 0.205, 0.39, 0.64, 0.83]
    rh = [h * 0.155, h * 0.135, h * 0.2, h * 0.135, h * 0.17]
    Y = [y + r * h for r in rows]
    xs3 = [x, x + bw3 + gap_x, x + 2 * (bw3 + gap_x)]

    # Row A - inputs
    inputs = [("CIC-IDS2017 CSVs", "labelled flow records"), ("Uploaded traffic CSV", "dashboard / CLI"),
              ("Live capture", "optional prototype")]
    for xi, (t, s) in zip(xs3, inputs):
        node_box(c, xi, Y[0], bw3, rh[0], t, s, ts=ts, ss=ss, dash=t == "Live capture",
                 edge=SLATE if t == "Live capture" else CYAN)
    # Row B - preprocessing
    node_box(c, x, Y[1], w, rh[1], "Preprocessing & validation",
             "header normalisation · Inf/NaN handling · de-duplication · feature selection", ts=ts, ss=ss)
    for xi in xs3:
        c.arrow(xi + bw3 / 2, Y[0] + rh[0], xi + bw3 / 2, Y[1] - 0.6, CYAN, lw=2 * k)
    # Row C - training -> model store -> detection
    row_c = [("Model training", "RF · Logistic Reg. · Decision Tree"),
             ("Model store", "intrusion_model.pkl · label_encoder.pkl · metrics.json"),
             ("Detection engine", "attack probability · category · severity")]
    for xi, (t, s) in zip(xs3, row_c):
        node_box(c, xi, Y[2], bw3, rh[2], t, s, fill="#0f2c4f" if t != "Model store" else TILE, ts=ts, ss=ss)
    c.arrow(xs3[0] + bw3 / 2, Y[1] + rh[1], xs3[0] + bw3 / 2, Y[2] - 0.6, CYAN, lw=2 * k)
    c.arrow(xs3[2] + bw3 / 2, Y[1] + rh[1], xs3[2] + bw3 / 2, Y[2] - 0.6, CYAN, lw=2 * k)
    mid = Y[2] + rh[2] / 2
    c.arrow(xs3[0] + bw3, mid, xs3[1] - 0.6, mid, CYAN, lw=2 * k)
    c.arrow(xs3[1] + bw3, mid, xs3[2] - 0.6, mid, CYAN, lw=2 * k)
    lbl_y, lbl_h = Y[1] + rh[1] + 0.5, Y[2] - Y[1] - rh[1] - 1
    c.text(x + bw3 / 2 + 2.5, lbl_y, bw3 / 2, lbl_h, "training", size=ss * 0.9, color=MUTED, valign="middle")
    c.text(xs3[2] + bw3 / 2 + 2.5, lbl_y, bw3 / 2, lbl_h, "detection", size=ss * 0.9, color=MUTED,
           valign="middle")
    # Row D - alerts, Row E - dashboard
    node_box(c, x, Y[3], w, rh[3], "Alert manager",
             "severity scoring · duplicate merging · investigation status · alerts.csv", ts=ts, ss=ss)
    c.arrow(xs3[2] + bw3 / 2, Y[2] + rh[2], xs3[2] + bw3 / 2, Y[3] - 0.6, CYAN, lw=2 * k)
    node_box(c, x, Y[4], w, rh[4], "Streamlit SOC dashboard",
             "overview · traffic analysis · detection · alert triage · model performance", fill="#0f2c4f",
             ts=ts, ss=ss)
    c.arrow(x + w / 2, Y[3] + rh[3], x + w / 2, Y[4] - 0.6, CYAN, lw=2 * k)


def confusion(c, x, y, w, h, cm, k=1.0, placeholder=False):
    """2x2 confusion matrix from primitives (editable in PPTX)."""
    lab_w, head_h = w * 0.26, h * 0.17
    cw_, ch_ = (w - lab_w) / 2, (h - head_h) / 2
    c.text(x + lab_w, y, w - lab_w, head_h * 0.5, "Predicted", size=12 * k, color=MUTED, align="center",
           valign="middle")
    for j, lbl in enumerate(["BENIGN", "ATTACK"]):
        c.text(x + lab_w + j * cw_, y + head_h * 0.45, cw_, head_h * 0.55, lbl, size=12 * k, bold=True,
               color=TEXT, align="center", valign="middle")
        c.text(x, y + head_h + j * ch_, lab_w - 2.5, ch_,
               [{"text": "Actual", "size": 11 * k, "color": MUTED}, {"text": lbl, "bold": True}],
               size=12 * k, color=TEXT, align="right", valign="middle", line_spacing=1.15, space_after=0)
    names = [["TN", "FP"], ["FN", "TP"]]
    vmax = max(max(r) for r in cm) if not placeholder else 1
    for i in range(2):
        for j in range(2):
            v = cm[i][j]
            good = i == j
            base = BLUE if good else RED
            fill = _mix(TILE, base, 0.25 + 0.6 * (v / vmax if vmax else 0)) if not placeholder else TILE
            cx, cy = x + lab_w + j * cw_, y + head_h + i * ch_
            c.rect(cx + 0.8, cy + 0.8, cw_ - 1.6, ch_ - 1.6, fill=fill, edge=CARD_EDGE, lw=0.8,
                   radius=1.5, dash=placeholder)
            c.text(cx, cy, cw_, ch_, [{"text": "—" if placeholder else f"{v:,}", "size": 20 * k, "bold": True,
                                       "color": WHITE},
                                      {"text": names[i][j], "size": 11 * k, "color": TEXT}],
                   align="center", valign="middle", line_spacing=1.1, space_after=0)


# ===================================================================== poster
TECH = [("Py", "Python 3.11", "core language"), ("Pd", "Pandas", "data wrangling"),
        ("Np", "NumPy", "numerical arrays"), ("SK", "Scikit-learn", "ML pipeline"),
        ("RF", "Random Forest", "primary classifier"), ("St", "Streamlit", "SOC dashboard"),
        ("Pl", "Plotly", "interactive charts"), ("CIC", "CIC-IDS2017", "benchmark dataset")]

REFERENCES = [
    "[1] I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, \"Toward Generating a New Intrusion Detection "
    "Dataset and Intrusion Traffic Characterization,\" Proc. ICISSP, 2018, pp. 108-116.",
    "[2] L. Breiman, \"Random Forests,\" Machine Learning, vol. 45, no. 1, pp. 5-32, 2001.",
    "[3] F. Pedregosa et al., \"Scikit-learn: Machine Learning in Python,\" JMLR, vol. 12, "
    "pp. 2825-2830, 2011.",
    "[4] K. Scarfone, P. Mell, \"Guide to Intrusion Detection and Prevention Systems (IDPS),\" "
    "NIST SP 800-94, 2007.",
    "[5] R. Sommer, V. Paxson, \"Outside the Closed World: On Using Machine Learning for Network "
    "Intrusion Detection,\" IEEE S&P, 2010, pp. 305-316.",
    "[6] G. Engelen, V. Rimmer, W. Joosen, \"Troubleshooting an Intrusion Detection Dataset: the "
    "CICIDS2017 Case Study,\" IEEE SPW, 2021, pp. 7-12.",
]


def best_model(m: dict) -> str:
    return max(m["models"], key=lambda n: m["models"][n]["f1"])


def draw_poster(c, d: dict) -> None:
    m, state = d["m"], d["state"]

    # ------------------------------------------------------------- header
    c.rect(0, 0, W, 96, fill=HEADER_BG, name="Header band")
    network_motif(c, 0, 2, W, 92, n=46, seed=11, alpha=0.2)
    shield(c, 44, 47, 62)
    title_w = 545
    t1, t2 = "AI-POWERED NETWORK INTRUSION DETECTION SYSTEM", "USING MACHINE LEARNING"
    ts = 60
    while text_width(t1, ts, True) > title_w and ts > 30:
        ts -= 1
    c.text(84, 9, title_w + 10, 24, t1, size=ts, bold=True, color=WHITE, valign="middle", line_spacing=1.0,
           name="Title line 1")
    c.text(84, 33, title_w + 10, 24, t2, size=ts, bold=True, color=CYAN, valign="middle", line_spacing=1.0,
           name="Title line 2")
    c.text(84, 58, title_w + 10, 14, "Intelligent Network Traffic Analysis and Cyber Threat Detection",
           size=27, color=TEXT, valign="middle", name="Subtitle")
    c.text(84, 75, title_w + 10, 11, "Saurab Banstola  ·  Howard University  ·  December 2026", size=19, color=MUTED, valign="middle", name="Authors")

    kx, kw = 641, W - 641 - M
    c.rect(kx, 12, kw, 74, fill=CARD, edge=CYAN, lw=1.5, radius=4, alpha=0.92, name="Key contributions")
    c.text(kx + 8, 15, kw - 16, 12, "KEY CONTRIBUTIONS", size=19, bold=True, color=CYAN, valign="middle")
    tests = d["tests"]
    contrib = ["End-to-end, leakage-aware ML pipeline", "Attack-category classification + alerting",
               "Severity-scored, de-duplicated alerts", "SOC-style Streamlit dashboard",
               f"{tests} automated pytest tests" if tests else "Automated pytest test suite"]
    c.text(kx + 8, 29, kw - 16, 55, [{"text": t, "bullet": True} for t in contrib], size=17, color=TEXT,
           space_after=3.5)

    # ------------------------------------------------------ column 1
    x, w = col(0), CW
    ix, iy, iw, ih = card(c, x, 104, w, 82, 1, "Introduction")
    c.text(ix, iy, iw, ih, "A Network Intrusion Detection System (NIDS) watches network traffic for signs of "
           "attack - denial of service, port scans, brute-force logins, botnets. Signature rules miss new or "
           "modified attacks; machine learning learns the statistical shape of malicious flows and flags "
           "them for analysts.", size=18.5)

    ix, iy, iw, ih = card(c, x, 194, w, 88, 2, "Problem Statement")
    c.text(ix, iy, iw, ih, [{"text": t, "bullet": True} for t in [
        "Benign traffic vastly outnumbers attacks, so accuracy alone misleads",
        "Missed attacks (false negatives) are never investigated",
        "False alarms bury SOC analysts in alert fatigue",
        "Real flow data is noisy: inconsistent headers, Infinity/NaN, duplicates"]],
        size=17.5, space_after=4)

    ix, iy, iw, ih = card(c, x, 290, w, 110, 3, "Objectives")
    objectives = ["Identify suspicious network traffic", "Apply machine learning for intrusion detection",
                  "Classify normal and malicious activity", "Generate automated security alerts",
                  "Visualize detection results"]
    rh = ih / 5
    for i, t in enumerate(objectives):
        cy = iy + i * rh + rh / 2 - 1
        badge(c, ix + 6, cy, 5.6, str(i + 1), size=14)
        c.text(ix + 16, cy - rh / 2, iw - 16, rh, t, size=16.5, color=TEXT, valign="middle")

    ix, iy, iw, ih = card(c, x, 408, w, 170, 4, "Technologies Used")
    tw, th_ = (iw - 6) / 2, (ih - 3 * 5) / 4
    for k_, (ab, name, role) in enumerate(TECH):
        tx, ty = ix + (k_ % 2) * (tw + 6), iy + (k_ // 2) * (th_ + 5)
        c.rect(tx, ty, tw, th_, fill=TILE, edge=CARD_EDGE, lw=1, radius=3, name=f"Tech {name}")
        badge(c, tx + 13, ty + th_ / 2, 9, ab, fill="#0d2a4d", size=13 if len(ab) < 3 else 10.5)
        c.text(tx + 26, ty + 2, tw - 28, th_ - 4, [{"text": name, "bold": True, "size": 15.5, "color": WHITE},
                                                    {"text": role, "size": 12.5, "color": MUTED}],
               valign="middle", line_spacing=1.15, space_after=1)

    # ------------------------------------------------------ column 2
    x = col(1)
    ix, iy, iw, ih = card(c, x, 104, w, 162, 5, "Dataset")
    c.text(ix, iy, iw, 30, "CIC-IDS2017 (Canadian Institute for Cybersecurity, UNB) holds five days of benign "
           "and attack traffic from a realistic testbed, exported as ~80 CICFlowMeter features per flow. "
           "This system uses 25 header and timing features - never payload content.", size=14.5)
    c.text(ix, iy + 33, iw, 7, "Traffic categories used by the model", size=13.5, bold=True, color=CYAN,
           valign="middle")
    cats = m["classes"] if m else ["BENIGN", "DoS", "DDoS", "PortScan", "Brute Force", "Web Attack", "Bot"]
    cx_, cy_ = ix, iy + 42
    for cat in cats:
        cwid = text_width(cat, 12.5, True) + 7
        if cx_ + cwid > ix + iw:
            cx_, cy_ = ix, cy_ + 9.5
        c.rect(cx_, cy_, cwid, 7.6, fill="#0d2a4d" if cat != "BENIGN" else "#123a2a",
               edge=CYAN if cat != "BENIGN" else "#34d399", lw=1, radius=3.8)
        c.text(cx_, cy_, cwid, 7.6, cat, size=12.5, bold=True, color=WHITE, align="center", valign="middle",
               line_spacing=1.0)
        cx_ += cwid + 3
    dist_y = cy_ + 12
    if m:
        dist = m["class_distribution"]
        src = "synthetic demo data" if state == "synthetic" else m["data_source"]
        c.text(ix, dist_y, iw, 6, f"Class distribution after cleaning ({src}, {sum(dist.values()):,} flows)",
               size=12, color=MUTED, valign="middle")
        c.bar_chart(ix, dist_y + 6, iw, iy + ih - dist_y - 6, list(dist), list(dist.values()), BLUE, font=11.5,
                    name="Class distribution chart")
    else:
        c.rect(ix, dist_y, iw, iy + ih - dist_y, fill=TILE, edge=AMBER, lw=1, dash=True, radius=2)
        c.text(ix, dist_y, iw, iy + ih - dist_y, "PLACEHOLDER: class distribution appears after training",
               size=13, color=AMBER, align="center", valign="middle")

    ix, iy, iw, ih = card(c, x, 274, w, 172, 6, "Methodology")
    steps = [("Dataset Collection", "CIC-IDS2017: 8 daily CSVs, 2.8 M flows" if state == "real"
              else "CIC-IDS2017 CSVs or labelled synthetic demo data"),
             ("Data Preprocessing", "header fixes, Inf/NaN handling, duplicate removal"),
             ("Feature Engineering", "25 flow features, category mapping, imputation"),
             ("Machine Learning Training", "stratified 80/20 split, balanced classes, seed 42"),
             ("Model Evaluation", "precision, recall, F1, FPR, ROC-AUC, confusion matrix"),
             ("Intrusion Detection", "attack probability, category, severity score"),
             ("Security Dashboard", "alerts, triage status, charts, CSV export")]
    sh_ = ih / len(steps)
    for i, (t, s) in enumerate(steps):
        cy = iy + i * sh_ + sh_ / 2
        if i < len(steps) - 1:
            c.arrow(ix + 6, cy + 5.4, ix + 6, cy + sh_ - 5.6, CYAN, lw=1.8)
        badge(c, ix + 6, cy, 5.2, str(i + 1), size=13, fill=CYAN, color=BG, edge=CYAN)
        c.text(ix + 16, cy - sh_ / 2 + 0.5, iw - 16, sh_ - 1, [{"text": t, "bold": True, "size": 15, "color": WHITE},
                                                              {"text": s, "size": 12.5, "color": MUTED}],
               valign="middle", line_spacing=1.12, space_after=0.5)

    ix, iy, iw, ih = card(c, x, 454, w, 124, 7, "Machine Learning Algorithms")
    algos = [("RF", "Random Forest - primary model",
              "100 trees, balanced class weights; robust on noisy non-linear features; gives confidence "
              "scores and feature importance."),
             ("LR", "Logistic Regression - baseline",
              "Linear model on standardised features: the simple reference point the ensemble must beat."),
             ("DT", "Decision Tree - comparison",
              "Single interpretable tree (depth 20): shows what averaging many trees adds.")]
    ah = ih / 3
    for i, (ab, t, s) in enumerate(algos):
        ay = iy + i * ah
        badge(c, ix + 8, ay + ah / 2 - 1, 7.5, ab, size=13, fill="#0d2a4d")
        c.text(ix + 20, ay, iw - 20, ah - 2, [{"text": t, "bold": True, "size": 14.5, "color": WHITE},
                                              {"text": s, "size": 12.5, "color": TEXT}],
               valign="middle", line_spacing=1.15, space_after=1)

    # ------------------------------------------------------ column 3
    x = col(2)
    ix, iy, iw, ih = card(c, x, 104, w, 214, 8, "System Architecture")
    architecture(c, ix, iy + 2, iw, ih - 2)

    ix, iy, iw, ih = card(c, x, 326, w, 252, 9, "Results and Performance")
    text, fg, bgc = results_banner(d)
    c.rect(ix, iy, iw, 19, fill=bgc, edge=fg, lw=1.4, radius=2.5, name="Results data-source banner")
    c.text(ix + 3, iy + 1, iw - 6, 17, text, size=11.5, bold=True, color=fg, valign="middle", line_spacing=1.18)
    ty = iy + 23
    prim = m["models"][m["primary_model"]] if m else None
    tiles = [("Accuracy", "accuracy"), ("Precision", "precision"), ("Recall", "recall"), ("F1-score", "f1")]
    tw = (iw - 3 * 4) / 4
    for i, (lbl, key) in enumerate(tiles):
        tx = ix + i * (tw + 4)
        c.rect(tx, ty, tw, 27, fill=TILE, edge=CARD_EDGE if prim else AMBER, lw=1, radius=2.5, dash=not prim)
        val = f"{prim[key] * 100:.1f}%" if prim else "—"
        c.text(tx, ty + 1.5, tw, 15, val, size=26, bold=True, color=CYAN if prim else AMBER, align="center",
               valign="middle", line_spacing=1.0)
        c.text(tx, ty + 17, tw, 8, lbl, size=12.5, color=TEXT, align="center", valign="middle")
    if prim:
        auc = f"{prim['roc_auc']:.4f}" if prim["roc_auc"] is not None else "n/a"
        sub = (f"{m['primary_model']} · false positive rate {prim['false_positive_rate'] * 100:.2f}% · "
               f"ROC-AUC {auc} · positive class = ATTACK")
    else:
        sub = "Metrics will appear here after the model is trained."
    c.text(ix, ty + 29, iw, 7, sub, size=12, color=MUTED, align="center", valign="middle")

    chart_y = ty + 39
    if m:
        names = list(m["models"])
        colors = {"Random Forest": CYAN, "Logistic Regression": BLUE, "Decision Tree": SLATE}
        c.column_chart(ix, chart_y, iw, 66, ["Accuracy", "Precision", "Recall", "F1"],
                       [(n, [m["models"][n][k] for k in ("accuracy", "precision", "recall", "f1")],
                         colors.get(n, INDIGO)) for n in names], font=12.5, name="Model comparison chart")
        cm = prim["confusion_matrix_binary"]
    else:
        c.rect(ix, chart_y, iw, 66, fill=TILE, edge=AMBER, lw=1, dash=True, radius=2)
        c.text(ix, chart_y, iw, 66, "PLACEHOLDER: model comparison chart", size=14, color=AMBER,
               align="center", valign="middle")
        cm = [[0, 0], [0, 0]]
    by = chart_y + 70
    bh = iy + ih - by
    c.text(ix, by, iw / 2 - 3, 7, "Confusion matrix (test split)", size=13, bold=True, color=CYAN,
           valign="middle")
    confusion(c, ix, by + 8, iw / 2 - 4, bh - 8, cm, placeholder=not m)
    c.text(ix + iw / 2 + 3, by, iw / 2 - 3, 7, "Normal vs malicious (test split)", size=13, bold=True,
           color=CYAN, valign="middle")
    if m:
        benign, attack = sum(cm[0]), sum(cm[1])
        c.donut(ix + iw / 2 + 3, by + 8, iw / 2 - 3, bh - 8, ["Benign", "Malicious"], [benign, attack],
                [BLUE, RED], center=f"{benign + attack:,}\nflows", font=12.5, name="Traffic distribution chart")
    else:
        c.rect(ix + iw / 2 + 3, by + 8, iw / 2 - 3, bh - 8, fill=TILE, edge=AMBER, lw=1, dash=True, radius=2)
        c.text(ix + iw / 2 + 3, by + 8, iw / 2 - 3, bh - 8, "PLACEHOLDER", size=14, color=AMBER, align="center",
               valign="middle")

    # ------------------------------------------------------ column 4
    x = col(3)
    ix, iy, iw, ih = card(c, x, 104, w, 214, 10, "Dashboard Preview")
    shots = d["shots"]
    big = shots.get("05_model_performance") or next(iter(shots.values()), None)
    small = [shots.get("01_overview"), shots.get("04_security_alerts")]
    if big:
        bh_ = iw * 950 / 1600
        c.image(big, ix, iy, iw, bh_, edge=CARD_EDGE, name="Screenshot model performance")
        c.text(ix, iy + bh_ + 1, iw, 6, "Model performance view (live app screenshot)", size=11.5, color=MUTED,
               valign="middle")
        sw = (iw - 5) / 2
        sh2 = sw * 950 / 1600
        for i, (p, cap) in enumerate(zip(small, ["Overview", "Security alerts & triage"])):
            if p:
                c.image(p, ix + i * (sw + 5), iy + bh_ + 9, sw, sh2, edge=CARD_EDGE, name=f"Screenshot {cap}")
                c.text(ix + i * (sw + 5), iy + bh_ + 10 + sh2, sw, 6, cap, size=11.5, color=MUTED,
                       valign="middle")
    else:
        c.rect(ix, iy, iw, ih, fill=TILE, edge=AMBER, lw=1, dash=True, radius=2)
        c.text(ix, iy, iw, ih, "PLACEHOLDER: add dashboard screenshots to docs/screenshots/", size=14,
               color=AMBER, align="center", valign="middle")

    ix, iy, iw, ih = card(c, x, 326, w, 84, 11, "Conclusion")
    if m:
        bm = best_model(m)
        caveat = " (on synthetic demo data - to be confirmed on CIC-IDS2017)" if state == "synthetic" else ""
        res = (f"Among the models tested, {bm} gave the best F1-score and the lowest false-positive "
               f"rate{caveat}.")
        if state == "real":
            wc, wr, wn = weakest_class(m)
            res += f" Rare attacks remain the gap: {wc} recall was {wr:.2f} ({wn} test flows)."
    else:
        res = "Model results will be summarised here after training."
    c.text(ix, iy, iw, ih, "The IDS turns raw flow records into prioritised, de-duplicated alerts with "
           "confidence and severity scores, so analysts can triage the most suspicious traffic first. "
           + res + " It supports analysts; it does not replace them or block traffic.", size=15.5)

    ix, iy, iw, ih = card(c, x, 418, w, 74, 12, "Future Scope")
    fut = [("RT", "Real-time monitoring", "streaming CICFlowMeter features"),
           ("ML", "Improved models", "gradient boosting, deep learning"),
           ("TI", "Threat intelligence", "IP / domain reputation feeds"),
           ("AD", "Anomaly detection", "unsupervised, zero-day attacks")]
    fw, fh = (iw - 5) / 2, (ih - 4) / 2
    for i, (ab, t, s) in enumerate(fut):
        fx, fy = ix + (i % 2) * (fw + 5), iy + (i // 2) * (fh + 4)
        badge(c, fx + 7, fy + fh / 2, 6.5, ab, size=11.5, fill="#0d2a4d")
        c.text(fx + 16, fy, fw - 16, fh, [{"text": t, "bold": True, "size": 13.5, "color": WHITE},
                                          {"text": s, "size": 11.5, "color": MUTED}],
               valign="middle", line_spacing=1.12, space_after=0.5)

    ix, iy, iw, ih = card(c, x, 500, w, 78, 13, "References")
    c.text(ix, iy - 1, iw, ih + 3, REFERENCES, size=10.2, color=TEXT, line_spacing=1.16, space_after=2.2)

    # ------------------------------------------------------ footer
    trained = f"model trained {m['trained_at'][:10]} on {m['data_source']} data" if m else "model not yet trained"
    c.text(M, 581, W - 2 * M, 9, f"All figures are generated by docs/poster_source.py from models/metrics.json "
           f"({trained}) and real dashboard screenshots.  ·  Poster generated {date.today():%d %B %Y}.",
           size=12, color=MUTED, align="center", valign="middle")


def build_pptx_poster(d: dict, path: Path) -> None:
    prs = Presentation()
    prs.slide_width, prs.slide_height = Mm(W), Mm(H)
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    draw_poster(PptxCanvas(slide), d)
    prs.save(path)


def main() -> None:
    d = load_data()
    print(f"metrics state: {d['state']}  screenshots: {len(d['shots'])}  tests: {d['tests']}")
    mc = MplCanvas()
    draw_poster(mc, d)
    mc.save(DOCS / "IDS_Project_Poster.pdf", DOCS / "IDS_Project_Poster.png", dpi=200)
    build_pptx_poster(d, DOCS / "IDS_Project_Poster.pptx")
    for name in ("IDS_Project_Poster.pdf", "IDS_Project_Poster.png", "IDS_Project_Poster.pptx"):
        print(f"wrote docs/{name}")


if __name__ == "__main__":
    main()
