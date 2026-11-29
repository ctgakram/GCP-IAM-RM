"""Formatting layer for the project report (BUP CSE thesis/project guidelines, Feb 2026).

The content (build_report.py) is a list of blocks. This module numbers them (chapters,
sections, tables, figures, equations, IEEE references in order of first citation) and renders
them with python-docx:

- A4, margins top/bottom/right 25 mm, left 35 mm; Times New Roman 12 pt, justified,
  double-spaced (captions, tables, lists of tables/figures, code: single-spaced)
- chapter titles centred, bold 14 pt, upper case; 2nd level flush left bold 12 pt, Each Word
  Capitalised; 3rd level flush left bold 12 pt, sentence case
- preliminary pages: lower-case Roman numbers centred at the bottom, title page unnumbered
  (implied "i"); main text: Arabic numbers top right, none on a chapter's first page
- table captions centred above, figure captions centred below, bold, numbered per chapter;
  equations numbered per chapter, right-aligned "(5.1)"
- placeholders written as <<...>> are highlighted yellow for the authors to complete
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_COLOR_INDEX, WD_LINE_SPACING, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Mm, Pt, RGBColor

FONT = "Times New Roman"
TEXT_WIDTH_CM = 15.0  # 210 mm - 35 mm - 25 mm


# ------------------------------------------------------------------ blocks
@dataclass
class Block:
    kind: str
    args: tuple = ()
    opts: dict = field(default_factory=dict)


def B(kind: str, *args, **opts) -> Block:
    return Block(kind, args, opts)


# ------------------------------------------------------------------ low-level xml
def _set_font(run, size=None, bold=None, italic=None, name=FONT):
    run.font.name = name
    rpr = run._element.get_or_add_rPr()
    fonts = rpr.find(qn("w:rFonts"))
    if fonts is None:
        fonts = OxmlElement("w:rFonts")
        rpr.insert(0, fonts)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        fonts.set(qn(a), name)
    if size:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic


def _field(paragraph, instr: str, placeholder: str = ""):
    """Insert a complex field (PAGE, TOC ...) into a paragraph."""
    def el(tag, **attrs):
        e = OxmlElement(tag)
        for k, v in attrs.items():
            e.set(qn(k), v)
        return e

    r1 = paragraph.add_run()
    r1._r.append(el("w:fldChar", **{"w:fldCharType": "begin", "w:dirty": "true"}))
    r2 = paragraph.add_run()
    t = el("w:instrText", **{"xml:space": "preserve"})
    t.text = f" {instr} "
    r2._r.append(t)
    r3 = paragraph.add_run()
    r3._r.append(el("w:fldChar", **{"w:fldCharType": "separate"}))
    r4 = paragraph.add_run(placeholder)
    r5 = paragraph.add_run()
    r5._r.append(el("w:fldChar", **{"w:fldCharType": "end"}))
    for r in (r1, r2, r3, r4, r5):
        _set_font(r, 12)
    return r4


def _page_numbering(section, fmt: str | None, start: int | None):
    sectpr = section._sectPr
    pg = sectpr.find(qn("w:pgNumType"))
    if pg is None:
        pg = OxmlElement("w:pgNumType")
        sectpr.append(pg)
    if fmt:
        pg.set(qn("w:fmt"), fmt)
    if start is not None:
        pg.set(qn("w:start"), str(start))
    elif pg.get(qn("w:start")) is not None:  # add_section copies the previous sectPr
        del pg.attrib[qn("w:start")]


def _shade(cell, hex_fill: str):
    tcpr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcpr.append(shd)


def _repeat_header(row):
    trpr = row._tr.get_or_add_trPr()
    h = OxmlElement("w:tblHeader")
    h.set(qn("w:val"), "true")
    trpr.append(h)


# ------------------------------------------------------------------ inline markup
INLINE = re.compile(r"(\*\*.+?\*\*|\*[^*\s][^*]*?\*|`[^`]+`|<<.+?>>)")


def add_inline(paragraph, text: str, size=12, bold=False, italic=False):
    for part in INLINE.split(text):
        if not part:
            continue
        b, i, mono, hl = bold, italic, False, False
        if part.startswith("**") and part.endswith("**"):
            part, b = part[2:-2], True
        elif part.startswith("`") and part.endswith("`"):
            part, mono = part[1:-1], True
        elif part.startswith("<<") and part.endswith(">>"):
            part, hl = f"[{part[2:-2]}]", True
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            part, i = part[1:-1], True
        run = paragraph.add_run(part)
        _set_font(run, size - 1.5 if mono else size, b, i, "Courier New" if mono else FONT)
        if hl:
            run.font.highlight_color = WD_COLOR_INDEX.YELLOW


# ------------------------------------------------------------------ renderer
class Report:
    def __init__(self, references: dict[str, str]):
        self.refs_text = references
        self.doc = Document()
        self._styles()
        s = self.doc.sections[0]
        s.page_width, s.page_height = Mm(210), Mm(297)
        self._margins(s)
        settings = self.doc.settings.element
        upd = OxmlElement("w:updateFields")
        upd.set(qn("w:val"), "true")
        settings.append(upd)
        self.first_section_used = False

    # --- styles
    def _styles(self):
        st = self.doc.styles
        normal = st["Normal"]
        normal.font.name, normal.font.size = FONT, Pt(12)
        normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        pf = normal.paragraph_format
        pf.line_spacing_rule = WD_LINE_SPACING.DOUBLE
        pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        pf.space_before, pf.space_after = Pt(0), Pt(6)

        def heading(name, size, align, before, after):
            h = st[name]
            h.font.name, h.font.size, h.font.bold = FONT, Pt(size), True
            h.font.italic = False
            h.font.color.rgb = RGBColor(0, 0, 0)
            rpr = h.element.get_or_add_rPr()
            fonts = rpr.find(qn("w:rFonts"))
            if fonts is None:
                fonts = OxmlElement("w:rFonts")
                rpr.insert(0, fonts)
            for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
                fonts.set(qn(a), FONT)
            for a in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
                if fonts.get(qn(a)) is not None:
                    del fonts.attrib[qn(a)]
            p = h.paragraph_format
            p.alignment = align
            p.space_before, p.space_after = Pt(before), Pt(after)
            p.line_spacing_rule = WD_LINE_SPACING.SINGLE
            p.keep_with_next = True

        heading("Heading 1", 14, WD_ALIGN_PARAGRAPH.CENTER, 0, 24)
        heading("Heading 2", 12, WD_ALIGN_PARAGRAPH.LEFT, 12, 6)
        heading("Heading 3", 12, WD_ALIGN_PARAGRAPH.LEFT, 6, 6)

        from docx.enum.style import WD_STYLE_TYPE

        for name, keep in (("Table Caption", True), ("Figure Caption", False)):
            c = st.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
            c.base_style = normal
            c.font.bold = True
            c.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
            c.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
            c.paragraph_format.space_before = Pt(6)
            c.paragraph_format.space_after = Pt(12)
            c.paragraph_format.keep_with_next = keep
        cell = st.add_style("Table Text", WD_STYLE_TYPE.PARAGRAPH)
        cell.base_style = normal
        cell.font.size = Pt(10.5)
        cell.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        cell.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
        cell.paragraph_format.space_after = Pt(0)
        code = st.add_style("Code Block", WD_STYLE_TYPE.PARAGRAPH)
        code.base_style = normal
        code.font.name, code.font.size = "Courier New", Pt(9)
        code.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        code.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
        code.paragraph_format.space_after = Pt(0)
        for lst in ("List Bullet", "List Number"):
            s = st[lst]
            s.font.name, s.font.size = FONT, Pt(12)
            s.paragraph_format.line_spacing_rule = WD_LINE_SPACING.DOUBLE
            s.paragraph_format.space_after = Pt(0)
            s.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        toc_tab = Cm(TEXT_WIDTH_CM)
        for i in (1, 2, 3):
            try:
                t = st[f"TOC {i}"]
            except KeyError:
                t = st.add_style(f"TOC {i}", WD_STYLE_TYPE.PARAGRAPH)
            t.base_style = normal
            t.paragraph_format.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
            t.paragraph_format.left_indent = Cm(0.6 * (i - 1))
            t.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            t.paragraph_format.tab_stops.add_tab_stop(toc_tab, WD_TAB_ALIGNMENT.RIGHT, 1)
        tof = st.add_style("Table of Figures", WD_STYLE_TYPE.PARAGRAPH)
        tof.base_style = normal
        tof.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
        tof.paragraph_format.space_after = Pt(12)  # single-spaced, double between entries
        tof.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        tof.paragraph_format.tab_stops.add_tab_stop(toc_tab, WD_TAB_ALIGNMENT.RIGHT, 1)

    def _margins(self, s):
        s.top_margin = s.bottom_margin = s.right_margin = Mm(25)
        s.left_margin = Mm(35)
        s.header_distance = s.footer_distance = Mm(12.5)

    # --- sections
    def new_section(self, kind: str, start: int | None = None):
        """kind: cover | prelim | main."""
        if not self.first_section_used:
            s = self.doc.sections[0]
            self.first_section_used = True
        else:
            s = self.doc.add_section(WD_SECTION.NEW_PAGE)
            self._margins(s)
        s.different_first_page_header_footer = kind in ("prelim", "main")
        for hf in (s.header, s.footer, s.first_page_header, s.first_page_footer):
            hf.is_linked_to_previous = False
            for p in hf.paragraphs:
                p.text = ""
        if kind == "prelim":
            _page_numbering(s, "lowerRoman", start)
            p = s.footer.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            _field(p, "PAGE", "i")
        elif kind == "main":
            _page_numbering(s, "decimal", start)
            p = s.header.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            _field(p, "PAGE", "1")
        return s

    # --- simple writers
    def para(self, text="", align=None, size=12, bold=False, italic=False, style=None,
             space_after=None, spacing=None, keep_next=False):
        p = self.doc.add_paragraph(style=style)
        if align is not None:
            p.alignment = align
        if space_after is not None:
            p.paragraph_format.space_after = Pt(space_after)
        if spacing is not None:
            p.paragraph_format.line_spacing_rule = spacing
        if keep_next:
            p.paragraph_format.keep_with_next = True
        add_inline(p, text, size, bold, italic)
        return p

    def page_break(self):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.add_run().add_break(WD_BREAK.PAGE)

    def heading(self, text, level):
        p = self.doc.add_heading(level=level)
        add_inline(p, text, 14 if level == 1 else 12, bold=True)
        return p

    def toc(self, instr: str, placeholder: str):
        p = self.doc.add_paragraph()
        p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
        r = _field(p, instr, placeholder)
        r.font.highlight_color = WD_COLOR_INDEX.YELLOW

    # --- numbering pre-pass
    def number(self, blocks: list[Block]):
        self.labels: dict[str, str] = {}
        self.ref_order: list[str] = []
        ch = sec = sub = tbl = fig = eq = 0
        appendix = None
        for b in blocks:
            if b.kind == "chapter":
                ch += 1
                sec = sub = tbl = fig = eq = 0
                b.opts["num"] = str(ch)
                appendix = None
            elif b.kind == "appendix":
                appendix = b.args[0]
                sec = sub = tbl = fig = eq = 0
                b.opts["num"] = appendix
            elif b.kind == "h2":
                sec += 1
                sub = 0
                b.opts["num"] = f"{appendix or ch}.{sec}"
            elif b.kind == "h3":
                sub += 1
                b.opts["num"] = f"{appendix or ch}.{sec}.{sub}"
            elif b.kind == "table":
                tbl += 1
                b.opts["num"] = f"{appendix or ch}.{tbl}"
                self.labels[f"tbl:{b.args[0]}"] = b.opts["num"]
            elif b.kind == "figure":
                fig += 1
                b.opts["num"] = f"{appendix or ch}.{fig}"
                self.labels[f"fig:{b.args[0]}"] = b.opts["num"]
            elif b.kind == "eq":
                eq += 1
                b.opts["num"] = f"{appendix or ch}.{eq}"
                self.labels[f"eq:{b.args[0]}"] = b.opts["num"]
        # citation order = order of first appearance in reading order
        for b in blocks:
            for text in _texts(b):
                for group in re.findall(r"\[(@[^\]]+)\]", text):
                    for key in re.findall(r"@([\w\-]+)", group):
                        if key not in self.refs_text:
                            raise KeyError(f"unknown reference {key}")
                        if key not in self.ref_order:
                            self.ref_order.append(key)

    def resolve(self, text: str) -> str:
        def lab(m):
            key = m.group(1)
            if key not in self.labels:
                raise KeyError(f"unknown label {key}")
            prefix = {"tbl": "Table ", "fig": "Fig. ", "eq": "Eq. "}[key.split(":")[0]]
            return prefix + self.labels[key]

        text = re.sub(r"\{((?:tbl|fig|eq):[\w\-]+)\}", lab, text)

        def cite(m):
            keys = re.findall(r"@([\w\-]+)", m.group(1))
            nums = sorted(self.ref_order.index(k) + 1 for k in keys)
            return ", ".join(f"[{n}]" for n in nums)

        text = re.sub(r'"([^"`]+)"', "“\\1”", text)  # typographic quotes
        return re.sub(r"\[(@[^\]]+)\]", cite, text)

    # --- block renderer
    def render(self, blocks: list[Block]):
        self.number(blocks)
        for b in blocks:
            getattr(self, f"_r_{b.kind}")(b)

    def _r_section(self, b):
        self.new_section(*b.args)

    def _r_raw(self, b):  # callable for special pages
        b.args[0](self)

    def _r_pagebreak(self, b):
        self.page_break()

    def _r_chapter(self, b):
        self.heading(f"{b.opts['num']}. {b.args[0].upper()}", 1)

    def _r_appendix(self, b):
        self.heading(f"APPENDIX {b.args[0]}: {b.args[1].upper()}", 1)

    def _r_unnumbered(self, b):  # ABSTRACT, REFERENCES ...
        self.heading(b.args[0].upper(), 1)

    def _r_h2(self, b):
        self.heading(f"{b.opts['num']} {b.args[0]}", 2)

    def _r_h3(self, b):
        self.heading(f"{b.opts['num']} {b.args[0]}", 3)

    def _r_p(self, b):
        self.para(self.resolve(b.args[0]), **b.opts)

    def _r_bullets(self, b):
        for item in b.args[0]:
            p = self.doc.add_paragraph(style="List Bullet")
            add_inline(p, self.resolve(item))

    def _r_numbered(self, b):
        for i, item in enumerate(b.args[0], 1):
            p = self.doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.9)
            p.paragraph_format.first_line_indent = Cm(-0.9)
            p.paragraph_format.space_after = Pt(0)
            add_inline(p, f"{i}.\t" + self.resolve(item))
            p.paragraph_format.tab_stops.add_tab_stop(Cm(0.9))

    def _r_code(self, b):
        for line in b.args[0].rstrip("\n").split("\n"):
            p = self.doc.add_paragraph(style="Code Block")
            r = p.add_run(line if line else " ")
            _set_font(r, 9, name="Courier New")

    def _r_eq(self, b):
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        ts = p.paragraph_format.tab_stops
        ts.add_tab_stop(Cm(TEXT_WIDTH_CM / 2), WD_TAB_ALIGNMENT.CENTER)
        ts.add_tab_stop(Cm(TEXT_WIDTH_CM), WD_TAB_ALIGNMENT.RIGHT)
        add_inline(p, "\t" + b.args[1] + f"\t({b.opts['num']})")

    def _r_table(self, b):
        label, caption, header, rows = b.args
        cap = self.doc.add_paragraph(style="Table Caption")
        add_inline(cap, f"Table {b.opts['num']}: " + self.resolve(caption), bold=True)
        t = self.doc.add_table(rows=1, cols=len(header))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        widths = b.opts.get("widths")
        for i, h in enumerate(header):
            c = t.rows[0].cells[i]
            c.paragraphs[0].style = "Table Text"
            add_inline(c.paragraphs[0], h, 10.5, bold=True)
            _shade(c, "D9E2F3")
        _repeat_header(t.rows[0])
        for row in rows:
            cells = t.add_row().cells
            for i, v in enumerate(row):
                cells[i].paragraphs[0].style = "Table Text"
                add_inline(cells[i].paragraphs[0], self.resolve(str(v)), 10.5)
        if widths:
            for row in t.rows:
                for i, w in enumerate(widths):
                    row.cells[i].width = Cm(w)
        for row in t.rows:  # rows never split; short tables stay on one page
            trpr = row._tr.get_or_add_trPr()
            cs = OxmlElement("w:cantSplit")
            cs.set(qn("w:val"), "true")
            trpr.append(cs)
        if len(t.rows) <= 15:
            for row in t.rows[:-1]:
                for c in row.cells:
                    for p in c.paragraphs:
                        p.paragraph_format.keep_with_next = True
        spacer = self.doc.add_paragraph()
        spacer.paragraph_format.space_after = Pt(0)
        spacer.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE

    def _r_figure(self, b):
        label, caption, path = b.args
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.SINGLE
        p.add_run().add_picture(str(path), width=Cm(b.opts.get("width", TEXT_WIDTH_CM)))
        cap = self.doc.add_paragraph(style="Figure Caption")
        add_inline(cap, f"Fig. {b.opts['num']}: " + self.resolve(caption), bold=True)

    def _r_references(self, b):
        for i, key in enumerate(self.ref_order, 1):
            p = self.doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pf = p.paragraph_format
            pf.line_spacing_rule = WD_LINE_SPACING.SINGLE
            pf.space_after = Pt(12)  # blank line between references
            pf.left_indent = Cm(1.0)
            pf.first_line_indent = Cm(-1.0)
            pf.tab_stops.add_tab_stop(Cm(1.0))
            add_inline(p, f"[{i}]\t" + self.refs_text[key])

    def save(self, path):
        self.doc.save(path)


def _texts(b: Block):
    if b.kind in ("p",):
        yield b.args[0]
    elif b.kind in ("bullets", "numbered"):
        yield from b.args[0]
    elif b.kind == "table":
        yield b.args[1]
        for row in b.args[3]:
            for v in row:
                yield str(v)
    elif b.kind == "figure":
        yield b.args[1]
