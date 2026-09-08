"""Single-scan PDF report generator.

Renders a flat, per-scan PDF (cover page + executive summary + provider
details + findings table) using the same low-level ReportLab building
blocks as the compliance-framework PDF pipeline (``base.py``/
``components.py``), but without subclassing ``BaseComplianceReportGenerator``
— that class is tightly coupled to ``ComplianceData``/``FrameworkConfig``,
which doesn't fit a flat scan report.

The color palette here intentionally mirrors
``prowler/lib/outputs/html/html.py``'s light-mode CSS variables (pill/row
classes) rather than the generic ``COLOR_HIGH_RISK``/``COLOR_SAFE`` palette
used by the compliance PDFs, so a scan's PDF and HTML exports look like the
same product.
"""

import os
import re

import prowler.config.config as prowler_config
from api.db_router import READ_REPLICA_ALIAS
from api.db_utils import rls_transaction
from api.models import Finding, StatusChoices
from celery.utils.log import get_task_logger
from django.db.models import Case, IntegerField, Value, When
from prowler.lib.outputs.finding import Finding as FindingOutput
from prowler.lib.outputs.utils import unroll_dict
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import landscape, letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    Image,
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .base import create_pdf_styles
from .components import create_section_header, escape_html, truncate_text
from .config import FINDINGS_TABLE_CHUNK_SIZE, LONG_TABLE_THRESHOLD, PADDING_MEDIUM

logger = get_task_logger(__name__)

# =============================================================================
# Limits
# =============================================================================

# Maximum findings rendered in the scan PDF. Mirrors the
# ``MAX_FINDINGS_PER_CHECK`` pattern in ``config.py``: ReportLab's
# ``doc.build()`` resolves layout for the whole document tree at once, so an
# unbounded findings table can OOM/hang the Celery worker on large scans.
# Findings are ordered FAIL/MANUAL first (see ``findings_qs`` below) so the
# cap always keeps the most actionable rows.
MAX_SCAN_PDF_FINDINGS = int(os.environ.get("DJANGO_SCAN_PDF_MAX_FINDINGS", "2000"))

# =============================================================================
# Palette — mirrors prowler/lib/outputs/html/html.py's DARK-mode CSS
# variables exactly (the `@media (prefers-color-scheme: dark)` block in
# HTML.write_header). A PDF can't switch themes at view time the way the
# HTML report's CSS does, so this picks dark as the single fixed palette to
# match the product's primary look. Kept local (not reused from config.py's
# COLOR_HIGH_RISK/COLOR_SAFE/etc.) because those constants back a different,
# generic compliance-report palette.
# =============================================================================
COLOR_PAGE_BG = colors.HexColor("#0D1220")  # --page
COLOR_CARD_BG = colors.HexColor("#131826")  # --paper
COLOR_INK = colors.HexColor("#E9ECF4")  # --ink
COLOR_INK_SOFT = colors.HexColor("#AEB6C9")  # --ink-soft
COLOR_LINE = colors.HexColor("#232A3D")  # --line
COLOR_LINE_SOFT = colors.HexColor("#1B2233")  # --line-soft

COLOR_SCAN_ACCENT = colors.HexColor("#7C9CD6")  # --accent
COLOR_SCAN_ACCENT_SOFT = colors.HexColor("#1B2740")  # --accent-soft
COLOR_SCAN_PASS = colors.HexColor("#8FBBA0")  # --pass
COLOR_SCAN_PASS_SOFT = colors.HexColor("#16261E")  # --pass-soft
COLOR_SCAN_FAIL = colors.HexColor("#E08B7D")  # --fail
COLOR_SCAN_FAIL_SOFT = colors.HexColor("#2C1A19")  # --fail-soft
COLOR_SCAN_MANUAL = colors.HexColor("#D0AF71")  # --manual
COLOR_SCAN_MANUAL_SOFT = colors.HexColor("#2B2415")  # --manual-soft

# Logo resolved the same way prowler/config/config.py resolves it
# (relative to that module's own __file__), never assuming CWD.
_LOGO_PATH = os.path.join(
    os.path.dirname(prowler_config.__file__), "assets", "prooflane-logo.png"
)

# =============================================================================
# Page geometry. The findings table has 11 columns including several
# free-identifier fields (Check ID, Resource ID) that need real width to
# avoid pathological wrapping, so the whole document renders landscape with
# tight margins rather than the compliance PDFs' portrait layout.
# =============================================================================
_PAGE_SIZE = landscape(letter)
_MARGIN = 0.5 * inch
_CONTENT_WIDTH = _PAGE_SIZE[0] - 2 * _MARGIN

# =============================================================================
# Findings table column layout (headers, relative widths, alignment).
# Weights sum to 1.0 and are scaled to `_CONTENT_WIDTH` at render time
# (see `_build_findings_chunk_table`), so the table always fills the page's
# actual usable width instead of relying on brittle hardcoded inches.
# =============================================================================
_FINDINGS_COLUMNS = [
    ("Status", 0.060, TA_CENTER),
    ("Severity", 0.065, TA_CENTER),
    ("Service", 0.065, TA_CENTER),
    ("Region", 0.055, TA_CENTER),
    ("Check ID", 0.130, TA_LEFT),
    ("Check Title", 0.105, TA_LEFT),
    ("Resource ID", 0.090, TA_LEFT),
    ("Status Extended", 0.100, TA_LEFT),
    ("Risk", 0.125, TA_LEFT),
    ("Recommendation", 0.125, TA_LEFT),
    ("Compliance", 0.080, TA_LEFT),
]

# Characters after which a long, space-free identifier (check IDs, ARNs) is
# allowed to wrap. ReportLab's Paragraph only wraps at whitespace/hyphens by
# default, so an underscore-joined check ID with no spaces gets force-broken
# mid-character to fit a narrow column (exactly like a browser would do
# without HTML's `<wbr/>` — see `_soft_break`, which is this table's
# equivalent of the `<wbr />` insertion in prowler/lib/outputs/html/html.py's
# `HTML.transform`).
_SOFT_BREAK_CHARS = ("_", ".", "/", ":", "-")

# Per-field truncation lengths, applied via `truncate_text`. These are all
# generous ceilings (safety nets against pathological/custom-check input),
# not tight display limits — real Prowler check metadata was sampled to set
# them: Risk/Recommendation text on built-in AWS checks commonly runs
# 300-360 characters (e.g. s3_bucket_public_access, s3_bucket_kms_encryption),
# so a 130-char cap was silently cutting off most of the actual guidance.
# Check ID/Resource ID additionally get `_soft_break` since they're
# space-free identifiers; Risk/Recommendation/Status Extended/Compliance are
# real prose and already wrap fine at word boundaries.
_CHECK_ID_MAX_LEN = 100
_CHECK_TITLE_MAX_LEN = 90
_RESOURCE_ID_MAX_LEN = 120
_STATUS_EXTENDED_MAX_LEN = 200
_RISK_MAX_LEN = 400
_RECOMMENDATION_MAX_LEN = 400
_COMPLIANCE_MAX_LEN = 150


def _soft_break(text: str) -> str:
    """Insert a zero-width space after each identifier separator in `text`.

    Gives ReportLab's word-wrap algorithm sane places to break a long,
    space-free identifier (check IDs, ARNs) instead of force-breaking it at
    an arbitrary character position to fit the column width.
    """
    if not text:
        return text
    for ch in _SOFT_BREAK_CHARS:
        text = text.replace(ch, ch + "​")
    return text


# Matches Markdown-style **bold** spans. Check metadata (Risk, Recommendation)
# is authored with a handful of Markdown emphasis markers — the HTML report
# runs the full `markdown` library over it (`HTML.process_markdown` in
# prowler/lib/outputs/html/html.py). Doing that here would emit tags
# ReportLab's `Paragraph` doesn't understand (`<ul>`, `<li>`, `<em>`, ...),
# so this only handles the one marker actually seen in practice: `**bold**`.
_MARKDOWN_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")


def _render_markdown_bold(text: str) -> str:
    """Convert ``**bold**`` spans to ReportLab's ``<b>...</b>`` markup.

    Must run on already-``escape_html``-ed text: escaping only touches
    ``& < >``, so the literal ``**`` markers survive it untouched, and the
    ``<b>``/``</b>`` this inserts afterward are real markup for Paragraph's
    mini-HTML parser to render, not further-escaped user content.
    """
    if not text:
        return text
    return _MARKDOWN_BOLD_RE.sub(r"<b>\1</b>", text)


def _status_style(status: str, muted: bool) -> tuple[colors.Color, colors.Color, str]:
    """Resolve (bg_color, text_color, display_label) for a finding's status cell.

    Mirrors ``HTML.transform``'s ``row_class``/``pill_class`` logic in
    ``prowler/lib/outputs/html/html.py`` (~lines 94-108): muted findings are
    labelled "MUTED (<STATUS>)" and colored as muted, but MANUAL/FAIL
    unconditionally override the color afterwards — only a muted PASS finding
    keeps the muted (mapped here to "manual") color.

    Colors follow the HTML report's actual `.pill-*` CSS (`background-color:
    var(--X-soft); color: var(--X);`) — a soft-tinted background with the
    bright/saturated color as the text, not the other way around.
    """
    status_upper = (status or "").upper()
    display = status_upper
    if muted:
        display = f"MUTED ({status_upper})"

    if status_upper == "MANUAL":
        return COLOR_SCAN_MANUAL_SOFT, COLOR_SCAN_MANUAL, display
    if status_upper == "FAIL":
        return COLOR_SCAN_FAIL_SOFT, COLOR_SCAN_FAIL, display
    if muted:
        return COLOR_SCAN_MANUAL_SOFT, COLOR_SCAN_MANUAL, display
    return COLOR_SCAN_PASS_SOFT, COLOR_SCAN_PASS, display


def _finding_to_row(f: FindingOutput) -> dict:
    """Project a FindingOutput onto the flat dict the findings table expects.

    Defensive like ``BaseComplianceReportGenerator._finding_to_row``: missing
    metadata never raises, it just renders as an empty cell, so one malformed
    finding never breaks the whole report.
    """
    metadata = getattr(f, "metadata", None)
    status_raw = getattr(f, "status", "")
    status_value = getattr(status_raw, "value", status_raw)
    muted = bool(getattr(f, "muted", False))

    severity = ""
    service = ""
    check_id = ""
    check_title = ""
    risk = ""
    recommendation = ""
    if metadata:
        severity_obj = getattr(metadata, "Severity", "")
        severity = getattr(severity_obj, "value", severity_obj) or ""
        service = getattr(metadata, "ServiceName", "") or ""
        check_id = getattr(metadata, "CheckID", "") or ""
        check_title = getattr(metadata, "CheckTitle", "") or ""
        risk = getattr(metadata, "Risk", "") or ""
        remediation = getattr(metadata, "Remediation", None)
        recommendation_obj = getattr(remediation, "Recommendation", None)
        recommendation = getattr(recommendation_obj, "Text", "") or ""

    compliance = getattr(f, "compliance", None) or {}
    try:
        compliance_text = unroll_dict(compliance, separator=": ")
    except Exception:
        compliance_text = ""

    bg_color, text_color, display_status = _status_style(str(status_value), muted)

    return {
        "status_display": display_status,
        "status_bg": bg_color,
        "status_text": text_color,
        "severity": str(severity).capitalize(),
        "service": str(service),
        "region": str(getattr(f, "region", "") or "global"),
        "check_id": _soft_break(truncate_text(check_id, _CHECK_ID_MAX_LEN)),
        "check_title": truncate_text(check_title, _CHECK_TITLE_MAX_LEN),
        "resource_id": _soft_break(
            truncate_text(getattr(f, "resource_uid", "") or "", _RESOURCE_ID_MAX_LEN)
        ),
        "status_extended": truncate_text(
            getattr(f, "status_extended", "") or "", _STATUS_EXTENDED_MAX_LEN
        ),
        "risk": truncate_text(risk, _RISK_MAX_LEN),
        "recommendation": truncate_text(recommendation, _RECOMMENDATION_MAX_LEN),
        "compliance": truncate_text(compliance_text, _COMPLIANCE_MAX_LEN),
    }


def _build_findings_chunk_table(rows: list[dict], cell_style: ParagraphStyle) -> Table:
    """Build one findings sub-table (<= FINDINGS_TABLE_CHUNK_SIZE rows).

    Chunking mirrors ``BaseComplianceReportGenerator._create_findings_tables``:
    ReportLab resolves layout per Flowable, so a single huge table forces all
    column widths/row heights/page-breaks to be computed at once and can
    OOM the worker. Splitting into bounded chunks (rendered contiguously,
    headers repeated via LongTable) keeps memory bounded with the same
    visual result.
    """
    header_style = ParagraphStyle(
        "ScanHeaderCell",
        parent=cell_style,
        alignment=TA_CENTER,
        textColor=colors.white,
        fontName="FiraCode",
        fontSize=7.5,
        leading=9,
    )
    # Headers are Paragraphs (not plain strings) so they word-wrap onto a
    # second line within their own column width instead of overflowing into
    # the neighboring header — plain-string table cells in ReportLab don't
    # wrap, they just draw past the column boundary when the text is wider
    # than the column.
    header_row = [
        Paragraph(escape_html(header), header_style)
        for header, _, _ in _FINDINGS_COLUMNS
    ]
    table_data = [header_row]
    # One bright status color per data row (index 0 is the header), used
    # below to draw a left-edge accent bar on the row — mirrors the HTML
    # report's `tr.row-fail td:first-child { border-left: 3px solid
    # var(--fail); }` (and row-pass/row-manual/row-muted) in
    # prowler/lib/outputs/html/html.py.
    row_accent_colors = []

    for row in rows:
        status_style = ParagraphStyle(
            "ScanStatusCell",
            parent=cell_style,
            alignment=TA_CENTER,
            textColor=row["status_text"],
            backColor=row["status_bg"],
            fontName="FiraCode",
        )
        row_accent_colors.append(row["status_text"])
        table_data.append(
            [
                Paragraph(escape_html(row["status_display"]), status_style),
                Paragraph(escape_html(row["severity"]), cell_style),
                Paragraph(escape_html(row["service"]), cell_style),
                Paragraph(escape_html(row["region"]), cell_style),
                Paragraph(escape_html(row["check_id"]), cell_style),
                Paragraph(escape_html(row["check_title"]), cell_style),
                Paragraph(escape_html(row["resource_id"]), cell_style),
                Paragraph(escape_html(row["status_extended"]), cell_style),
                Paragraph(_render_markdown_bold(escape_html(row["risk"])), cell_style),
                Paragraph(
                    _render_markdown_bold(escape_html(row["recommendation"])),
                    cell_style,
                ),
                Paragraph(escape_html(row["compliance"]), cell_style),
            ]
        )

    col_widths = [weight * _CONTENT_WIDTH for _, weight, _ in _FINDINGS_COLUMNS]
    use_long_table = len(rows) > LONG_TABLE_THRESHOLD
    table_cls = LongTable if use_long_table else Table
    table = table_cls(
        table_data,
        colWidths=col_widths,
        repeatRows=1 if use_long_table else 0,
    )

    styles = [
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_SCAN_ACCENT),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "FiraCode"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("BACKGROUND", (0, 1), (-1, -1), COLOR_CARD_BG),
        ("TEXTCOLOR", (0, 1), (-1, -1), COLOR_INK),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, COLOR_LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), PADDING_MEDIUM),
        ("RIGHTPADDING", (0, 0), (-1, -1), PADDING_MEDIUM),
        ("TOPPADDING", (0, 0), (-1, -1), PADDING_MEDIUM),
        ("BOTTOMPADDING", (0, 0), (-1, -1), PADDING_MEDIUM),
    ]
    for idx, (_, _, align) in enumerate(_FINDINGS_COLUMNS):
        styles.append(
            ("ALIGN", (idx, 1), (idx, -1), "CENTER" if align == TA_CENTER else "LEFT")
        )
    for row_idx, accent in enumerate(row_accent_colors, start=1):
        styles.append(("LINEBEFORE", (0, row_idx), (0, row_idx), 2.5, accent))
    table.setStyle(TableStyle(styles))
    return table


def _build_findings_tables(rows: list[dict], cell_style: ParagraphStyle) -> list:
    """Chunk ``rows`` into a list of findings tables/spacers, bounded memory."""
    if not rows:
        return []

    flowables = []
    total = len(rows)
    for start in range(0, total, FINDINGS_TABLE_CHUNK_SIZE):
        chunk = rows[start : start + FINDINGS_TABLE_CHUNK_SIZE]
        flowables.append(_build_findings_chunk_table(chunk, cell_style))
        if start + FINDINGS_TABLE_CHUNK_SIZE < total:
            flowables.append(Spacer(1, 0.05 * inch))
    return flowables


def _create_document(output_path: str) -> SimpleDocTemplate:
    """Create the PDF document template.

    Validates ``output_path`` is a filesystem path with an existing parent
    directory, like ``BaseComplianceReportGenerator._create_document``.
    Unlike the compliance PDFs (portrait US Letter), this uses landscape US
    Letter with tight margins — the 11-column findings table (including two
    free-identifier fields, Check ID and Resource ID) needs real horizontal
    room; see ``_PAGE_SIZE``/``_MARGIN``/``_CONTENT_WIDTH``.
    """
    if not isinstance(output_path, str):
        raise TypeError(
            "output_path must be a filesystem path string; "
            f"got {type(output_path).__name__}"
        )
    parent_dir = os.path.dirname(output_path)
    if parent_dir and not os.path.isdir(parent_dir):
        raise FileNotFoundError(f"Output directory does not exist: {parent_dir}")

    return SimpleDocTemplate(
        output_path,
        pagesize=_PAGE_SIZE,
        leftMargin=_MARGIN,
        rightMargin=_MARGIN,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title="Prooflane Scan Report",
        author="Prooflane",
        subject="Scan Report",
        creator="Prooflane Engineering Team",
        keywords="scan,security,findings,prooflane",
    )


def _build_pdf(doc: SimpleDocTemplate, elements: list) -> None:
    """Build the final PDF with a dark page background and page-numbered footers.

    Mirrors ``BaseComplianceReportGenerator._build_pdf``'s canvas callback
    pattern for the footer (page number on the left, generator/version/
    timestamp on the right), plus a full-page background fill so every page
    — not just flowable content — carries the dark theme. The page
    background must be painted here, in the ``onFirstPage``/``onLaterPages``
    callback: ReportLab invokes it at the start of each page, before that
    page's flowables are drawn, so the fill ends up behind the content
    instead of covering it.
    """
    footer_right = (
        f"Generated by Prooflane {prowler_config.prowler_version} · "
        f"{prowler_config.timestamp_iso}"
    )

    def add_page_decoration(
        canvas_obj: canvas.Canvas, doc_template: SimpleDocTemplate
    ) -> None:
        canvas_obj.saveState()
        width, height = doc_template.pagesize

        canvas_obj.setFillColor(COLOR_PAGE_BG)
        canvas_obj.rect(0, 0, width, height, fill=1, stroke=0)

        left_text = f"Page {doc_template.page}"
        canvas_obj.setFont("PlusJakartaSans", 9)
        canvas_obj.setFillColor(COLOR_INK_SOFT)
        canvas_obj.drawString(30, 20, left_text)

        text_width = canvas_obj.stringWidth(footer_right, "PlusJakartaSans", 9)
        canvas_obj.drawString(width - text_width - 30, 20, footer_right)
        canvas_obj.restoreState()

    doc.build(
        elements, onFirstPage=add_page_decoration, onLaterPages=add_page_decoration
    )


def _hex(c: colors.Color) -> str:
    """Render a ReportLab Color as ``#RRGGBB`` for use inside Paragraph
    ``<font color="...">`` markup (Paragraph needs a hex/name string, not a
    Color object)."""
    return f"#{int(c.red * 255):02X}{int(c.green * 255):02X}{int(c.blue * 255):02X}"


def _build_stat_tile(label: str, value: str, value_color: colors.Color) -> Table:
    """Build one dark stat tile: a big colored number over a small muted label.

    Mirrors the HTML report's ``.summary-band .stat`` tiles
    (``HTML.write_header`` in ``prowler/lib/outputs/html/html.py``).
    """
    number_style = ParagraphStyle(
        "ScanStatNumber",
        fontName="FiraCode",
        fontSize=20,
        leading=22,
        textColor=value_color,
        alignment=TA_LEFT,
    )
    label_style = ParagraphStyle(
        "ScanStatLabel",
        fontName="FiraCode",
        fontSize=7,
        leading=9,
        textColor=COLOR_INK_SOFT,
        alignment=TA_LEFT,
    )
    tile = Table(
        [
            [Paragraph(escape_html(value), number_style)],
            [Paragraph(escape_html(label.upper()), label_style)],
        ],
        colWidths=[_CONTENT_WIDTH / 6],
    )
    tile.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COLOR_CARD_BG),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (0, 0), 12),
                ("BOTTOMPADDING", (0, 0), (0, 0), 4),
                ("TOPPADDING", (0, 1), (0, 1), 0),
                ("BOTTOMPADDING", (0, 1), (0, 1), 12),
            ]
        )
    )
    return tile


def _build_provider_card(
    title: str, rows: list[tuple[str, str]], width: float
) -> Table:
    """Build one dark provider-details card: header bar over bold key/value rows.

    Mirrors the HTML report's provider-summary ``.card`` components (e.g.
    ``HTML.get_github_assessment_summary`` in
    ``prowler/lib/outputs/html/html.py``). Kept generic (Provider Type/UID/
    Scan ID/Alias) rather than porting all ~20 provider-specific summary
    functions — this is a visual/color-scheme pass, not a scope expansion
    into per-provider field sets.
    """
    header_style = ParagraphStyle(
        "ScanCardHeader",
        fontName="FiraCode",
        fontSize=7.5,
        leading=9,
        textColor=COLOR_INK_SOFT,
    )
    row_style = ParagraphStyle(
        "ScanCardRow",
        fontName="PlusJakartaSans",
        fontSize=8.5,
        leading=12,
        textColor=COLOR_INK,
    )

    data = [[Paragraph(escape_html(title.upper()), header_style)]]
    for label, value in rows:
        data.append(
            [
                Paragraph(
                    f"<b>{escape_html(label)}:</b> {escape_html(str(value))}",
                    row_style,
                )
            ]
        )

    card = Table(data, colWidths=[width])
    card.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), COLOR_LINE_SOFT),
                ("BACKGROUND", (0, 1), (0, -1), COLOR_CARD_BG),
                ("LINEBELOW", (0, 0), (0, 0), 0.75, COLOR_LINE),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_LINE),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    return card


def generate_scan_report_pdf(
    output_path: str,
    provider_obj,
    prowler_provider,
    scan_summary: dict,
    tenant_id: str,
    scan_id: str,
) -> None:
    """Render a single-scan PDF report (cover + summary + findings table).

    Reuses the low-level ReportLab patterns from ``base.py``/``components.py``
    (styles, fonts, page setup, footer/page-number callback) without
    subclassing ``BaseComplianceReportGenerator``, which is coupled to
    compliance-framework data that doesn't fit a flat scan report.

    Args:
        output_path: Filesystem path to write the PDF to (parent dir must
            already exist — it is the scan's tmp output directory).
        provider_obj: Django ``Provider`` instance for this scan.
        prowler_provider: SDK provider instance, passed straight through to
            ``FindingOutput.transform_api_finding``.
        scan_summary: Stats dict from
            ``FindingOutput._transform_findings_stats`` (same dict used by
            the HTML report's ``write_header``).
        tenant_id: Tenant identifier, for RLS.
        scan_id: Scan identifier.

    Raises:
        Any exception encountered while querying findings or building the
        PDF is allowed to propagate — the caller (``generate_outputs_task``)
        wraps this call in its own try/except so a PDF failure never fails
        the whole output-generation task.
    """
    styles = create_pdf_styles()
    cell_style = ParagraphStyle(
        "ScanCell",
        parent=styles["normal_center"],
        fontSize=7,
        leading=8.5,
        alignment=TA_LEFT,
        textColor=COLOR_INK,
    )

    with rls_transaction(tenant_id, using=READ_REPLICA_ALIAS):
        findings_qs = (
            Finding.all_objects.filter(tenant_id=tenant_id, scan_id=scan_id)
            .annotate(
                _status_priority=Case(
                    When(status=StatusChoices.FAIL, then=Value(0)),
                    When(status=StatusChoices.MANUAL, then=Value(1)),
                    default=Value(2),
                    output_field=IntegerField(),
                )
            )
            .order_by("_status_priority", "uid")[:MAX_SCAN_PDF_FINDINGS]
        )
        finding_outputs = [
            FindingOutput.transform_api_finding(f, prowler_provider)
            for f in findings_qs
        ]

    rows = [_finding_to_row(f) for f in finding_outputs]

    # Dark-theme text styles. `create_pdf_styles()` (shared with the
    # compliance PDFs) is tuned for a white page — dark text that would be
    # invisible on this report's dark background — so these are built
    # locally rather than adapting the shared styles in place.
    title_style = ParagraphStyle(
        "ScanTitle",
        fontName="PlusJakartaSans-Bold",
        fontSize=26,
        leading=30,
        textColor=COLOR_INK,
    )
    eyebrow_style = ParagraphStyle(
        "ScanEyebrow",
        fontName="FiraCode",
        fontSize=8.5,
        leading=11,
        textColor=COLOR_SCAN_ACCENT,
    )
    meta_style = ParagraphStyle(
        "ScanMeta", fontName="FiraCode", fontSize=8.5, leading=12
    )
    section_label_style = ParagraphStyle(
        "ScanSectionLabel",
        fontName="FiraCode",
        fontSize=8,
        leading=10,
        textColor=COLOR_INK_SOFT,
    )
    normal_dark_style = ParagraphStyle(
        "ScanNormalDark", parent=styles["normal"], textColor=COLOR_INK
    )

    elements: list = []

    # -------------------------------------------------------------------
    # Cover page — mirrors the HTML report's dark masthead
    # (HTML.write_header in prowler/lib/outputs/html/html.py): logo +
    # eyebrow, title, a single Version/Date/Parameters meta line, a
    # divider, then the stat band and provider cards.
    # -------------------------------------------------------------------
    if os.path.exists(_LOGO_PATH):
        header_row = Table(
            [
                [
                    # Native asset is 1724x608 (~2.84:1); keep that ratio
                    # here rather than an arbitrary width/height pair, or
                    # the wordmark renders visibly stretched.
                    Image(_LOGO_PATH, width=2.6 * inch, height=0.915 * inch),
                    Paragraph(escape_html("CLOUD SECURITY ASSESSMENT"), eyebrow_style),
                ]
            ],
            colWidths=[3.2 * inch, None],
        )
        header_row.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        elements.append(header_row)
        elements.append(Spacer(1, 0.25 * inch))

    elements.append(Paragraph(escape_html("Prooflane Report"), title_style))
    elements.append(Spacer(1, 0.12 * inch))

    meta_text = (
        f'<font color="{_hex(COLOR_INK_SOFT)}">Version</font> '
        f'<font color="{_hex(COLOR_INK)}">{escape_html(prowler_config.prowler_version)}</font>'
        "&nbsp;&nbsp;&nbsp;&nbsp;"
        f'<font color="{_hex(COLOR_INK_SOFT)}">Date</font> '
        f'<font color="{_hex(COLOR_INK)}">{escape_html(prowler_config.timestamp_iso)}</font>'
        "&nbsp;&nbsp;&nbsp;&nbsp;"
        f'<font color="{_hex(COLOR_INK_SOFT)}">Parameters</font> '
        f'<font color="{_hex(COLOR_INK)}"></font>'
    )
    elements.append(Paragraph(meta_text, meta_style))
    elements.append(Spacer(1, 0.18 * inch))
    elements.append(HRFlowable(width="100%", thickness=0.75, color=COLOR_LINE))
    elements.append(Spacer(1, 0.22 * inch))

    # -------------------------------------------------------------------
    # Executive summary stat band — six tiles in a single row, matching
    # the HTML report's `.summary-band` grid (no section label above it).
    # -------------------------------------------------------------------
    stat_tiles = [
        _build_stat_tile(
            "Total Findings",
            str(scan_summary.get("findings_count", 0)),
            COLOR_INK,
        ),
        _build_stat_tile(
            "Passed", str(scan_summary.get("total_pass", 0)), COLOR_SCAN_PASS
        ),
        _build_stat_tile(
            "Passed (Muted)",
            str(scan_summary.get("total_muted_pass", 0)),
            COLOR_SCAN_PASS,
        ),
        _build_stat_tile(
            "Failed", str(scan_summary.get("total_fail", 0)), COLOR_SCAN_FAIL
        ),
        _build_stat_tile(
            "Failed (Muted)",
            str(scan_summary.get("total_muted_fail", 0)),
            COLOR_SCAN_FAIL,
        ),
        _build_stat_tile(
            "Total Resources",
            str(scan_summary.get("resources_count", 0)),
            COLOR_INK,
        ),
    ]
    stat_grid = Table([stat_tiles], colWidths=[_CONTENT_WIDTH / 6] * 6)
    stat_grid.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("INNERGRID", (0, 0), (-1, -1), 0.75, COLOR_LINE),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_LINE),
            ]
        )
    )
    elements.append(stat_grid)
    elements.append(Spacer(1, 0.28 * inch))

    # -------------------------------------------------------------------
    # Provider details panel — two dark cards side by side, matching the
    # HTML report's per-provider `.card` pair. Kept generic (not the ~20
    # provider-specific field sets html.py's get_xxx_assessment_summary
    # functions render) — see `_build_provider_card`.
    # -------------------------------------------------------------------
    elements.extend(
        create_section_header(
            "PROVIDER DETAILS", section_label_style, spacer_height=0.12
        )
    )
    card_width = (_CONTENT_WIDTH - 0.25 * inch) / 2
    provider_cards = Table(
        [
            [
                _build_provider_card(
                    "Assessment Summary",
                    [
                        ("Provider", (provider_obj.provider or "").upper()),
                        ("Account / UID", provider_obj.uid or "N/A"),
                        ("Scan ID", scan_id),
                    ],
                    card_width,
                ),
                _build_provider_card(
                    "Credentials",
                    [("Alias", provider_obj.alias or "N/A")],
                    card_width,
                ),
            ]
        ],
        colWidths=[card_width, card_width],
    )
    provider_cards.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (0, 0), 12),
                ("RIGHTPADDING", (1, 0), (1, 0), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(provider_cards)
    elements.append(Spacer(1, 0.3 * inch))

    # -------------------------------------------------------------------
    # Findings table
    # -------------------------------------------------------------------
    elements.extend(
        create_section_header("FINDINGS", section_label_style, spacer_height=0.12)
    )

    total_findings = scan_summary.get("findings_count", 0)
    if total_findings > len(rows):
        elements.append(
            Paragraph(
                f"<b>&#9888; Showing the first {len(rows):,} of {total_findings:,} "
                "findings (prioritized by failed/manual status).</b> Download the "
                "CSV or JSON export for the complete list.",
                normal_dark_style,
            )
        )
        elements.append(Spacer(1, 0.1 * inch))

    if not rows:
        elements.append(
            Paragraph("No findings were recorded for this scan.", normal_dark_style)
        )
    else:
        elements.extend(_build_findings_tables(rows, cell_style))

    # -------------------------------------------------------------------
    # Build
    # -------------------------------------------------------------------
    doc = _create_document(output_path)
    _build_pdf(doc, elements)
    logger.info(
        "scan_pdf_report_generated scan_id=%s output_path=%s findings_rendered=%d",
        scan_id,
        output_path,
        len(rows),
    )
