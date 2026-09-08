from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from api.models import Finding, Scan, StateChoices, StatusChoices
from prowler.lib.check.models import Severity
from reportlab.platypus import LongTable, SimpleDocTemplate, Spacer, Table
from tasks.jobs.reports import build_provider_metadata
from tasks.jobs.reports.base import create_pdf_styles
from tasks.jobs.reports.scan_report import (
    _CHECK_TITLE_MAX_LEN,
    _STATUS_EXTENDED_MAX_LEN,
    COLOR_SCAN_FAIL,
    COLOR_SCAN_FAIL_SOFT,
    COLOR_SCAN_MANUAL,
    COLOR_SCAN_MANUAL_SOFT,
    COLOR_SCAN_PASS,
    COLOR_SCAN_PASS_SOFT,
    _build_findings_chunk_table,
    _build_findings_tables,
    _create_document,
    _finding_to_row,
    _render_markdown_bold,
    _status_style,
    generate_scan_report_pdf,
)


def _make_finding_output(
    status="PASS",
    muted=False,
    severity="high",
    service="ec2",
    check_id="check_1",
    check_title="Check Title",
    risk="Some risk",
    recommendation_text="Do something",
    resource_uid="arn:aws:ec2:instance/1",
    region="us-east-1",
    status_extended="All good",
    compliance=None,
):
    """Build a lightweight object matching the attribute shape
    ``_finding_to_row`` reads off a ``FindingOutput`` instance."""
    metadata = SimpleNamespace(
        Severity=SimpleNamespace(value=severity),
        ServiceName=service,
        CheckID=check_id,
        CheckTitle=check_title,
        Risk=risk,
        Remediation=SimpleNamespace(
            Recommendation=SimpleNamespace(Text=recommendation_text)
        ),
    )
    return SimpleNamespace(
        status=status,
        muted=muted,
        metadata=metadata,
        resource_uid=resource_uid,
        region=region,
        status_extended=status_extended,
        compliance=compliance or {},
    )


class TestStatusStyle:
    """Unit tests for ``_status_style``.

    Colors follow the HTML report's actual `.pill-*` CSS: a soft-tinted
    background with the bright/saturated color as the *text* — so
    ``(bg, text) == (X_SOFT, X)``, not the other way around.
    """

    def test_pass_not_muted(self):
        bg, text, label = _status_style("PASS", muted=False)
        assert (bg, text) == (COLOR_SCAN_PASS_SOFT, COLOR_SCAN_PASS)
        assert label == "PASS"

    def test_pass_muted_uses_manual_color(self):
        """A muted PASS finding keeps the muted (manual) color per the docstring."""
        bg, text, label = _status_style("PASS", muted=True)
        assert (bg, text) == (COLOR_SCAN_MANUAL_SOFT, COLOR_SCAN_MANUAL)
        assert label == "MUTED (PASS)"

    def test_fail_not_muted(self):
        bg, text, label = _status_style("FAIL", muted=False)
        assert (bg, text) == (COLOR_SCAN_FAIL_SOFT, COLOR_SCAN_FAIL)
        assert label == "FAIL"

    def test_fail_muted_color_not_overridden(self):
        """FAIL unconditionally overrides the muted color, only the label changes."""
        bg, text, label = _status_style("FAIL", muted=True)
        assert (bg, text) == (COLOR_SCAN_FAIL_SOFT, COLOR_SCAN_FAIL)
        assert label == "MUTED (FAIL)"

    def test_manual_not_muted(self):
        bg, text, label = _status_style("MANUAL", muted=False)
        assert (bg, text) == (COLOR_SCAN_MANUAL_SOFT, COLOR_SCAN_MANUAL)
        assert label == "MANUAL"

    def test_manual_muted_color_not_overridden(self):
        """MANUAL unconditionally overrides the muted color, only the label changes."""
        bg, text, label = _status_style("MANUAL", muted=True)
        assert (bg, text) == (COLOR_SCAN_MANUAL_SOFT, COLOR_SCAN_MANUAL)
        assert label == "MUTED (MANUAL)"

    def test_lowercase_status_is_normalized(self):
        _, _, label = _status_style("pass", muted=False)
        assert label == "PASS"

    def test_empty_status(self):
        bg, text, label = _status_style("", muted=False)
        assert (bg, text) == (COLOR_SCAN_PASS_SOFT, COLOR_SCAN_PASS)
        assert label == ""


class TestFindingToRow:
    """Unit tests for ``_finding_to_row``."""

    def test_basic_fields(self):
        finding = _make_finding_output(
            status="FAIL",
            severity="critical",
            service="s3",
            check_id="s3_bucket_public",
            check_title="S3 Bucket Public Access",
            risk="Data exposure",
            recommendation_text="Restrict access",
            resource_uid="arn:aws:s3:::my-bucket",
            region="eu-west-1",
            status_extended="Bucket is public",
        )
        row = _finding_to_row(finding)

        assert row["status_display"] == "FAIL"
        assert row["status_bg"] == COLOR_SCAN_FAIL_SOFT
        assert row["status_text"] == COLOR_SCAN_FAIL
        assert row["severity"] == "Critical"
        assert row["service"] == "s3"
        assert row["region"] == "eu-west-1"
        # check_id/resource_id go through `_soft_break`, which inserts a
        # zero-width space after separators (_, ., /, :, -) so long
        # identifiers wrap at sensible boundaries instead of mid-character;
        # strip it back out to assert on the underlying content.
        assert row["check_id"].replace("​", "") == "s3_bucket_public"
        assert row["check_title"] == "S3 Bucket Public Access"
        assert row["resource_id"].replace("​", "") == "arn:aws:s3:::my-bucket"
        assert row["status_extended"] == "Bucket is public"
        assert row["risk"] == "Data exposure"
        assert row["recommendation"] == "Restrict access"

    def test_muted_status_display(self):
        finding = _make_finding_output(status="PASS", muted=True)
        row = _finding_to_row(finding)
        assert row["status_display"] == "MUTED (PASS)"
        assert row["status_bg"] == COLOR_SCAN_MANUAL_SOFT
        assert row["status_text"] == COLOR_SCAN_MANUAL

    def test_missing_region_defaults_to_global(self):
        finding = _make_finding_output(region="")
        row = _finding_to_row(finding)
        assert row["region"] == "global"

    def test_status_with_value_attribute(self):
        """``status`` may be an enum-like object exposing ``.value``."""
        finding = _make_finding_output(status="PASS")
        finding.status = SimpleNamespace(value="FAIL")
        row = _finding_to_row(finding)
        assert row["status_display"] == "FAIL"
        assert row["status_bg"] == COLOR_SCAN_FAIL_SOFT

    def test_check_title_truncation(self):
        long_title = "A" * 200
        finding = _make_finding_output(check_title=long_title)
        row = _finding_to_row(finding)
        assert len(row["check_title"]) == _CHECK_TITLE_MAX_LEN
        assert row["check_title"].endswith("...")
        assert row["check_title"].startswith("A")

    def test_status_extended_truncation(self):
        long_status_extended = "B" * 300
        finding = _make_finding_output(status_extended=long_status_extended)
        row = _finding_to_row(finding)
        assert len(row["status_extended"]) == _STATUS_EXTENDED_MAX_LEN
        assert row["status_extended"].endswith("...")

    def test_compliance_dict_is_unrolled(self):
        finding = _make_finding_output(compliance={"CIS-1.4": "1.1", "SOC2": "CC6.1"})
        row = _finding_to_row(finding)
        assert "CIS-1.4" in row["compliance"]
        assert "SOC2" in row["compliance"]

    def test_missing_metadata_does_not_raise(self):
        finding = SimpleNamespace(
            status="PASS",
            muted=False,
            metadata=None,
            resource_uid="",
            region="",
            status_extended="",
            compliance=None,
        )
        row = _finding_to_row(finding)
        assert row["severity"] == ""
        assert row["service"] == ""
        assert row["check_id"] == ""
        assert row["check_title"] == ""
        assert row["risk"] == ""
        assert row["recommendation"] == ""
        assert row["compliance"] == ""

    def test_malformed_compliance_does_not_raise(self):
        """``unroll_dict`` failures are swallowed, never propagated."""
        finding = _make_finding_output(
            compliance=Mock(items=Mock(side_effect=Exception))
        )
        row = _finding_to_row(finding)
        assert row["compliance"] == ""


class TestRenderMarkdownBold:
    """Unit tests for ``_render_markdown_bold``."""

    def test_single_bold_span(self):
        assert (
            _render_markdown_bold("Allowing **force pushes** erodes integrity.")
            == "Allowing <b>force pushes</b> erodes integrity."
        )

    def test_multiple_bold_spans(self):
        assert (
            _render_markdown_bold("**one** and **two**") == "<b>one</b> and <b>two</b>"
        )

    def test_no_markdown_is_unchanged(self):
        assert _render_markdown_bold("plain text, no emphasis") == (
            "plain text, no emphasis"
        )

    def test_empty_and_none(self):
        assert _render_markdown_bold("") == ""
        assert _render_markdown_bold(None) is None

    def test_must_run_after_escape_html(self):
        """`**` markers survive `escape_html` (it only touches & < >), so the
        `<b>` this inserts is real markup for Paragraph, not further-escaped
        text — this is the ordering the call site in
        `_build_findings_chunk_table` relies on."""
        from tasks.jobs.reports.components import escape_html

        raw = "**bold** & <tricky>"
        escaped = escape_html(raw)
        assert escaped == "**bold** &amp; &lt;tricky&gt;"
        assert _render_markdown_bold(escaped) == "<b>bold</b> &amp; &lt;tricky&gt;"


class TestCreateDocument:
    """Unit tests for ``_create_document``."""

    def test_raises_file_not_found_for_missing_parent_dir(self, tmp_path):
        missing_dir = tmp_path / "does_not_exist" / "report.pdf"
        with pytest.raises(FileNotFoundError):
            _create_document(str(missing_dir))

    def test_raises_type_error_for_non_string_path(self):
        with pytest.raises(TypeError):
            _create_document(12345)

    def test_returns_document_for_valid_path(self, tmp_path):
        output_path = tmp_path / "report.pdf"
        doc = _create_document(str(output_path))
        assert isinstance(doc, SimpleDocTemplate)
        assert doc.filename == str(output_path)


class TestBuildFindingsTables:
    """Unit tests for ``_build_findings_chunk_table``/``_build_findings_tables``."""

    def _rows(self, n):
        rows = []
        for i in range(n):
            finding = _make_finding_output(
                status="FAIL" if i % 2 == 0 else "PASS",
                muted=(i % 3 == 0),
                check_id=f"check_{i}",
                resource_uid=f"resource-{i}",
            )
            rows.append(_finding_to_row(finding))
        return rows

    def test_build_chunk_table_returns_table(self):
        styles = create_pdf_styles()
        cell_style = styles["normal_center"]
        table = _build_findings_chunk_table(self._rows(5), cell_style)
        assert isinstance(table, Table)

    def test_build_chunk_table_uses_long_table_above_threshold(self, monkeypatch):
        import tasks.jobs.reports.scan_report as scan_report_module

        monkeypatch.setattr(scan_report_module, "LONG_TABLE_THRESHOLD", 2)
        styles = create_pdf_styles()
        cell_style = styles["normal_center"]
        table = _build_findings_chunk_table(self._rows(5), cell_style)
        assert isinstance(table, LongTable)

    def test_build_findings_tables_empty_rows(self):
        styles = create_pdf_styles()
        cell_style = styles["normal_center"]
        flowables = _build_findings_tables([], cell_style)
        assert flowables == []

    def test_build_findings_tables_single_chunk(self):
        styles = create_pdf_styles()
        cell_style = styles["normal_center"]
        flowables = _build_findings_tables(self._rows(3), cell_style)
        assert len(flowables) == 1
        assert isinstance(flowables[0], Table)

    def test_build_findings_tables_chunks_with_spacer(self, monkeypatch):
        """Reduce the chunk size to exercise the chunking boundary without
        building thousands of rows."""
        import tasks.jobs.reports.scan_report as scan_report_module

        monkeypatch.setattr(scan_report_module, "FINDINGS_TABLE_CHUNK_SIZE", 2)
        styles = create_pdf_styles()
        cell_style = styles["normal_center"]
        flowables = _build_findings_tables(self._rows(5), cell_style)

        # 5 rows / chunk_size 2 -> 3 table chunks with 2 spacers in between.
        tables = [f for f in flowables if isinstance(f, Table)]
        spacers = [f for f in flowables if isinstance(f, Spacer)]
        assert len(tables) == 3
        assert len(spacers) == 2


@pytest.mark.django_db
class TestGenerateScanReportPdf:
    """Integration-style tests exercising ``generate_scan_report_pdf`` end-to-end."""

    CHECK_METADATA = {
        "provider": "aws",
        "checkid": "aws_check_scan_report",
        "checktitle": "Scan report check",
        "checktype": [],
        "servicename": "ec2",
        "subservicename": "",
        "severity": "high",
        "resourcetype": "AwsEc2Instance",
        "description": "test description",
        "risk": "test risk",
        "relatedurl": "",
        "remediation": {
            "recommendation": {"text": "fix it", "url": ""},
            "code": {
                "nativeiac": "",
                "terraform": "",
                "cli": "",
                "other": "",
            },
        },
        "resourceidtemplate": "",
        "categories": [],
        "dependson": [],
        "relatedto": [],
        "notes": "",
    }

    def _create_scan(self, tenant, provider):
        return Scan.objects.create(
            name="Scan Report Test",
            provider=provider,
            trigger=Scan.TriggerChoices.MANUAL,
            state=StateChoices.COMPLETED,
            tenant_id=tenant.id,
        )

    def _create_finding(self, tenant, scan, uid, status, muted=False):
        return Finding.objects.create(
            tenant_id=tenant.id,
            scan=scan,
            uid=uid,
            check_id="aws_check_scan_report",
            status=status,
            severity=Severity.high,
            impact=Severity.high,
            status_extended="status extended text",
            check_metadata=self.CHECK_METADATA,
            raw_result={},
            muted=muted,
        )

    def test_generates_valid_pdf_with_findings(
        self, tenants_fixture, aws_provider_pair, tmp_path
    ):
        tenant = tenants_fixture[0]
        provider, _ = aws_provider_pair
        scan = self._create_scan(tenant, provider)

        self._create_finding(tenant, scan, "f-1", StatusChoices.FAIL)
        self._create_finding(tenant, scan, "f-2", StatusChoices.PASS)
        self._create_finding(tenant, scan, "f-3", StatusChoices.PASS, muted=True)
        self._create_finding(tenant, scan, "f-4", StatusChoices.MANUAL)

        prowler_provider = build_provider_metadata(provider)
        scan_summary = {
            "findings_count": 4,
            "total_pass": 1,
            "total_muted_pass": 1,
            "total_fail": 1,
            "total_muted_fail": 0,
            "resources_count": 4,
        }

        output_path = tmp_path / "report.pdf"
        generate_scan_report_pdf(
            output_path=str(output_path),
            provider_obj=provider,
            prowler_provider=prowler_provider,
            scan_summary=scan_summary,
            tenant_id=str(tenant.id),
            scan_id=str(scan.id),
        )

        assert output_path.exists()
        content = output_path.read_bytes()
        assert len(content) > 0
        assert content.startswith(b"%PDF-")

    def test_generates_valid_pdf_with_no_findings(
        self, tenants_fixture, aws_provider_pair, tmp_path
    ):
        tenant = tenants_fixture[0]
        provider, _ = aws_provider_pair
        scan = self._create_scan(tenant, provider)

        prowler_provider = build_provider_metadata(provider)
        scan_summary = {
            "findings_count": 0,
            "total_pass": 0,
            "total_muted_pass": 0,
            "total_fail": 0,
            "total_muted_fail": 0,
            "resources_count": 0,
        }

        output_path = tmp_path / "report_empty.pdf"
        generate_scan_report_pdf(
            output_path=str(output_path),
            provider_obj=provider,
            prowler_provider=prowler_provider,
            scan_summary=scan_summary,
            tenant_id=str(tenant.id),
            scan_id=str(scan.id),
        )

        assert output_path.exists()
        content = output_path.read_bytes()
        assert len(content) > 0
        assert content.startswith(b"%PDF-")

    def test_truncation_path_produces_valid_pdf(
        self, tenants_fixture, aws_provider_pair, tmp_path, monkeypatch
    ):
        """When findings exceed ``MAX_SCAN_PDF_FINDINGS``, the capped-query
        path (and its in-PDF banner) must still produce a valid PDF."""
        import tasks.jobs.reports.scan_report as scan_report_module

        monkeypatch.setattr(scan_report_module, "MAX_SCAN_PDF_FINDINGS", 2)

        tenant = tenants_fixture[0]
        provider, _ = aws_provider_pair
        scan = self._create_scan(tenant, provider)

        for i in range(5):
            self._create_finding(tenant, scan, f"f-trunc-{i}", StatusChoices.FAIL)

        prowler_provider = build_provider_metadata(provider)
        scan_summary = {
            "findings_count": 5,
            "total_pass": 0,
            "total_muted_pass": 0,
            "total_fail": 5,
            "total_muted_fail": 0,
            "resources_count": 5,
        }

        output_path = tmp_path / "report_truncated.pdf"
        generate_scan_report_pdf(
            output_path=str(output_path),
            provider_obj=provider,
            prowler_provider=prowler_provider,
            scan_summary=scan_summary,
            tenant_id=str(tenant.id),
            scan_id=str(scan.id),
        )

        assert output_path.exists()
        content = output_path.read_bytes()
        assert len(content) > 0
        assert content.startswith(b"%PDF-")
