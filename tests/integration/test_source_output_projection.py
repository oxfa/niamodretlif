"""Verify source parsing, provenance, and filtered output projection."""

from __future__ import annotations
import subprocess
from pathlib import Path
import pytest
from tests.support.filtered_output_support import render_filtered_output, source_item_handoff

from workflow_pipeline.aggregate.readiness import validate_standalone_manual_additions
from workflow_pipeline.prepare.prepare_to_aggregate_manifest import ManuallyAddedDomain
from workflow_pipeline.prepare.source_items import SourceItemHandoff
from workflow_pipeline.prepare.sources import parser as parser_module
from workflow_pipeline.prepare.sources.parser import DomainEntry, DomainListParser


def test_adblock_parser_extracts_concrete_blocking_domain_targets() -> None:
    """Extract blocking and exception targets without inventing wildcard hosts."""
    parser = DomainListParser()
    entries = list(
        parser.process_entries(
            [
                "||ads.example.com^\n",
                "@@||allowed.example.com^\n",
                "||*.wildcard.example.com^\n",
                "/^tracker\\./\n",
            ],
            forced_format="adblock",
        )
    )

    assert entries == [
        DomainEntry(host="ads.example.com", registrable_domain="example.com"),
        DomainEntry(host="allowed.example.com", registrable_domain="example.com"),
    ]


def test_configured_adblock_unanchored_domain_is_retained_without_host_target(
    tmp_path: Path,
) -> None:
    """Keep an unanchored AdBlock pattern without inventing a request host."""
    parser = DomainListParser()
    line = "standalone.example.net\n"

    entries = list(parser.process_entries([line], forced_format="adblock"))
    source_items = source_item_handoff([line], file_format="adblock")
    no_target_items = source_items.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ]
    plain_path = tmp_path / "filtered" / "plain.txt"
    adblock_path = tmp_path / "filtered" / "adblock.txt"

    render_filtered_output(source_items, [], [], (plain_path, "plain"))
    render_filtered_output(source_items, [], [], (adblock_path, "adblock"))

    assert isinstance(entries, list) and not entries
    assert source_items.index_payload[
        "valid_source_items_by_input_domain"
    ] == {}
    assert no_target_items == [
        {
            "item_id": "source:1",
            "association_id": None,
            "reason": "network_filter_is_not_host_anchored",
        }
    ]
    assert plain_path.read_text(encoding="utf-8") == ""
    assert adblock_path.read_text(encoding="utf-8") == line


def test_adblock_host_modifiers_preserve_literal_target_and_rule_text(
    tmp_path: Path,
) -> None:
    """Keep supported AdGuard modifiers attached to their request-host rules."""
    lines = [
        "||ads.example.com^$dnstype=script\n",
        "||cdn.example.com^$denyallow=example.org\n",
    ]
    source_items = source_item_handoff(lines, file_format="adblock")
    target_path = tmp_path / "filtered" / "modifier-rules.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "adblock"),
    )

    assert source_items.index_payload[
        "valid_source_items_by_input_domain"
    ] == {
        "ads.example.com": [
            {"item_id": "source:1", "association_id": "source:1:target:1"},
        ],
        "cdn.example.com": [
            {"item_id": "source:2", "association_id": "source:2:target:1"},
        ]
    }
    assert target_path.read_text(encoding="utf-8") == "".join(lines)


@pytest.mark.parametrize(
    "output_format",
    ["plain", "hosts"],
)
def test_adblock_exceptions_are_not_rendered_as_plain_or_hosts(
    tmp_path: Path, output_format: str
) -> None:
    """Do not turn allow rules into blocking lines in non-AdBlock formats."""
    source_items = source_item_handoff(
        ["@@||allowed.example.net^\n"], file_format="adblock"
    )
    target_path = tmp_path / f"exceptions-{output_format}.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, output_format),
    )

    assert source_items.index_payload["valid_source_items_by_input_domain"].keys() == {
        "allowed.example.net",
    }
    assert target_path.read_text(encoding="utf-8") == ""


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [("plain", ""), ("hosts", ""), ("adblock", "||ads.example.com/ads/*\n")],
)
def test_adblock_host_path_rule_has_worker_target_and_native_output(
    tmp_path: Path, output_format: str, expected: str
) -> None:
    """AdBlock host path rule has worker target and native output."""
    source_items = source_item_handoff(
        ["||ads.example.com/ads/*\n"], file_format="adblock"
    )
    assert source_items.item_records[0]["target_associations"][0]["host"] == "ads.example.com"
    target_path = tmp_path / "host-path.txt"
    render_filtered_output(source_items, [], [], (target_path, output_format))
    assert target_path.read_text(encoding="utf-8") == expected


def test_standalone_addition_cannot_duplicate_source_hostname() -> None:
    """Standalone addition cannot duplicate source hostname."""
    items = source_item_handoff(["||ads.example.com/path"], file_format="adblock")
    with pytest.raises(ValueError, match="already occurs in source"):
        validate_standalone_manual_additions(
            items,
            [ManuallyAddedDomain(host="ads.example.com", registrable_domain="example.com")],
            (),
        )


@pytest.mark.parametrize(
    ("host", "registrable_domain"),
    [
        ("news.example.co.uk", "example.co.uk"),
        ("tenant.blogspot.com", "tenant.blogspot.com"),
    ],
)
def test_full_psl_maps_icann_and_private_suffixes(
    host: str, registrable_domain: str
) -> None:
    """Map registrable domains under both ICANN and PRIVATE PSL rules."""
    source_items = source_item_handoff([f"{host}\n"], file_format="plain")

    assert source_items.index_payload["valid_source_items_by_input_domain"].keys() == {host}
    assert source_items.item_records[0]["target_associations"][0][
        "registrable_domain"
    ] == registrable_domain


def test_adblock_regex_validation_uses_ecmascript_syntax() -> None:
    """Accept JavaScript named groups and diagnose Python-only group syntax."""
    source_items = source_item_handoff(
        ["/(?<label>ads?)/\n", "/(?P<label>ads?)/\n"],
        file_format="adblock",
    )

    assert [item["original_text"] for item in source_items.item_records] == [
        "/(?<label>ads?)/"
    ]
    assert source_items.diagnostic_records == (
        {
            "batch_id": "batch",
            "source_ordinal": 0,
            "source_id": "source",
            "source_label": "fixture",
            "source_line_number": 2,
            "input_format": "adblock",
            "original_text": "/(?P<label>ads?)/",
            "reason": "invalid_regular_expression_filter",
            "target_ordinal": None,
        },
    )


@pytest.mark.parametrize(("validator_output", "expected"), [("valid", True), ("invalid", False)])
def test_adblock_regex_validation_caches_repeated_results(
    monkeypatch: pytest.MonkeyPatch,
    validator_output: str,
    expected: bool,
) -> None:
    """Reuse both accepted and rejected checks for repeated pattern bodies."""
    validator = parser_module.validate_ecmascript_regex
    validator.cache_clear()
    calls: list[tuple[object, dict[str, object]]] = []

    def fake_run(
        args: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, validator_output, "")

    monkeypatch.setattr(parser_module.subprocess, "run", fake_run)
    try:
        assert validator("repeated-regex-body") is expected
        assert validator("repeated-regex-body") is expected
        assert len(calls) == 1
        assert calls[0][1]["timeout"] == 10
    finally:
        validator.cache_clear()


def test_adblock_regex_validation_timeout_is_operational_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail explicitly and retry after a timed-out Node validation."""
    validator = parser_module.validate_ecmascript_regex
    validator.cache_clear()
    calls = 0

    def time_out(args: list[str], *, timeout: float, **_kwargs: object) -> None:
        nonlocal calls
        calls += 1
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(parser_module.subprocess, "run", time_out)
    try:
        for _ in range(2):
            with pytest.raises(RuntimeError, match="validator timed out"):
                validator("timed-out-regex-body")
        assert calls == 2
    finally:
        validator.cache_clear()


def test_adblock_regex_validator_unavailability_fails_preparation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Treat a missing Node validator as an operational preparation failure."""
    validator = parser_module.validate_ecmascript_regex
    validator.cache_clear()

    def fail_to_launch(*_args: object, **_kwargs: object) -> None:
        raise FileNotFoundError("node")

    monkeypatch.setattr(
        "workflow_pipeline.prepare.sources.parser.subprocess.run", fail_to_launch
    )

    try:
        with pytest.raises(RuntimeError, match="unable to run Node.js ECMAScript"):
            source_item_handoff(["/example.*/\n"], file_format="adblock")
    finally:
        validator.cache_clear()


@pytest.mark.parametrize(
    ("lines", "expected_format"),
    [
        (["#@?#.extended-exception\n"], "unknown"),
        (
            [
                "||blocked.example.com^\n",
                "0.0.0.0 plain.example.net\n",
                "#@?#.extended-exception\n",
            ],
            "mixed",
        ),
    ],
)
def test_auto_format_diagnoses_leading_unsupported_cosmetic_items(
    lines: list[str], expected_format: str
) -> None:
    """Keep leading unsupported cosmetic operators in whole-source diagnostics."""
    source_items = source_item_handoff(lines, file_format="auto")

    assert source_items.index_payload["sources"][0]["input_format"] == expected_format
    assert {
        "original_text": "#@?#.extended-exception",
        "reason": f"source_file_format_{expected_format}",
    } in [
        {
            "original_text": diagnostic["original_text"],
            "reason": diagnostic["reason"],
        }
        for diagnostic in source_items.diagnostic_records
    ]


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("plain", "ads.example.com\n"),
        ("hosts", "0.0.0.0 ads.example.com\n"),
        ("adblock", "||ads.example.com^\n"),
    ],
)
def test_filtered_output_formats(
    tmp_path: Path, output_format: str, expected: str
) -> None:
    """Render prepared source-item associations in each configured output format."""
    target_path = tmp_path / "filtered" / "domains.txt"

    render_filtered_output(
        source_item_handoff(["ads.example.com\n"], file_format="plain"),
        [],
        [],
        (target_path, output_format),
    )

    assert target_path.read_text(encoding="utf-8") == expected


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("plain", ""),
        ("hosts", ""),
        (
            "adblock",
            "/example.*/\n"
            r"/\/(ads?|advert|advertising|adserver)([\/._?-]|$)/$third-party"
            "\n"
            "||*.wildcard.example.com^\n"
            "||adserver.*^\n"
            "##.global-ad\n"
            "#@#.global-ad\n"
            "example.com##.sponsored\n",
        ),
    ],
)
def test_valid_adblock_no_target_items_render_only_as_adblock(
    tmp_path: Path, output_format: str, expected: str
) -> None:
    """Preserve valid rules without worker hosts only in AdBlock output."""
    lines = [
        "/example.*/\n",
        r"/\/(ads?|advert|advertising|adserver)([\/._?-]|$)/$third-party" + "\n",
        "||*.wildcard.example.com^\n",
        "||adserver.*^\n",
        "##.global-ad\n",
        "#@#.global-ad\n",
        "example.com##.sponsored\n",
    ]
    target_path = tmp_path / "filtered" / f"no-target-{output_format}.txt"

    render_filtered_output(
        source_item_handoff(lines, file_format="adblock"),
        [],
        [],
        (target_path, output_format),
    )

    assert target_path.read_text(encoding="utf-8") == expected


def test_invalid_adblock_lines_are_diagnosed_and_not_rendered(
    tmp_path: Path,
) -> None:
    """Keep malformed short patterns and out-of-profile cosmetics out of output."""
    lines = [
        "||\n",
        "||^\n",
        "||bad_host^\n",
        "example.com#@?#.extended-exception\n",
    ]
    source_items = source_item_handoff(lines, file_format="adblock")
    target_path = tmp_path / "filtered" / "invalid-rules.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "adblock"),
    )

    assert isinstance(source_items.item_records, tuple) and not source_items.item_records
    assert [diagnostic["original_text"] for diagnostic in source_items.diagnostic_records] == [
        line.rstrip("\n") for line in lines
    ]
    assert target_path.read_text(encoding="utf-8") == ""


def test_adblock_source_exclusions_do_not_reappear_in_filtered_outputs(
    tmp_path: Path,
) -> None:
    """Apply prepare exclusions before either worker mapping or rendering."""
    source_items = source_item_handoff(
        ["||blocked.example.com^\n"],
        file_format="adblock",
        excluded_hosts={"blocked.example.com"},
    )
    target_path = tmp_path / "filtered" / "excluded.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "adblock"),
    )

    by_domain = source_items.index_payload["valid_source_items_by_input_domain"]
    assert isinstance(by_domain, dict) and not by_domain
    assert target_path.read_text(encoding="utf-8") == ""


def test_source_item_semantics_reject_a_reintroduced_excluded_target(
    tmp_path: Path,
) -> None:
    """Reject a changed item/index pair when prepare marked its host excluded."""
    excluded_host = "blocked.example.com"
    source_items = source_item_handoff(
        [f"{excluded_host}\n"],
        file_format="plain",
        excluded_hosts={excluded_host},
    )
    record = source_items.item_records[0]
    association = record["target_associations"][0]
    association["excluded_from_sources"] = False
    source_items.index_payload["valid_source_items_by_input_domain"] = {
        excluded_host: [
            {
                "item_id": record["item_id"],
                "association_id": association["association_id"],
            }
        ]
    }
    items_path = tmp_path / "source-items.jsonl"
    index_path = tmp_path / "source-item-index.json"
    diagnostics_path = tmp_path / "source-item-diagnostics.jsonl"
    source_items.write(
        items_path=items_path,
        index_path=index_path,
        diagnostics_path=diagnostics_path,
    )

    with pytest.raises(ValueError, match="exclusion decision does not match"):
        SourceItemHandoff.load(
            batch_id="batch",
            items_path=items_path,
            index_path=index_path,
            diagnostics_path=diagnostics_path,
            excluded_source_hosts={excluded_host},
        )


def test_filtered_output_deduplicates_rendered_hosts_not_provenance(
    tmp_path: Path,
) -> None:
    """Collapse duplicate lines while retaining distinct prepared source items."""
    source_items = source_item_handoff(
        ["ads.example.com\n", "ads.example.com\n", "cdn.example.com\n"],
        file_format="plain",
    )
    target_path = tmp_path / "filtered" / "deduplicated.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "plain"),
    )

    assert len(source_items.item_records) == 3
    assert target_path.read_text(encoding="utf-8") == (
        "ads.example.com\ncdn.example.com\n"
    )


def test_multi_target_line_preserves_physical_and_occurrence_provenance(
    tmp_path: Path,
) -> None:
    """Keep source line and repeated target identities when rendered lines dedupe."""
    original_text = "0.0.0.0 repeated.example.com repeated.example.com"
    source_items = source_item_handoff(
        ["\n", f"{original_text}\n"], file_format="hosts"
    )
    target_path = tmp_path / "filtered" / "repeated-hosts.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "hosts"),
    )

    assert len(source_items.item_records) == 1
    item = source_items.item_records[0]
    assert item["item_id"] == "source:2"
    assert item["source_line_number"] == 2
    assert item["original_text"] == original_text
    assert [
        (association["association_id"], association["target_ordinal"])
        for association in item["target_associations"]
    ] == [
        ("source:2:target:1", 1),
        ("source:2:target:2", 2),
    ]
    assert [
        reference["association_id"]
        for reference in source_items.index_payload[
            "valid_source_items_by_input_domain"
        ]["repeated.example.com"]
    ] == ["source:2:target:1", "source:2:target:2"]
    assert target_path.read_text(encoding="utf-8") == (
        "0.0.0.0 repeated.example.com\n"
    )


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("plain", "co.uk\n"),
        ("hosts", "0.0.0.0 co.uk\n"),
        ("adblock", "||co.uk^\n"),
    ],
)
def test_public_suffix_target_without_registrable_domain_is_kept(
    tmp_path: Path, output_format: str, expected: str
) -> None:
    """Render a valid suffix-only item according to the selected output format."""
    source_items = source_item_handoff(["co.uk\n"], file_format="plain")
    target_path = tmp_path / "filtered" / f"suffix-{output_format}.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, output_format),
    )

    assert source_items.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ][0]["reason"] == "public_suffix_only"
    by_domain = source_items.index_payload["valid_source_items_by_input_domain"]
    assert isinstance(by_domain, dict) and not by_domain
    assert target_path.read_text(encoding="utf-8") == expected


def test_excluded_public_suffix_is_not_indexed_or_rendered(tmp_path: Path) -> None:
    """An exclusion removes a suffix-only item from its separate no-domain index."""
    source_items = source_item_handoff(
        ["co.uk\n"], file_format="plain", excluded_hosts={"co.uk"}
    )
    target_path = tmp_path / "filtered" / "excluded-public-suffix.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "adblock"),
    )

    assert source_items.index_payload[
        "valid_source_items_by_input_domain"
    ] == {}
    assert source_items.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ] == []
    assert source_items.item_records[0]["target_associations"][0][
        "excluded_from_sources"
    ] is True
    assert target_path.read_text(encoding="utf-8") == ""


def test_strict_psl_miss_is_invalid_and_never_rendered(tmp_path: Path) -> None:
    """Exclude a validly parsed host when it has no strict PSL match."""
    source_items = source_item_handoff(["example.invalid\n"], file_format="plain")
    target_path = tmp_path / "filtered" / "invalid-psl-target.txt"

    assert source_items.index_payload[
        "valid_source_items_by_input_domain"
    ] == {}
    assert source_items.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ] == []
    assert source_items.item_records[0]["target_associations"][0][
        "error_reason"
    ] == "no_strict_public_suffix_match"
    assert source_items.diagnostic_records[0]["reason"] == (
        "no_strict_public_suffix_match"
    )

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "plain"),
    )

    assert target_path.read_text(encoding="utf-8") == ""


def test_strict_psl_miss_adblock_rule_is_not_reemitted(tmp_path: Path) -> None:
    """Do not preserve an AdBlock rule whose concrete host misses the PSL."""
    source_items = source_item_handoff(
        ["||example.invalid^\n"], file_format="adblock"
    )
    target_path = tmp_path / "filtered" / "invalid-adblock-target.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "adblock"),
    )

    by_domain = source_items.index_payload["valid_source_items_by_input_domain"]
    assert isinstance(by_domain, dict) and not by_domain
    assert source_items.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ] == []
    association = source_items.item_records[0]["target_associations"][0]
    assert association["error_reason"] == "no_strict_public_suffix_match"
    assert source_items.diagnostic_records[0]["reason"] == (
        "no_strict_public_suffix_match"
    )
    assert target_path.read_text(encoding="utf-8") == ""


def test_adblock_output_preserves_valid_non_domain_rules_and_filters_bad_targets(
    tmp_path: Path,
) -> None:
    """Keep meaningful AdBlock rules while removing only unactionable domains."""
    target_path = tmp_path / "filtered" / "rules.txt"
    source_content = (
        "[Adblock Plus 2.0]\n"
        "||bad.example.com^\n"
        "@@||allowed.example.net^\n"
        "good.example.org##.sponsored\n"
        "/^tracker\\./\n"
        "##.global-ad\n"
        "||good.example.org^\n"
    )

    render_filtered_output(
        source_item_handoff(
            source_content.splitlines(keepends=True), file_format="adblock"
        ),
        ["example.com"],
        [],
        (target_path, "adblock"),
    )

    assert target_path.read_text(encoding="utf-8") == (
        "[Adblock Plus 2.0]\n"
        "@@||allowed.example.net^\n"
        "good.example.org##.sponsored\n"
        "/^tracker\\./\n"
        "##.global-ad\n"
        "||good.example.org^\n"
    )


def test_hosts_line_filters_only_unactionable_aliases(tmp_path: Path) -> None:
    """Preserve actionable hosts aliases when a line spans multiple roots."""
    target_path = tmp_path / "filtered" / "hosts.txt"

    render_filtered_output(
        source_item_handoff(
            ["0.0.0.0 bad.example.com good.example.org\n"],
            file_format="hosts",
        ),
        ["example.com"],
        [],
        (target_path, "hosts"),
    )

    assert target_path.read_text(encoding="utf-8") == "0.0.0.0 good.example.org\n"


def test_hosts_line_exclusion_removes_only_excluded_target_association(
    tmp_path: Path,
) -> None:
    """Keep eligible aliases from a hosts line with one excluded target."""
    source_items = source_item_handoff(
        ["0.0.0.0 blocked.example.com good.example.org\n"],
        file_format="hosts",
        excluded_hosts={"blocked.example.com"},
    )
    target_path = tmp_path / "partially-excluded-hosts.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "hosts"),
    )

    associations = source_items.item_records[0]["target_associations"]
    assert [(item["host"], item["excluded_from_sources"]) for item in associations] == [
        ("blocked.example.com", True),
        ("good.example.org", False),
    ]
    assert source_items.index_payload["valid_source_items_by_input_domain"] == {
        "good.example.org": [
            {
                "item_id": source_items.item_records[0]["item_id"],
                "association_id": associations[1]["association_id"],
            }
        ]
    }
    assert target_path.read_text(encoding="utf-8") == (
        "0.0.0.0 good.example.org\n"
    )


def test_hosts_line_separates_excluded_invalid_and_eligible_targets(
    tmp_path: Path,
) -> None:
    """Filter each multi-target association using its own exclusion and PSL result."""
    source_items = source_item_handoff(
        ["0.0.0.0 blocked.example.com bad.invalid good.example.org\n"],
        file_format="hosts",
        excluded_hosts={"blocked.example.com"},
    )
    target_path = tmp_path / "partially-valid-hosts.txt"

    render_filtered_output(
        source_items,
        [],
        [],
        (target_path, "hosts"),
    )

    associations = source_items.item_records[0]["target_associations"]
    assert [
        (
            association["host"],
            association["excluded_from_sources"],
            association["error_reason"],
        )
        for association in associations
    ] == [
        ("blocked.example.com", True, None),
        ("bad.invalid", False, "no_strict_public_suffix_match"),
        ("good.example.org", False, None),
    ]
    assert source_items.index_payload[
        "valid_source_items_by_input_domain"
    ] == {
        "good.example.org": [
            {
                "item_id": source_items.item_records[0]["item_id"],
                "association_id": associations[2]["association_id"],
            }
        ]
    }
    assert source_items.index_payload[
        "valid_source_items_without_extractable_registrable_domain"
    ] == []
    assert target_path.read_text(encoding="utf-8") == (
        "0.0.0.0 good.example.org\n"
    )


def test_source_corpus_counts_valid_lines_and_preserves_positions() -> None:
    """Source corpus counts valid lines and preserves positions."""
    items = source_item_handoff(
        ["! comment", "||ads.example.com^", "##.banner", "not a valid rule"],
        file_format="adblock",
    )
    assert items.retained_line_count == 2
    assert [record["source_line_number"] for record in items.item_records] == [2, 3]
    assert items.valid_source_hosts == {"ads.example.com"}
    assert items.diagnostic_records[0]["source_line_number"] == 4


@pytest.mark.parametrize(
    "source_case",
    [
        (["0.0.0.0 One.Example.com Two.Example.net # comment"], "hosts",
         {"two.example.net"}, ["one.example.com"]),
        (["server=/one.example.com/.two.example.net/bad.invalid/#"], "dnsmasq",
         {"one.example.com"}, ["two.example.net"]),
        (["DOMAIN,One.Example.com", "DOMAIN-SUFFIX,Two.Example.net"], "auto",
         set(), ["one.example.com", "two.example.net"]),
        (["One.Example.com", ".Two.Example.net"], "auto",
         set(), ["one.example.com", "two.example.net"]),
    ],
)
@pytest.mark.parametrize(
    "output_case",
    [("plain", "{}"), ("hosts", "0.0.0.0 {}"), ("adblock", "||{}^")],
)
def test_non_adblock_projection_matrix(
    tmp_path: Path,
    source_case: tuple[list[str], str, set[str], list[str]],
    output_case: tuple[str, str],
) -> None:
    """Project each source format into each configured output format."""
    lines, file_format, excluded, expected_hosts = source_case
    output_format, template = output_case
    items = source_item_handoff(lines, file_format=file_format, excluded_hosts=excluded)
    path = tmp_path / "filtered.txt"
    render_filtered_output(items, [], [], (path, output_format))
    assert path.read_text(encoding="utf-8").splitlines() == [
        template.format(host) for host in expected_hosts
    ]


@pytest.mark.parametrize(
    ("output_format", "expected"),
    [
        ("plain", "ads.example.com\n"),
        ("hosts", "0.0.0.0 ads.example.com\n"),
        ("adblock", "||ads.example.com/path\n  ||ADS.Example.COM^  \n"),
    ],
)
def test_simple_adblock_occurrence_projects_normalized_host_and_replays_raw_text(
    tmp_path: Path, output_format: str, expected: str,
) -> None:
    """Simple AdBlock occurrence projects normalized host and replays raw text."""
    items = source_item_handoff(
        ["||ads.example.com/path", "  ||ADS.Example.COM^  "], file_format="adblock"
    )
    path = tmp_path / "filtered.txt"
    render_filtered_output(items, [], [], (path, output_format))
    assert path.read_text(encoding="utf-8") == expected
