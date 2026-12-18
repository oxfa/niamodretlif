"""Verify source occurrence provenance and the Prepare-to-Aggregate corpus."""

import json

import pytest

from tests.support.handoff_test_support import prepared_source_fixture
from workflow_pipeline.prepare.models import PreparedSources
from workflow_pipeline.prepare.source_items import (
    SourceItemHandoff,
    validate_source_records,
)
from workflow_pipeline.prepare.sources.jobs import SourceJob
from workflow_pipeline.prepare.sources.parser import (
    DomainListParser,
    InputFileFormat,
    ParsedSourceItem,
)

_BY_INPUT_DOMAIN = "valid_source_items_by_input_domain"


def _build(
    sources: list[tuple[str, str, str]], *, excluded: set[str] | None = None
) -> SourceItemHandoff:
    parser = DomainListParser()
    jobs = {
        source_id: SourceJob(
            source_id=source_id,
            input_label=source_id,
            output_stem=source_id,
            lines=content.splitlines(keepends=True),
            config={},
        )
        for source_id, content, _ in sources
    }
    return SourceItemHandoff.build(
        prepared_inputs=prepared_source_fixture(
            config={},
            sources=PreparedSources(
                jobs_by_id=jobs,
                parsed_files={
                    source_id: parser.parse_source_file(
                        jobs[source_id].lines,
                        source_name=source_id,
                        forced_format=file_format,
                    )
                    for source_id, _, file_format in sources
                },
            ),
            excluded_hosts=excluded or set(),
        ),
    )


def _restore(handoff, records=None, metadata=None, diagnostics=None, excluded=None):
    sources = handoff.index_payload["sources"] if metadata is None else metadata
    records = list(handoff.item_records) if records is None else records
    diagnostics = list(handoff.diagnostic_records) if diagnostics is None else diagnostics
    validate_source_records(sources, records, diagnostics)
    restored = SourceItemHandoff.from_records(
        sources=sources, records=records, diagnostics=diagnostics,
    )
    return restored if excluded is None else restored.replay(excluded)


def test_input_index_and_loaded_corpus_use_physical_order() -> None:
    """Input index and loaded corpus use physical order."""
    aliases = "0.0.0.0 " + " ".join(["ads.example.com"] * 10 + ["cdn.example.com"])
    handoff = _build(
        [
            (
                "z-first",
                f"\n{aliases}\n" + "\n" * 7 + "0.0.0.0 ads.example.com\n",
                "hosts",
            ),
            ("a-second", "ads.example.com\n", "plain"),
        ]
    )
    index = handoff.index_payload[_BY_INPUT_DOMAIN]
    assert list(index) == ["ads.example.com", "cdn.example.com"]
    assert index["ads.example.com"] == [
        *[
            {"item_id": "z-first:2", "association_id": f"z-first:2:target:{ordinal}"}
            for ordinal in range(1, 11)
        ],
        {"item_id": "z-first:10", "association_id": "z-first:10:target:1"},
        {"item_id": "a-second:1", "association_id": "a-second:1:target:1"},
    ]
    assert index["cdn.example.com"] == [
        {"item_id": "z-first:2", "association_id": "z-first:2:target:11"}
    ]

    restored = _restore(handoff, records=list(reversed(handoff.item_records)), excluded=set())
    assert [item["item_id"] for item in restored.item_records] == [
        "z-first:2",
        "z-first:10",
        "a-second:1",
    ]
    assert restored.index_payload == handoff.index_payload


@pytest.mark.parametrize("ordinal", [False, 0.0, "0", -1])
def test_source_metadata_requires_integer_ordinals(ordinal):
    """Verify source metadata requires integer ordinals."""
    handoff = _build([("source", "ads.example.com\n", "plain")])
    metadata = [{**handoff.index_payload["sources"][0], "source_ordinal": ordinal}]
    with pytest.raises(ValueError, match="invalid source metadata"):
        _restore(handoff, metadata=metadata)


def test_source_metadata_rejects_repeated_source_ids_without_occurrences():
    """Verify source metadata rejects repeated source ids without occurrences."""
    handoff = _build([("first", "", "plain"), ("second", "", "plain")])
    metadata = handoff.index_payload["sources"]
    metadata[1]["source_id"] = metadata[0]["source_id"]
    with pytest.raises(ValueError, match="duplicate source ID: first"):
        _restore(handoff, metadata=metadata)


@pytest.mark.parametrize("line", ["bad\nline", "bad\rline"])
def test_source_record_rejects_embedded_line_boundaries(line):
    """Verify source record rejects embedded line boundaries."""
    handoff = _build([("source", "ads.example.com\n", "plain")])
    records = [{**handoff.item_records[0], "original_text": line}]
    with pytest.raises(ValueError, match="original text must be one physical line"):
        _restore(handoff, records=records)


def test_corpus_preserves_line_text_and_counts_only_retained_occurrences() -> None:
    """Corpus preserves line text and counts only retained occurrences."""
    handoff = _build(
        [
            (
                "hosts",
                "##.ignored\u2028 0.0.0.0 keep.example.com bad.invalid # note  \r\n",
                "hosts",
            ),
            ("plain", "bad.invalid\nblocked.example.com\nco.uk\n", "plain"),
            (
                "adblock",
                "[Adblock Plus 2.0]\x85  ||AdS.Example.COM^ \n##.banner\n",
                "adblock",
            ),
        ],
        excluded={"blocked.example.com"},
    )
    assert handoff.retained_line_count == 6
    assert handoff.valid_source_hosts == {
        "keep.example.com",
        "blocked.example.com",
        "co.uk",
        "ads.example.com",
    }
    assert handoff.item_records[0]["source_line_number"] == 2
    assert (
        handoff.item_records[0]["original_text"]
        == " 0.0.0.0 keep.example.com bad.invalid # note  "
    )
    assert [record["original_text"] for record in handoff.diagnostic_records] == [
        " 0.0.0.0 keep.example.com bad.invalid # note  ",
        "bad.invalid",
    ]


def test_semantic_load_retains_each_reparsed_item_for_conversion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Semantic load retains each reparsed item for conversion."""
    handoff = _build(
        [("adblock", "  ||AdS.Example.COM^ \n||ads.example.com/a\n", "adblock")]
    )
    parse_source_item = DomainListParser.parse_source_item
    calls: list[str] = []

    def observe(
        parser: DomainListParser, text: str, *, file_format: InputFileFormat
    ) -> ParsedSourceItem | None:
        calls.append(text)
        return parse_source_item(parser, text, file_format=file_format)

    monkeypatch.setattr(DomainListParser, "parse_source_item", observe)
    loaded = _restore(handoff, excluded=set())
    assert calls == ["  ||AdS.Example.COM^ ", "||ads.example.com/a"]
    assert [
        item.is_simple_positive_adblock_rule
        for item in loaded.parsed_items_by_id.values()
    ] == [True, False]


@pytest.mark.parametrize(
    ("changed_fact", "diagnostic"),
    [
        ("order", "target associations do not match"),
        ("registrable_domain", "target associations do not match"),
        ("stale-exclusion", "exclusion decision does not match"),
        ("reintroduced-target", "exclusion decision does not match"),
        ("target-diagnostic", "target errors do not match target diagnostics"),
    ],
)
def test_semantic_load_rejects_inconsistent_carried_facts(
    changed_fact: str, diagnostic: str,
) -> None:
    """Semantic load rejects inconsistent carried facts."""
    handoff = _build(
        [
            (
                "source",
                "0.0.0.0 ads.example.com blocked.example.com bad.invalid\n",
                "hosts",
            )
        ],
        excluded={"blocked.example.com"},
    )
    item = json.loads(json.dumps(handoff.item_records[0]))
    diagnostics = list(handoff.diagnostic_records)
    associations = item["target_associations"]
    excluded = {"blocked.example.com"}
    if changed_fact == "order":
        associations.reverse()
    elif changed_fact == "registrable_domain":
        associations[0]["registrable_domain"] = "different.example.net"
    elif changed_fact == "stale-exclusion":
        excluded = set()
    elif changed_fact == "reintroduced-target":
        excluded_association = next(
            association for association in associations if association["host"] in excluded
        )
        excluded_association["excluded_from_sources"] = False
    else:
        diagnostics = []
    _restore(handoff, records=[item], diagnostics=diagnostics)
    with pytest.raises(ValueError, match=diagnostic):
        _restore(handoff, records=[item], diagnostics=diagnostics, excluded=excluded)
