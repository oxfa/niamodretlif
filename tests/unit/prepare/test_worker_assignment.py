"""Prepare assignment balances registrable domains, their TLDs, and input domains."""

from collections import Counter

from pytest import LogCaptureFixture

from workflow_pipeline.prepare.assignment import WorkerAssignmentPlanner, WorkerPlanningInputs
from workflow_pipeline.prepare.models import (
    PreparedInputDomainPlan,
    PreparedManualRouting,
    PreparedRegistrableDomainPlan,
)


def _plans(input_counts: dict[str, int]) -> dict[str, PreparedRegistrableDomainPlan]:
    return {
        domain: PreparedRegistrableDomainPlan(
            registrable_domain=domain,
            input_domains={
                host: PreparedInputDomainPlan(host, PreparedManualRouting())
                for host in (f"input-{index}.{domain}" for index in range(count))
            },
        )
        for domain, count in input_counts.items()
    }


def test_assignment_keeps_oversized_group_and_balances_both_counts(
    caplog: LogCaptureFixture,
) -> None:
    """Keep the oversized group intact while limiting imbalance in both counts."""
    plans = _plans({"large.com": 11, **{f"other-{i}.com": 1 for i in range(11)}})
    with caplog.at_level("INFO"):
        assigned, input_counts = WorkerAssignmentPlanner().assign(
            planning_inputs=WorkerPlanningInputs(plans), worker_ids=["worker-1", "worker-2"]
        )

    assert [len(assigned[worker]) for worker in assigned] == [4, 8]
    assert input_counts == {"worker-1": 14, "worker-2": 8}
    assert assigned["worker-1"]["large.com"] is plans["large.com"]
    assert sum(map(len, assigned.values())) == len(plans)
    assert {domain for worker_plans in assigned.values() for domain in worker_plans} == set(plans)
    assert "largest_registrable_domain=large.com" in caplog.text
    assert "min_input_domains_at_even_registrable_count=16" in caplog.text


def test_assignment_distributes_common_and_rare_tlds_deterministically() -> None:
    """Distribute TLDs across Workers with stable results for different input orders."""
    planner = WorkerAssignmentPlanner()
    plans = _plans({
        **{f"com-{i}.com": 1 for i in range(8)},
        **{f"uk-{i}.co.uk": 1 for i in range(4)},
        **{f"net-{i}.net": 1 for i in range(4)},
        "single.org": 1,
    })
    workers = [f"worker-{i}" for i in range(1, 5)]
    assigned, input_counts = planner.assign(
        planning_inputs=WorkerPlanningInputs(plans), worker_ids=workers
    )
    assert (assigned, input_counts) == planner.assign(
        planning_inputs=WorkerPlanningInputs(dict(reversed(list(plans.items())))),
        worker_ids=list(reversed(workers)),
    )

    assert sorted(input_counts.values()) == [4, 4, 4, 5]
    for domains in assigned.values():
        tlds = Counter(domain.rsplit(".", 1)[-1] for domain in domains)
        assert tlds["com"] == 2
        assert tlds["uk"] == 1
        assert tlds["net"] == 1
    occurrences = Counter(domain for domains in assigned.values() for domain in domains)
    assert occurrences["single.org"] == 1


def test_assignment_accounts_for_multiple_oversized_groups_in_a_rare_tld() -> None:
    """Place both oversized groups and bound the resulting count deviations."""
    plans = _plans({
        "large.org": 12,
        "medium.org": 9,
        **{f"small-{i}.net": 1 for i in range(19)},
    })
    assigned, input_counts = WorkerAssignmentPlanner().assign(
        planning_inputs=WorkerPlanningInputs(plans), worker_ids=["worker-1", "worker-2", "worker-3"]
    )

    assert assigned["worker-1"]["large.org"] is plans["large.org"]
    assert assigned["worker-2"]["medium.org"] is plans["medium.org"]
    assert all(abs(len(domains) - 7) <= 2 for domains in assigned.values())
    assert all(abs(count * 3 - 40) <= 13 for count in input_counts.values())
    assert sum(map(len, assigned.values())) == len(plans)
    assert sum(input_counts.values()) == 40


def test_assignment_preserves_empty_worker_slots() -> None:
    """Keep every configured Worker slot when fewer registrable domains are available."""
    assigned, input_counts = WorkerAssignmentPlanner().assign(
        planning_inputs=WorkerPlanningInputs(_plans({"single.com": 2})),
        worker_ids=["worker-1", "worker-2", "worker-3"],
    )
    assert list(assigned["worker-1"]) == ["single.com"]
    assert assigned["worker-2"] == assigned["worker-3"] == {}
    assert input_counts == {"worker-1": 2}
