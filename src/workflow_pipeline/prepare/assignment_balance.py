"""Balance indivisible registrable-domain assignments across Workers."""

from collections import Counter, defaultdict, deque
from heapq import heapify, heappop, heappush


def balance_registrable_domains(
    input_counts: dict[str, int], worker_count: int,
) -> list[list[str]]:
    """Return registrable domains for each Worker in stable Worker order."""
    domain_count = len(input_counts)
    input_count = sum(input_counts.values())
    ordered = sorted(input_counts, key=lambda domain: (-input_counts[domain], domain))
    tlds = {domain: domain.rsplit(".", 1)[-1] for domain in ordered}
    # Reserve groups whose extra inputs exceed the per-Worker average on
    # separate Workers. There are fewer such groups than Workers.
    oversized = [
        domain for domain in ordered
        if (input_counts[domain] - 1) * worker_count > input_count - domain_count
    ]
    extra_inputs = [
        input_counts[domain] - 1 for domain in oversized
    ] + [0] * (worker_count - len(oversized))

    even_count, remainder = divmod(domain_count, worker_count)
    even_targets = [even_count + (worker < remainder) for worker in range(worker_count)]
    targets = (
        _balanced_targets(domain_count, input_count, extra_inputs)
        if oversized else even_targets
    )
    assignment = _place_domains(ordered, oversized, input_counts, tlds, targets)
    if targets == even_targets:
        return assignment
    even_assignment = _place_domains(ordered, oversized, input_counts, tlds, even_targets)
    return min(
        (assignment, even_assignment),
        key=lambda candidate: _deviation(
            candidate, input_counts, domain_count, input_count
        ),
    )


def _balanced_targets(domain_count: int, input_count: int, extra_inputs: list[int]) -> list[int]:
    """Minimize relative deviation forced by the oversized groups."""
    targets, limits = _balanced_target_bounds(domain_count, input_count, extra_inputs)
    available = [
        (count, worker)
        for worker, count in enumerate(targets) if count < limits[worker]
    ]
    heapify(available)
    for _ in range(domain_count - sum(targets)):
        count, worker = heappop(available)
        targets[worker] = count + 1
        if targets[worker] < limits[worker]:
            heappush(available, (targets[worker], worker))
    return targets


def _balanced_target_bounds(
    domain_count: int, input_count: int, extra_inputs: list[int],
) -> tuple[list[int], list[int]]:
    """Find the narrowest feasible bounds on the Worker targets."""
    worker_count = len(extra_inputs)
    scale = domain_count * input_count
    domain_scale = worker_count * input_count
    input_scale = worker_count * domain_count
    unreserved_extras = input_count - domain_count - sum(extra_inputs)

    def bounds(deviation: int) -> tuple[list[int], list[int]]:
        # All Workers have a registrable-domain range around the mean. A
        # reserved group also imposes a minimum input count for each target.
        minimum = max(0, (scale - deviation + domain_scale - 1) // domain_scale)
        maximum = (scale + deviation) // domain_scale
        input_minimum = (scale - deviation + input_scale - 1) // input_scale
        input_limit = (scale + deviation) // input_scale
        lower = [
            max(minimum, int(extra > 0), input_minimum - extra - unreserved_extras)
            for extra in extra_inputs
        ]
        upper = [min(maximum, input_limit - extra) for extra in extra_inputs]
        return lower, upper

    low, high = 0, worker_count * scale
    while low < high:
        trial = (low + high) // 2
        lower, upper = bounds(trial)
        if (
            sum(lower) <= domain_count <= sum(upper)
            and all(start <= limit for start, limit in zip(lower, upper, strict=True))
        ):
            high = trial
        else:
            low = trial + 1

    return bounds(low)


def _place_domains(
    ordered: list[str], oversized: list[str], input_counts: dict[str, int],
    tlds: dict[str, str], targets: list[int],
) -> list[list[str]]:
    assigned = [[domain] for domain in oversized] + [
        [] for _ in range(len(targets) - len(oversized))
    ]
    pending = ordered[len(oversized):]
    remaining = [target - len(domains) for target, domains in zip(targets, assigned, strict=True)]
    quotas = _proportional_quotas(Counter(tlds[domain] for domain in pending), remaining)

    # Each unfilled slot needs at least one input. Count this minimum up front
    # and give the next group to the eligible Worker with the lightest total.
    projected = [
        target + sum(input_counts[domain] - 1 for domain in domains)
        for target, domains in zip(targets, assigned, strict=True)
    ]
    for domain in pending:
        quota = quotas[tlds[domain]]
        worker = min(
            (worker for worker, slots in enumerate(quota) if slots),
            key=lambda worker: (projected[worker], worker),
        )
        assigned[worker].append(domain)
        projected[worker] += input_counts[domain] - 1
        quota[worker] -= 1
    return assigned


_QuotaNode = int | str
_QuotaCapacity = dict[_QuotaNode, dict[_QuotaNode, int]]
_QUOTA_SOURCE, _QUOTA_SINK = -1, -2


def _proportional_quotas(
    tld_counts: Counter[str], remaining: list[int],
) -> dict[str, list[int]]:
    """Round proportional TLD shares while preserving TLD and Worker totals."""
    if not tld_counts:
        return {}

    total = sum(remaining)
    capacity: _QuotaCapacity = defaultdict(dict)

    def add_edge(start: _QuotaNode, end: _QuotaNode, limit: int) -> None:
        capacity[start][end] = limit
        capacity[end][start] = 0

    quotas: dict[str, list[int]] = {}
    spare = remaining.copy()
    for tld, count in sorted(tld_counts.items()):
        shares = [divmod(count * target, total) for target in remaining]
        quotas[tld] = [whole for whole, _ in shares]
        add_edge(_QUOTA_SOURCE, tld, count - sum(quotas[tld]))
        # Try the largest fractional shares first. An augmenting path may
        # still round a smaller share up to satisfy both sets of totals.
        for worker, (whole, fractional) in sorted(
            enumerate(shares), key=lambda entry: (-entry[1][1], entry[0]),
        ):
            spare[worker] -= whole
            if fractional:
                add_edge(tld, worker, 1)
    for worker, slots in enumerate(spare):
        add_edge(worker, _QUOTA_SINK, slots)

    _allocate_quota_remainders(capacity, sum(spare))
    return {
        tld: [slots + capacity[worker].get(tld, 0) for worker, slots in enumerate(quota)]
        for tld, quota in quotas.items()
    }


def _allocate_quota_remainders(capacity: _QuotaCapacity, slots_to_fill: int) -> None:
    """Fill the remaining Worker slots through the residual quota graph."""
    # Each extra slot follows a path from a TLD to a Worker. Reverse edges
    # allow earlier round-ups to move so every required slot can be filled.
    for _ in range(slots_to_fill):
        parents: dict[_QuotaNode, _QuotaNode] = {_QUOTA_SOURCE: _QUOTA_SOURCE}
        queue: deque[_QuotaNode] = deque([_QUOTA_SOURCE])
        while queue and _QUOTA_SINK not in parents:
            node = queue.popleft()
            for neighbor, slots in capacity[node].items():
                if slots and neighbor not in parents:
                    parents[neighbor] = node
                    queue.append(neighbor)
        if _QUOTA_SINK not in parents:
            raise RuntimeError("could not round proportional TLD quotas")

        node: _QuotaNode = _QUOTA_SINK
        while node != _QUOTA_SOURCE:
            parent = parents[node]
            capacity[parent][node] -= 1
            capacity[node][parent] += 1
            node = parent


def _deviation(
    assignment: list[list[str]], input_counts: dict[str, int],
    domain_count: int, input_count: int,
) -> tuple[int, int]:
    """Compare worst relative deviation, then total deviation, using integers."""
    worker_count = len(assignment)
    errors = []
    for domains in assignment:
        inputs = sum(input_counts[domain] for domain in domains)
        errors.extend((
            abs(len(domains) * worker_count - domain_count) * input_count,
            abs(inputs * worker_count - input_count) * domain_count,
        ))
    return max(errors), sum(errors)
