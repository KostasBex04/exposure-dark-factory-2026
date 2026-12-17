from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import groupby

from planning import set_bits


class CoverageHistory:
    """Advisory membership at each range change for the installed version buckets."""

    def __init__(self, advisories, boundaries, buckets, scan_phases):
        bound_positions = {bound: bisect_left(buckets, i + 1) for i, bound in enumerate(boundaries)}
        revisions = sorted((moment, index, ranges)
                           for index, advisory in enumerate(advisories)
                           for moment, ranges, _, _ in advisory.revisions)
        self.frames = {bucket: [] for bucket in buckets}
        self.days = []
        self.projections = {}
        self.frame_count = 0
        covered = [0] * len(buckets)
        advisory_versions = [0] * len(advisories)
        range_masks = {}
        for day, revisions_on_day in groupby(revisions, key=lambda row: row[0][0]):
            self.days.append(day)
            changes = list(revisions_on_day)
            start = 0
            for end in (*scan_phases.get(day, ()), len(changes)):
                opened, closed = defaultdict(int), defaultdict(int)
                originals, closed_versions = {}, defaultdict(int)
                for _, advisory, ranges in changes[start:end]:
                    previous = advisory_versions[advisory]
                    originals.setdefault(advisory, previous)
                    if ranges not in range_masks:
                        mask = 0
                        for lower, upper in ranges:
                            first = 0 if lower is None else bound_positions[lower]
                            stop = len(buckets) if upper is None else bound_positions[upper]
                            mask |= (1 << stop) - (1 << first)
                        range_masks[ranges] = mask
                    current = range_masks[ranges]
                    closed_versions[advisory] |= previous & ~current
                    advisory_versions[advisory] = current
                start = end

                for advisory, previous in originals.items():
                    bit = 1 << advisory
                    removed = closed_versions[advisory]
                    added = advisory_versions[advisory] & (~previous | removed)
                    if removed:
                        closed[removed] |= bit
                    if added:
                        opened[added] |= bit

                # Group advisories whose range changes affect the same version
                # buckets. Retain intermediate closures even when a later
                # revision in the batch reopens the advisory on the same day.
                openings = version_deltas(opened, len(buckets))
                closures = version_deltas(closed, len(buckets))
                adding = removing = 0
                for index, bucket in enumerate(buckets):
                    adding ^= openings[index]
                    removing ^= closures[index]
                    if adding or removing:
                        covered[index] = (covered[index] & ~removing) | adding
                        self.frames[bucket].append(((day, end), covered[index], removing))
                        self.frame_count += 1

    def opening_masks(self, history, day):
        # A scan history and the included revision days fully determine the
        # opening dates. Deadlines and risk are evaluated on the requested day.
        key = history, bisect_right(self.days, day)
        if key not in self.projections:
            if len(self.projections) >= 512:
                self.projections.clear()
            self.projections[key] = self.project(history, day)
        return self.projections[key]

    def project(self, history, day):
        openings = {}
        covered = 0

        def transition(event_day, current, closed):
            nonlocal covered
            if closed & covered:
                for opened_day, mask in tuple(openings.items()):
                    survivors = mask & ~closed
                    if survivors:
                        openings[opened_day] = survivors
                    else:
                        del openings[opened_day]
            started = current & (~covered | closed)
            if started:
                openings[event_day] = openings.get(event_day, 0) | started
            covered = current

        for i in range(len(history) - 1, -1, -1):
            scan_day, phase, bucket = history[i]
            end = history[i - 1][:2] if i else (day + 1, -1)
            frames = self.frames[bucket]
            first = bisect_right(frames, (scan_day, phase), key=frame_moment)
            stop = bisect_right(frames, end, key=frame_moment)
            scanned = frames[first - 1][1] if first else 0
            transition(scan_day, scanned, covered & ~scanned)
            for (event_day, _), current, closed in frames[first:stop]:
                transition(event_day, current, closed)
        return tuple(openings.items())


def frame_moment(frame):
    return frame[0]


def version_deltas(changes, bucket_count):
    """Transpose a version mask into advisory toggles at its interval endpoints."""
    deltas = [0] * (bucket_count + 1)
    for version_mask, advisories in changes.items():
        for boundary in set_bits(version_mask ^ (version_mask << 1)):
            deltas[boundary] ^= advisories
    return deltas


def summarize_package(advisories, coverage, groups, day, cutoff):
    deadlines, weights = defaultdict(int), defaultdict(int)
    positions = {}
    exploited_mask = 0
    for index, advisory in enumerate(advisories):
        if advisory.published_day > day:
            continue
        bit = 1 << index
        severity, grace = advisory.terms_at(day)
        exploited = advisory.exploited_at(day, cutoff)
        weight = severity * (10 if exploited else 1)
        deadlines[grace] |= bit
        weights[weight] |= bit
        if exploited:
            exploited_mask |= bit
        positions[advisory.advisory_id] = bit, weight

    count = late = exploited = risk = 0
    for history, group in groups:
        opened_mask = overdue_mask = 0
        for opened_day, mask in coverage.opening_masks(history, day):
            opened_mask |= mask
            for grace, deadline_mask in deadlines.items():
                if day > opened_day + grace:
                    overdue_mask |= mask & deadline_mask
        count += opened_mask.bit_count() * group.size
        exploited += (opened_mask & exploited_mask).bit_count() * group.size
        late += overdue_mask.bit_count() * group.size
        for weight, mask in weights.items():
            base = (opened_mask & mask).bit_count()
            overdue = (overdue_mask & mask).bit_count()
            risk += (base + overdue * 4) * weight * group.criticality
        for advisory_id, accepted_count in group.accepted_counts.items():
            bit, weight = positions[advisory_id]
            if bit & opened_mask:
                overdue = bool(bit & overdue_mask)
                late -= accepted_count * overdue
                risk -= group.accepted_criticality[advisory_id] * weight * (5 if overdue else 1)
    return count, late, exploited, risk
