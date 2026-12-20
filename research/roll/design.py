"""Exact design audit for the paper. Design uses mm, µm and mN m; evaluate
returns worst-case envelopes and a mass score. continuous relaxes two controls.
Every engineering coefficient is a scenario assumption, not a measurement.
"""

from dataclasses import dataclass
from fractions import Fraction
from itertools import product
from math import ceil, pi, sqrt


CORES = (16, 20, 24)
RADII = range(44, 77, 4)
GAUGES = (200, 250, 300)
PITCHES = (80, 90, 100, 110, 120)
BRAKES = range(4, 17, 2)
PI0 = Fraction(3927, 1250)


@dataclass(frozen=True)
class Design:
    core: int
    outer: float
    gauge: int
    pitch: int
    brake: float


@dataclass(frozen=True)
class Brief:
    loss: Fraction = Fraction(1, 4)
    speed: Fraction = Fraction(3, 5)
    wet_retention: Fraction = Fraction(3, 4)
    guide: Fraction = Fraction(5, 4)
    comfort: Fraction = Fraction(11, 10)
    coast_limit: Fraction = Fraction(1)
    minimum: int = 24000
    low: int = 180
    high: int = 480
    circle: Fraction = PI0


@dataclass(frozen=True)
class Result:
    design: Design
    usable: int
    pull: Fraction
    gate: Fraction
    coast: Fraction
    mass: Fraction
    request: Fraction
    score: Fraction
    feasible: bool

    def objectives(self):
        return (self.score, self.pull / self.gate, self.coast / self.design.pitch,
                self.request / self.design.pitch)


def mean_request(pitch, low, high):
    area = sum(max(0, high - max(low, index * pitch))
               for index in range(ceil(Fraction(high, pitch))))
    return Fraction(pitch * area, high - low)


def inertia(core, radius, circle=PI0):
    return 600 * core**3 + 6 * circle * (radius**4 - core**4)


def gate(gauge, brief):
    return min(brief.comfort, Fraction(gauge, 200) * brief.wet_retention)


def evaluate(roll, brief=Brief(), *, sheets=None):
    core, outer, gauge = roll.core, roll.outer, roll.gauge
    length = 1000 * brief.circle * (outer**2 - core**2) / gauge
    usable = int(length // roll.pitch if sheets is None else sheets) * roll.pitch
    mass = 600 * core + Fraction(3 * gauge, 250) * length
    endpoints = [(radius, inertia(core, radius, brief.circle)) for radius in (core, outer)]
    pull = brief.guide * max((Fraction(11, 10) * roll.brake +
                              Fraction(6, 1000000) * moment / radius) / radius
                             for radius, moment in endpoints)
    coast = brief.speed**2 * max(moment / radius for radius, moment in endpoints) / (1800 * roll.brake)
    request = mean_request(roll.pitch, brief.low, brief.high)
    limit = gate(gauge, brief)
    feasible = (6 * gauge <= 1650 and usable >= brief.minimum and pull <= limit
                and coast <= roll.pitch * brief.coast_limit and 6 * roll.pitch >= brief.high)
    return Result(roll, usable, pull, limit, coast, mass, request,
                  mass * (request + brief.loss * coast) / usable, feasible)


def catalogue(brief=Brief()):
    cases = product(CORES, RADII, GAUGES, PITCHES, BRAKES)
    return sorted((evaluate(Design(*case), brief) for case in cases), key=lambda row: row.score)


def frontier(feasible):
    objectives = [row.objectives() for row in feasible]
    return [row for row, target in zip(feasible, objectives)
            if not any(other != target and all(left <= right for left, right in zip(other, target))
                       for other in objectives)]


def loss_range(rows, winner):
    """Intersect affine comparisons to find the weight interval of optimality."""
    lower, upper = Fraction(0), Fraction(1)
    base = winner.mass * winner.request / winner.usable
    slope = winner.mass * winner.coast / winner.usable
    for row in rows:
        change = slope - row.mass * row.coast / row.usable
        gap = row.mass * row.request / row.usable - base
        if change > 0:
            upper = min(upper, gap / change)
        elif change < 0:
            lower = max(lower, gap / change)
        elif gap < 0:
            raise ValueError('Dominated for all weights')
    return lower, upper


def continuous():
    """Float evaluation of the plateau theorem, retaining the catalogue stocks.

    Test the left end of each constant-sheet-count interval at maximal brake.
    The count is passed explicitly to avoid flooring a rounded square root.
    """
    brief = Brief()
    for core, gauge, pitch in product(CORES, GAUGES, PITCHES):
        if 6 * gauge > 1650:
            continue
        per_sheet = gauge * pitch / (1000 * PI0)
        first = max(ceil(Fraction(brief.minimum, pitch)), (44**2 - core**2) // per_sheet)
        last = (76**2 - core**2) // per_sheet
        for count in range(first, last + 1):
            outer = max(44., sqrt(core**2 + count * per_sheet))
            bound = float(gate(gauge, brief) / brief.guide)
            ceiling = min((bound * radius - 6e-6 * float(inertia(core, radius)) / radius) / 1.1
                          for radius in (core, outer))
            brake = min(16., ceiling)
            if brake < 4:
                continue
            row = evaluate(Design(core, outer, gauge, pitch, brake), sheets=count)
            if row.coast <= pitch and row.pull <= row.gate + 1e-12:
                yield row


SCENARIOS = {
    'catalogue': Brief(),
    'no slack discarded': Brief(loss=Fraction(0)),
    'all slack discarded': Brief(loss=Fraction(1)),
    'slow release': Brief(speed=Fraction(2, 5)),
    'fast release': Brief(speed=Fraction(4, 5)),
    'weaker wet line': Brief(wet_retention=Fraction(1, 2)),
    'no guide': Brief(guide=Fraction(1)),
    'lighter pull': Brief(comfort=Fraction(1, 2)),
    'half-sheet limit': Brief(coast_limit=Fraction(1, 2)),
    'more capacity': Brief(minimum=40000),
    'short requests': Brief(low=140, high=350),
    'machine pi': Brief(circle=Fraction.from_float(pi)),
}
