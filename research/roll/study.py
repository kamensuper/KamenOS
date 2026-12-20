"""Reproduce the roll study. Run main to export the finite search, sensitivity
table, solver checks, synthetic draws and figures. comparison draws the product
and model to scale and exports controlled changes to the winning design.
"""

import csv
import json
from dataclasses import replace
from fractions import Fraction
from itertools import product
from math import sqrt
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, Rectangle
import numpy as np

from design import SCENARIOS, catalogue, continuous, evaluate, frontier, inertia, loss_range
from dynamics import coast_space, coast_time, sample


OUT = Path('out')
TEAL = '#007468'
RUST = '#B94A27'
BLUE = '#203557'


def write_table(name, records):
    with (OUT / name).open('w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def record(row):
    return dict(**vars(row.design), usable_mm=row.usable, pull_N=float(row.pull),
                limit_N=float(row.gate), coast_mm=float(row.coast), roll_mg=float(row.mass),
                request_mm=float(row.request), input_mg=float(row.score), feasible=row.feasible)


def cross_check(roll):
    results = []
    for fill, speed, ratio in product([.0001, .05, .25, .5, .75, 1], [.15, .4, .6, .9], [.9, 1, 1.1]):
        start = sqrt(roll.core**2 + fill * (roll.outer**2 - roll.core**2)) / 1000
        duration, distance, empty = coast_time(roll, start, speed, ratio)
        spatial, bound = coast_space(roll, start, speed, ratio)
        results.append(dict(fill=fill, speed=speed, ratio=ratio, seconds=duration, empty=empty,
                            time_m=distance, space_m=spatial, bound_m=bound,
                            difference_m=abs(distance - spatial)))
    return results


def figures(rows, pareto, winner, switch):
    plt.rcParams.update({'font.size': 9, 'text.color': BLUE, 'axes.labelcolor': BLUE,
                         'axes.spines.top': False, 'axes.spines.right': False,
                         'axes.edgecolor': '#b0b8c2', 'axes.axisbelow': True})
    fig, axes = plt.subplots(1, 2, figsize=(7, 2.65), layout='constrained')
    for axis in axes:
        axis.grid(color='#e6e9ed')
    for data, color, label in [(rows, '#99b3c4', 'Feasible'), (pareto, TEAL, 'Nondominated'),
                               ([winner], RUST, 'Minimum')]:
        axes[0].scatter([float(row.coast / row.design.pitch) for row in data],
                        [float(row.score) for row in data], s=29 if data == [winner] else 12,
                        color=color, label=label)
    axes[0].set(xlabel='Overrun bound / pitch', ylabel='Input (mg/request)')
    axes[0].legend(frameon=False, fontsize=8, loc='center left')
    weights = np.linspace(0, 1, 200)
    for radius, color in [(44, BLUE), (48, RUST)]:
        row = next(item for item in rows if item.design.outer == radius and item.design.core == 16
                   and item.design.pitch == 80 and item.design.brake == 6 and item.design.gauge == 200)
        scores = float(row.mass / row.usable) * (float(row.request) + weights * float(row.coast))
        axes[1].plot(weights, scores, color=color, label=f'{radius} mm')
    axes[1].axvline(float(switch), linestyle=':', color=TEAL)
    axes[1].set(xlabel='Slack charge fraction', ylabel='Input (mg/request)')
    axes[1].legend(frameon=False, fontsize=8)
    fig.savefig(OUT / 'trade.pdf')
    plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(7, 2.5), layout='constrained')
    roll = winner.design
    radii = np.linspace(roll.core, roll.outer, 151)
    moments = inertia(roll.core, radii, np.pi)
    for axis in axes:
        axis.grid(color='#e6e9ed')
        axis.set_xlabel('Remaining radius (mm)')
    axes[0].plot(radii, 1.25 * (1.1 * roll.brake / radii + 6e-6 * moments / radii**2), color=TEAL)
    axes[0].axhline(float(winner.gate), color=RUST, linestyle='--', label='Safety limit')
    axes[0].set_ylabel('Pull envelope (N)')
    axes[0].legend(frameon=False, fontsize=8)
    for speed, color in [(0.4, BLUE), (0.6, TEAL), (0.8, RUST)]:
        coast = speed**2 * moments / (1800 * roll.brake * radii)
        axes[1].plot(radii, coast, color=color, label=f'{speed:.1f} m/s')
    axes[1].axhline(roll.pitch, color=BLUE, linestyle=':')
    axes[1].set_ylabel('Coast bound (mm)')
    axes[1].legend(frameon=False, fontsize=8)
    fig.savefig(OUT / 'physics.pdf')
    plt.close(fig)


def comparison(winner):
    """Tork 2465100 nominal dimensions (source in paper); no product score."""
    roll = winner.design
    reference_pitch = Fraction(381, 4)
    variants = [('winner', winner), ('pitch only', evaluate(replace(roll, pitch=reference_pitch))),
                *[(f'radius {radius}', evaluate(replace(roll, outer=radius)))
                  for radius in (44, 50, 52)],
                ('stronger brake', evaluate(replace(roll, brake=8)))]
    write_table('comparison.csv', [dict(case=label, **record(row), exact_mg=str(row.score))
                                   for label, row in variants])

    fig, axis = plt.subplots(figsize=(7.2, 3.55))
    fig.subplots_adjust(0, 0, 1, 1)
    axis.set(xlim=(-153, 445), ylim=(-81, 213), aspect='equal')
    axis.axis('off')
    for center, name, diameter, bore, width, pitch, color in [
            (128, 'Tork 2465100', 111.76, 41.91, 101.6, float(reference_pitch), BLUE),
            (-12, 'Catalogue winner', 2 * roll.outer, 2 * (roll.core - 1.4), 100, roll.pitch, TEAL)]:
        length = 4 * pitch
        axis.add_patch(Circle((-83, center), diameter / 2, facecolor=color, alpha=.10))
        axis.add_patch(Circle((-83, center), diameter / 2, fill=False, edgecolor=color))
        axis.add_patch(Circle((-83, center), bore / 2, facecolor='white', edgecolor=color))
        axis.text(-83, center + diameter / 2 + 11, f'Ø {diameter:g} mm', ha='center', color=color)
        axis.text(0, center + width / 2 + 14, name, color=color, weight='bold', fontsize=11)
        axis.text(length, center + width / 2 + 14, f'4 sheets  /  {length:g} mm', ha='right', color=color)
        bottom = center - width / 2
        axis.add_patch(Rectangle((0, bottom), 300, width, facecolor=color, alpha=.10))
        axis.add_patch(Rectangle((300, bottom), length - 300, width, facecolor='#f8ddd1'))
        axis.add_patch(Rectangle((0, bottom), length, width, fill=False, edgecolor=color))
        for index in range(1, 4):
            axis.vlines(index * pitch, bottom, bottom + width, color=color, linestyle=(0, (3, 2)), lw=1)
        axis.vlines(300, bottom, bottom + width, color=RUST, lw=1)
        axis.text(pitch / 2, center, f'{pitch:g} mm', ha='center', va='center', color=color, fontsize=8)
        axis.text(length + 9, center, f'+{length - 300:g} mm', va='center', color=RUST, weight='bold')
    fig.savefig(OUT / 'comparison.pdf')
    plt.close(fig)


def main():
    OUT.mkdir(exist_ok=True)
    all_rows = catalogue()
    rows = [row for row in all_rows if row.feasible]
    pareto = frontier(rows)
    winner = rows[0]
    lower, switch = loss_range(rows, winner)
    write_table('catalogue.csv', [dict(**record(row), pareto=row in pareto,
                                       exact_mg=str(row.score)) for row in all_rows])
    scenarios = []
    for label, brief in SCENARIOS.items():
        accepted = [row for row in catalogue(brief) if row.feasible]
        scenarios.append(dict(scenario=label, count=len(accepted), **record(accepted[0])))
    write_table('scenarios.csv', scenarios)
    relaxed = sorted(continuous(), key=lambda row: row.score)
    write_table('plateaus.csv', [record(row) for row in relaxed])
    checks = cross_check(winner.design)
    write_table('solvers.csv', checks)
    draws = [sample(winner.design, stress=stress) for stress in (False, True)]
    write_table('synthetic.csv', draws)
    figures(rows, pareto, winner, switch)
    comparison(winner)
    summary = dict(total=len(all_rows), feasible=len(rows), pareto=len(pareto),
                   winner=record(winner), runner=record(rows[1]), weight=[str(lower), str(switch)],
                   relaxed=record(relaxed[0]), accepted_plateaus=len(relaxed),
                   max_difference_m=max(check['difference_m'] for check in checks), draws=draws)
    with (OUT / 'summary.json').open('w') as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
