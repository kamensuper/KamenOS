"""Independent SI simulations for roll researchers. coast_time integrates the
moving boundary in time; coast_space solves a scalar quadrature. sample uses
Gauss integration with vectorized bisection for a synthetic stress test.
"""

import math

import numpy as np
from scipy.integrate import quad, solve_ivp
from scipy.optimize import brentq


def parameters(roll):
    core = roll.core / 1000
    thickness = roll.gauge / 1e6
    density = math.pi * (0.000012 * roll.gauge) / (2 * thickness)
    offset = 0.0006 * roll.core * core**2 - density * core**4
    return core, thickness, density, offset


def coast_time(roll, start, speed, ratio, tolerance=1e-10):
    core, thickness, density, offset = parameters(roll)
    drag = ratio * roll.brake / 1000

    def rate(time, state):
        radius, spin, _ = state
        return (-thickness * spin / (2 * math.pi), -drag / (density * radius**4 + offset),
                radius * spin)

    def stopped(time, state):
        return state[1]

    def empty(time, state):
        return state[0] - core

    stopped.terminal = empty.terminal = True
    upper = (density * start**4 + offset) * speed / (start * drag)
    sol = solve_ivp(rate, (0, 1.01 * upper), (start, speed / start, 0),
                    rtol=tolerance, atol=tolerance * 1e-3, events=(stopped, empty))
    if sol.status != 1:
        raise RuntimeError(sol.message)
    return sol.t[-1], sol.y[2, -1], bool(sol.t_events[1].size)


def coast_space(roll, start, speed, ratio):
    core, thickness, density, offset = parameters(roll)
    drag = ratio * roll.brake / 1000
    remaining = math.pi * (start**2 - core**2) / thickness
    bound = (density * start**4 + offset) * speed**2 / (2 * drag * start)

    def residual(distance):
        def rate(position):
            radius = math.sqrt(start**2 - thickness * position / math.pi)
            return 2 * drag / (radius * (density * radius**4 + offset))

        return (speed / start)**2 - quad(rate, 0, distance, epsrel=1e-12)[0]

    stop = min(remaining, bound)
    if residual(stop) < 0:
        stop = brentq(residual, 0, stop, xtol=1e-14)
    return stop, bound


def sample(roll, size=65536, seed=60421, stress=False):
    draws = np.random.default_rng(seed).random((6, size))
    fill, humid, wrap, friction, release, drive = draws
    speed = 0.15 + (0.75 if stress else 0.45) * release
    ratio = 0.9 + 0.2 * friction
    core, thickness, density, offset = parameters(roll)
    radius = np.sqrt(core**2 + fill * ((roll.outer / 1000)**2 - core**2))
    moment = density * radius**4 + offset
    drag = roll.brake * ratio / 1000
    accel = 0.5 + 5.3 * drive + thickness * speed**2 / (2 * math.pi * radius**2)
    gain = np.exp((0.06 + 0.08 * humid) * wrap * math.pi / 2)
    tension = gain * (drag / radius + accel * moment / radius**2)
    line = 0.006 * roll.gauge * (1 - (0.5 if stress else 0.25) * humid)
    bound = moment * speed**2 / (2 * drag * radius)
    lower = np.zeros_like(radius)
    upper = np.minimum(bound, math.pi * (radius**2 - core**2) / thickness)
    nodes, weights = np.polynomial.legendre.leggauss(4)
    for _ in range(32):
        distance = (lower + upper) / 2
        integral = np.zeros_like(radius)
        for node, weight in zip(nodes, weights):
            local = np.sqrt(radius**2 - thickness * distance * (node + 1) / (2 * math.pi))
            integral += weight / (local * (density * local**4 + offset))
        moving = drag * distance * integral < (speed / radius)**2
        lower = np.where(moving, distance, lower)
        upper = np.where(moving, upper, distance)
    drift = 500 * (lower + upper)
    return dict(stress=stress, samples=size, seed=seed, mean_mm=drift.mean(),
                p95_mm=np.quantile(drift, .95), p95_N=np.quantile(tension, .95),
                over=int(np.sum(drift > roll.pitch)), unsafe=int(np.sum(1.2 * tension > line)),
                breaks=int(np.sum(tension > line)))
