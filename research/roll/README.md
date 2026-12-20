# Roll geometry: reproduction guide

This standalone study does not modify the OS or its build. It asks which braked roll uses the least material **under a declared service brief**. The nominal catalogue answer is 48 mm full radius, 16 mm core radius, 200 µm packed thickness, 80 mm sheet pitch and 6 mN·m brake. It is not a measured product recommendation. Read `paper.tex` (or `out/paper.pdf` in the release archive) for the assumptions and limitations.

## What changes compared with a conventional roll?

Every candidate is a cylinder. Appendix A compares the end view and four sheets to one commercial example, not an industry average. It also shows how **changing only the radius from 48 to 50 mm beats the catalogue winner**. The 4 mm grid skips 50 mm. `Roll.margin` proves the original feasible rivals cost over 11.17 mg more per request; `Roll.off_grid` proves the counterexample. Run `make study` for `out/comparison.csv` and the scale drawing in `out/comparison.pdf`. The pitch-only row borrows a 95.25 mm pitch, not the product's unknown stock or brake properties.

## Reproduce

From this directory, use Python 3.11, GNU Make, Git, an elan-managed Lean toolchain, and pdfLaTeX with Latin Modern, recommended fonts and LaTeX extra packages. The recorded run used Linux x86-64, TeX Live 2022 and the package versions in `requirements.txt`. The initial Lean build needs network access and several GB of disk. The Lake manifest and `lean-toolchain` pin Mathlib and Lean.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
make cache
make all
```

`make verify` builds the proofs and inspects every named study theorem with `#print axioms`. `make test` runs the Python regression tests. `make study` regenerates the tables, JSON and figures without TeX; `make paper` also runs two TeX passes. Compare values rather than PDF bytes (timestamps and font metadata can vary). Open `lab.html` directly for the offline plots and catalogue search.

## 3D model

With Node.js 22 and npm, run `npm ci`, `npm test`, then `make model`. Open `out/public/model.html` in a WebGL 2 browser. The bundle embeds Three.js and generates all textures locally. `make preview` binds only to loopback, serving the model at `http://127.0.0.1:8765/model.html` and the lab at `http://127.0.0.1:8765/index.html`. Restart the preview and refresh after editing either page.

For the browser regression, install Chromium once with `npx playwright install --with-deps --only-shell chromium`, then run `npm run test:viewer`. This rebuilds the bundle and opens it offline with software WebGL, without a preview server. The test exercises keyboard orbit, fill, cutaway and reset. It runs the Khronos glTF validator on two downloads, an uncut roll at 100% fill and a cutaway at 50% fill, and checks their dimensions, parts and embedded textures. It also simulates failed downloads and checks that a successful retry or **Reset** clears the error.

Drag or use the arrow keys to orbit. Scroll, pinch or use the zoom buttons for a closer view. **Cutaway** removes a quarter of the winding; **Save GLB** exports the current shape in metres. **Reset** restores the full roll. The slider uses the area law for the wound paper fraction, not the radius fraction. The ideal annulus has 160 radial pitches represented by an edge texture, not 160 separate meshes. The 1.4 mm tube wall, embossed pattern, slit shapes and 104 mm free leader are illustrative. The leader is separate from the winding inventory and the mesh is for visualization, not manufacturing or a cloth simulation.

## What is checked

For `make check`, also install Poppler's `pdftotext` (`poppler-utils` on Ubuntu). The roll PR workflow runs this target: `make all` (proofs, Python tests, experiment exports and paper), the compiled appendix checks, mesh tests and both browser regressions. `make all` alone needs neither Poppler, Node nor Chromium. The repository's root `make test` stays independent of the study toolchains.

After `make paper`, `python3 check_appendix.py -v` compares the PDF's four-sheet labels, pitch saving and radius table with `out/comparison.csv`. `npm run test:lab` opens `lab.html` offline and checks slider names and units, feasibility announcements, and the baseline and fast-release searches.

- `Roll/Mechanics.lean`: real-valued identities, comparison theorem, convex endpoint reduction, brake interval, affine interpolation and conditional plateau cost ordering. Physical balance and regularity are hypotheses.
- `Roll/Catalogue.lean`: the finite specification in integers, exhaustive check and weight endpoints. `Roll.lean` converts the strictly ordered cross products to real scores. `Audit.lean` and `audit.py` check dependencies. The only allowed foundations are `propext`, `Classical.choice` and `Quot.sound`.
- `design.py`: independent rational catalogue, preference interval and two-variable continuous relaxation. The continuous reduction in the paper and its floating-point evaluation are not formally certified. Comparisons near a binding pull ceiling allow 1e-12 N roundoff in the relaxation only.
- `dynamics.py`: independent time and space solvers plus paired synthetic regimes. `study.py` orchestrates all exports. `test_roll.py` compares the solvers and checks constraints, costs and analytical predictions.
- `lab.html`: browser arithmetic is floating point. Release speed and slack charge change the optimum; humidity and wrap change the displayed snapshot, not the robust envelope. The interactive brake interval ignores other constraints as labeled.

## Outputs and units

`out/catalogue.csv` includes all 2,835 rows, membership of the four-objective frontier, and exact input ratios in mg. `out/plateaus.csv` contains accepted candidates for continuous sizing, `out/scenarios.csv` the one-change optima, `out/solvers.csv` the 72 event comparisons and `out/synthetic.csv` the simulated stress summaries. `out/summary.json` collects headline values; `out/axioms.txt` is the Lean report. No measurements are included. Geometric columns `core`, `outer`, `pitch` are mm (the first two are radii), `gauge` is µm, `brake` is mN·m. Dynamics use SI, including solver speed in m/s. Input score is not physical waste: subtract the 792 mg common useful-service reference for the baseline excess.
