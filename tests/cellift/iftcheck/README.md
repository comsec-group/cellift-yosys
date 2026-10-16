# iftcheck

Formal checks of CellIFT taint rules. For each operator in `ops.py`, `gen.py` builds an oracle that
instantiates one reference copy of the operator per allowed perturbation of the tainted input bits.
It then uses `sat` to prove that the instrumented design computes the same function and that its
taint is sound (never misses a bit that can flip) and exact. Keep input widths small (<= ~10 bits in
total), because the oracle is exponential in them.

    cd tests/cellift/iftcheck
    python3 gen.py sshr_6_3 add3        # check specific operators (all operators if none given)
    FLOWS=cellift_fold python3 gen.py shl_4_2
    python3 mktests.py                  # regenerate tests/cellift/shift_*.ys

Work files go to `work/`.
