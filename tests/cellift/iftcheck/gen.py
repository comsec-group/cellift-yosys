#!/usr/bin/env python3
"""Generate and run SAT checks of taint rules against an exhaustive-perturbation oracle.

For each op, the exact taint of output bit j is 1 iff some perturbation u of the tainted
input bits (u & ~T == 0, legal under `ok`) flips bit j.  The oracle instantiates one
reference copy of the op per u, so it is only practical for <= ~10 input bits.
"""
import os, re, subprocess, sys
from ops import OPS

YOSYS = os.environ.get("YOSYS", os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../build/yosys")))

def module(name, spec, extra_ports=""):
    ports = [f"input [{w-1}:0] {n}" for n, w in spec["ins"]]
    kind = "reg" if "always" in spec["body"] else "wire"
    ports.append(f"output {kind} [{spec['outw']-1}:0] y")
    return f"module {name}({', '.join(ports)}{extra_ports});\n{spec['body']}\nendmodule\n"

def check_module(spec, dut="dut"):
    ins, ow = spec["ins"], spec["outw"]
    n = sum(w for _, w in ins)
    ports = []
    for nm, w in ins:
        ports += [f"input [{w-1}:0] {nm}", f"input [{w-1}:0] {nm}_t0"]
    ports += ["output unsound", "output inexact", "output wrong", "output ok"]
    X = "{" + ", ".join(nm for nm, _ in ins) + "}"
    T = "{" + ", ".join(f"{nm}_t0" for nm, _ in ins) + "}"
    conn = lambda vec: ", ".join(f".{nm}({vec}[{hi}:{lo}])" for nm, lo, hi in slices(ins))
    v = [f"module check({', '.join(ports)});",
         f"  wire [{n-1}:0] X = {X};", f"  wire [{n-1}:0] T = {T};",
         f"  wire [{ow-1}:0] y, y_t0, y_ref;",
         f"  {dut} dut_inst(" + ", ".join([f".{nm}({nm}), .{nm}_t0({nm}_t0)" for nm, _ in ins] + [".y(y)", ".y_t0(y_t0)"]) + ");",
         f"  refm r0({conn('X')}, .y(y_ref));",
         f"  okm k0({conn('X')}, .ok(ok));",
         f"  reg [{ow-1}:0] exact;",
         f"  wire [{(1<<n)*ow-1}:0] ys; wire [{(1<<n)-1}:0] oks;",
         f"  genvar u;",
         f"  for (u = 0; u < {1<<n}; u = u + 1) begin : g",
         f"    wire [{n-1}:0] Xu = X ^ u[{n-1}:0];",
         f"    refm r({conn('Xu')}, .y(ys[u*{ow} +: {ow}]));",
         f"    okm k({conn('Xu')}, .ok(oks[u]));",
         f"  end",
         f"  integer ii;",
         f"  always @* begin exact = 0; for (ii = 0; ii < {1<<n}; ii = ii + 1) if (((ii & ~T) == 0) && oks[ii]) exact = exact | (ys[ii*{ow} +: {ow}] ^ y_ref); end",
         f"  assign unsound = |(exact & ~y_t0);",
         f"  assign inexact = exact != y_t0;",
         f"  assign wrong = y != y_ref;",
         "endmodule"]
    return "\n".join(v) + "\n"

def slices(ins):
    lo = sum(w for _, w in ins)
    for nm, w in ins:
        lo -= w
        yield nm, lo, lo + w - 1

def ok_module(spec):
    ports = ", ".join(f"input [{w-1}:0] {n}" for n, w in spec["ins"])
    return f"module okm({ports}, output ok);\n  assign ok = {spec['ok'] or '1'};\nendmodule\n"

def sat(workdir, prop, ok_constrained):
    setok = " -set ok 1" if ok_constrained else ""
    script = f"sat -prove {prop} 0{setok} -show-inputs -verify check"
    r = subprocess.run([YOSYS, "-q", "-l", f"{prop}.log", "-p", f"read_rtlil design.il; {script}"],
                       cwd=workdir, capture_output=True, text=True)
    if r.returncode == 0:
        return True, ""
    log = open(os.path.join(workdir, f"{prop}.log")).read()
    if "proof did fail" not in log:
        return None, log[-400:]
    cex = {m.group(1): m.group(2) for m in re.finditer(r"\\(\w+)\s+\S+\s+\S+\s+([01x]+)\s*$", log, re.M)}
    return False, " ".join(f"{k}={v}" for k, v in sorted(cex.items()))

def run(name, flow, dut_text_fn, prep):
    spec = OPS[name]
    wd = os.path.join("work", f"{name}__{flow}")
    os.makedirs(wd, exist_ok=True)
    open(os.path.join(wd, "op.v"), "w").write(module("dut", spec))
    open(os.path.join(wd, "ref.v"), "w").write(module("refm", spec) + ok_module(spec) + check_module(spec))
    open(os.path.join(wd, "build.ys"), "w").write(dut_text_fn(spec) + f"""
read_verilog -sv ref.v
hierarchy -top check
proc
flatten
opt -fast
write_rtlil design.il
""")
    r = subprocess.run([YOSYS, "-q", "-l", "build.log", "build.ys"], cwd=wd, capture_output=True, text=True)
    if r.returncode != 0:
        return dict(op=name, flow=flow, error=open(os.path.join(wd, "build.log")).read()[-300:])
    res = dict(op=name, flow=flow)
    for prop in ("wrong", "unsound", "inexact"):
        res[prop] = sat(wd, prop, spec["ok"] is not None)
    return res

def cellift_flow(opts):
    def f(spec):
        return f"""read_verilog -sv op.v
hierarchy -top dut
proc
opt -purge
cellift {opts}
opt -purge
"""
    return f

if __name__ == "__main__":
    import json
    flows = {"cellift": cellift_flow(""), "cellift_imprecise": cellift_flow("-imprecise-shl-sshl -imprecise-shr-sshr"),
             "cellift_fold": cellift_flow("-fold-shifts"), "cellift_fold_over_imprecise": cellift_flow("-fold-shifts -imprecise-shl-sshl -imprecise-shr-sshr")}
    names = sys.argv[1:] or list(OPS)
    out = []
    for nm in names:
        for fl, fn in flows.items():
            if fl != "cellift" and "shift" not in OPS[nm]["tags"]:
                continue
            if fl != "cellift" and os.environ.get("FLOWS") and fl not in os.environ["FLOWS"].split(","):
                continue
            r = run(nm, fl, fn, None)
            out.append(r)
            if "error" in r:
                print(f"{nm:18s} {fl:18s} BUILD ERROR {r['error'][-200:]!r}"); continue
            st = lambda p: {True: "ok", False: "FAIL", None: "?"}[r[p][0]]
            print(f"{nm:18s} {fl:18s} func={st('wrong'):4s} sound={st('unsound'):4s} exact={st('inexact'):4s}"
                  + (f"  UNSOUND cex: {r['unsound'][1]}" if r['unsound'][0] is False else "")
                  + (f"  ERR {r['unsound'][1][-150:]!r}" if r['unsound'][0] is None else ""), flush=True)
    json.dump(out, open("results_" + "_".join(sys.argv[1:2] or ["all"]) + ".json", "w"), indent=1)
