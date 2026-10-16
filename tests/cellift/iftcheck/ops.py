# Operator catalog: each op is described once in Verilog; `y` is the output.
# ins: [(name, width)], outw: output width, body: Verilog computing y,
# ok: optional Verilog predicate restricting legal inputs (e.g. one-hot selects).
OPS = {}
def op(name, ins, outw, body, ok=None, tags=()):
    OPS[name] = dict(ins=ins, outw=outw, body=body, ok=ok, tags=set(tags))

W = 4
two = [("a", W), ("b", W)]
# --- Yosys primitive cells (stock CellIFT has a dedicated rule) ---
op("and", two, W, "assign y = a & b;", tags={"prim"})
op("or", two, W, "assign y = a | b;", tags={"prim"})
op("xor", two, W, "assign y = a ^ b;", tags={"prim"})
op("xnor", two, W, "assign y = a ~^ b;", tags={"prim"})
op("not", [("a", W)], W, "assign y = ~a;", tags={"prim"})
op("neg", [("a", W)], W, "assign y = -a;", tags={"prim"})
op("add", two, W, "assign y = a + b;", tags={"prim"})
op("sub", two, W, "assign y = a - b;", tags={"prim"})
op("mul", two, W, "assign y = a * b;", tags={"prim"})
op("mul_wide", [("a", 3), ("b", 3)], 6, "assign y = a * b;", tags={"prim"})
op("mod3", [("a", W)], 2, "assign y = a % 4'd3;", tags={"prim"})
op("eq", two, 1, "assign y = a == b;", tags={"prim"})
op("ne", two, 1, "assign y = a != b;", tags={"prim"})
op("ltu", two, 1, "assign y = a < b;", tags={"prim"})
op("leu", two, 1, "assign y = a <= b;", tags={"prim"})
op("gtu", two, 1, "assign y = a > b;", tags={"prim"})
op("geu", two, 1, "assign y = a >= b;", tags={"prim"})
op("lts", two, 1, "assign y = $signed(a) < $signed(b);", tags={"prim"})
op("ges", two, 1, "assign y = $signed(a) >= $signed(b);", tags={"prim"})
op("reduce_and", [("a", 6)], 1, "assign y = &a;", tags={"prim"})
op("reduce_or", [("a", 6)], 1, "assign y = |a;", tags={"prim"})
op("reduce_xor", [("a", 6)], 1, "assign y = ^a;", tags={"prim"})
op("logic_and", two, 1, "assign y = a && b;", tags={"prim"})
op("logic_or", two, 1, "assign y = a || b;", tags={"prim"})
op("logic_not", [("a", W)], 1, "assign y = !a;", tags={"prim"})
op("mux", [("a", W), ("b", W), ("s", 1)], W, "assign y = s ? b : a;", tags={"prim"})
op("pmux", [("a", 2), ("b", 2), ("c", 2), ("d", 2), ("s", 2)], 2,
   "always @* case (s) 2'd0: y = a; 2'd1: y = b; 2'd2: y = c; default: y = d; endcase", tags={"prim"})
op("shiftx", [("a", 4), ("b", 4), ("s", 2)], 4, "wire [7:0] ab = {a, b}; assign y = ab[s +: 4];", tags={"prim", "shift"})
for w, sw in ((4, 2), (4, 3), (6, 3)):
    sfx = f"_{w}_{sw}"
    sh = [("a", w), ("s", sw)]
    op("shl" + sfx, sh, w, "assign y = a << s;", tags={"prim", "shift"})
    op("shr" + sfx, sh, w, "assign y = a >> s;", tags={"prim", "shift"})
    op("sshr" + sfx, sh, w, "assign y = $signed(a) >>> s;", tags={"prim", "shift"})
    op("sshl" + sfx, sh, w, "assign y = $signed(a) <<< s;", tags={"prim", "shift"})

# --- Composite operators from celliftpp (instrumented through their decomposition) ---
op("add3", [("a", 3), ("b", 3), ("c", 3)], 3, "assign y = a + b + c;")
op("adc", [("a", W), ("b", W), ("ci", 1)], W, "assign y = a + b + ci;")
op("subn", [("a", 3), ("b", 3), ("c", 3)], 3, "assign y = a - b - c;")
op("abs", [("a", W)], W, "assign y = $signed(a) < 0 ? -a : a;")
op("minu", two, W, "assign y = a < b ? a : b;")
op("maxu", two, W, "assign y = a > b ? a : b;")
op("mins", two, W, "assign y = $signed(a) < $signed(b) ? a : b;")
op("maxs", two, W, "assign y = $signed(a) > $signed(b) ? a : b;")
op("satu_add", two, W, "wire [4:0] s5 = a + b; assign y = s5[4] ? 4'hF : s5[3:0];")
op("popcount", [("a", 6)], 3, "assign y = a[0] + a[1] + a[2] + a[3] + a[4] + a[5];")
op("clz", [("a", 6)], 3,
   "integer i; reg done; always @* begin y = 6; done = 0; for (i = 5; i >= 0; i = i - 1) if (!done && a[i]) begin y = 5 - i; done = 1; end end")
op("ctz", [("a", 6)], 3,
   "integer i; reg done; always @* begin y = 6; done = 0; for (i = 0; i < 6; i = i + 1) if (!done && a[i]) begin y = i; done = 1; end end")
op("priority_onehot", [("a", 6)], 6,
   "integer i; reg done; always @* begin y = 0; done = 0; for (i = 5; i >= 0; i = i - 1) if (!done && a[i]) begin y[i] = 1; done = 1; end end")
op("decoder", [("i", 3)], 8, "assign y = 8'd1 << i;")
op("rol", [("a", W), ("s", 2)], W, "assign y = (a << s) | (a >> (3'd4 - s));", tags={"shift"})
op("ror", [("a", W), ("s", 2)], W, "assign y = (a >> s) | (a << (3'd4 - s));", tags={"shift"})
op("fsr", [("a", W), ("b", W), ("s", 2)], W, "wire [7:0] ab = {a, b} >> s; assign y = ab[3:0];", tags={"shift"})
op("fsl", [("a", W), ("b", W), ("s", 2)], W, "wire [7:0] ab = {a, b} << s; assign y = ab[7:4];", tags={"shift"})
op("mux1h", [("s", 3), ("d0", 2), ("d1", 2), ("d2", 2)], 2,
   "assign y = ({2{s[0]}} & d0) | ({2{s[1]}} & d1) | ({2{s[2]}} & d2);", ok="(s != 0) && ((s & (s - 1)) == 0)")
op("onehot_encode", [("s", 8)], 3,
   "assign y = {s[4]|s[5]|s[6]|s[7], s[2]|s[3]|s[6]|s[7], s[1]|s[3]|s[5]|s[7]};", ok="(s != 0) && ((s & (s - 1)) == 0)")
op("clmul", [("a", 3), ("b", 3)], 5,
   "integer i, j; always @* begin y = 0; for (i = 0; i < 3; i = i + 1) for (j = 0; j < 3; j = j + 1) y[i+j] = y[i+j] ^ (a[i] & b[j]); end")

# --- Mixed widths / signedness, to exercise A/Y extension and wide amounts ---
op("sshr_a3_y5", [("a", 3), ("s", 3)], 5, "wire signed [2:0] as = a; assign y = as >>> s;", tags={"prim", "shift"})
op("shr_sa3_y5", [("a", 3), ("s", 3)], 5, "wire signed [2:0] as = a; assign y = as >> s;", tags={"prim", "shift"})
op("shl_sa3_y5", [("a", 3), ("s", 3)], 5, "wire signed [2:0] as = a; assign y = as << s;", tags={"prim", "shift"})
op("sshr_a5_y3", [("a", 5), ("s", 2)], 3, "wire signed [4:0] as = a; wire [4:0] t = as >>> s; assign y = t[2:0];", tags={"prim", "shift"})
op("shr_a5_y3", [("a", 5), ("s", 2)], 3, "wire [4:0] t = a >> s; assign y = t[2:0];", tags={"prim", "shift"})
op("shl_a3_s4", [("a", 3), ("s", 4)], 3, "assign y = a << s;", tags={"prim", "shift"})
op("sshr_a3_s4", [("a", 3), ("s", 4)], 3, "assign y = $signed(a) >>> s;", tags={"prim", "shift"})
op("ushr_sshr_4_2", [("a", 4), ("s", 2)], 4, "assign y = a >>> s;", tags={"prim", "shift"})
