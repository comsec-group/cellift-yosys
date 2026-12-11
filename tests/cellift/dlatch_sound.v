// Self-composition soundness check, independent of any taint formula: two executions of the
// original design that agree on every untainted input bit may only differ on output bits that
// the instrumented design reports as tainted.
module sound(input en, enn, en_t0, enn_t0, en2, enn2, input [1:0] d, d_t0, d2);
	wire en_e2 = en_t0 ? en2 : en;
	wire enn_e2 = enn_t0 ? enn2 : enn;
	wire [1:0] d_e2 = (d & ~d_t0) | (d2 & d_t0);

	wire [1:0] q1, qn1, q2, qn2, q, qn, q_t0, qn_t0;
	wire g1, gn1, g2, gn2, g, gn, g_t0, gn_t0;
	orig e1(.en(en), .enn(enn), .d(d), .q(q1), .qn(qn1), .g(g1), .gn(gn1));
	orig e2(.en(en_e2), .enn(enn_e2), .d(d_e2), .q(q2), .qn(qn2), .g(g2), .gn(gn2));
	dut ift(.en(en), .enn(enn), .d(d), .en_t0(en_t0), .enn_t0(enn_t0), .d_t0(d_t0),
		.q(q), .qn(qn), .g(g), .gn(gn), .q_t0(q_t0), .qn_t0(qn_t0), .g_t0(g_t0), .gn_t0(gn_t0));

	always @* begin
		assert (q == q1 && qn == qn1 && g == g1 && gn == gn1);
		assert (((q1 ^ q2) & ~q_t0) == 0);
		assert (((qn1 ^ qn2) & ~qn_t0) == 0);
		assert (((g1 ^ g2) & ~g_t0) == 0);
		assert (((gn1 ^ gn2) & ~gn_t0) == 0);
	end
endmodule
