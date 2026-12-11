// Self-composition soundness check, independent of any taint formula: two executions of the
// original design that agree on every untainted input bit (clk and the resets are excluded,
// hence shared) may only differ on output bits that the instrumented design reports as tainted.
module sound(input clk, rst, rstn, en, enn, d, en_t0, enn_t0, d_t0, en2, enn2, d2);
	wire en_e2 = en_t0 ? en2 : en;
	wire enn_e2 = enn_t0 ? enn2 : enn;
	wire d_e2 = d_t0 ? d2 : d;

	wire se_p0_1, se_n1_1, ae_p0_1, ae_n1_1, sce_p0_1, sce_n1_1, a_p1_1;
	wire se_p0_2, se_n1_2, ae_p0_2, ae_n1_2, sce_p0_2, sce_n1_2, a_p1_2;
	wire se_p0, se_n1, ae_p0, ae_n1, sce_p0, sce_n1, a_p1;
	wire se_p0_t0, se_n1_t0, ae_p0_t0, ae_n1_t0, sce_p0_t0, sce_n1_t0, a_p1_t0;
	orig e1(.clk(clk), .rst(rst), .rstn(rstn), .en(en), .enn(enn), .d(d), .se_p0(se_p0_1), .se_n1(se_n1_1), .ae_p0(ae_p0_1), .ae_n1(ae_n1_1), .sce_p0(sce_p0_1), .sce_n1(sce_n1_1), .a_p1(a_p1_1));
	orig e2(.clk(clk), .rst(rst), .rstn(rstn), .en(en_e2), .enn(enn_e2), .d(d_e2), .se_p0(se_p0_2), .se_n1(se_n1_2), .ae_p0(ae_p0_2), .ae_n1(ae_n1_2), .sce_p0(sce_p0_2), .sce_n1(sce_n1_2), .a_p1(a_p1_2));
	dut ift(.clk(clk), .rst(rst), .rstn(rstn), .en(en), .enn(enn), .d(d), .en_t0(en_t0), .enn_t0(enn_t0), .d_t0(d_t0),
		.se_p0(se_p0), .se_n1(se_n1), .ae_p0(ae_p0), .ae_n1(ae_n1), .sce_p0(sce_p0), .sce_n1(sce_n1), .a_p1(a_p1),
		.se_p0_t0(se_p0_t0), .se_n1_t0(se_n1_t0), .ae_p0_t0(ae_p0_t0), .ae_n1_t0(ae_n1_t0), .sce_p0_t0(sce_p0_t0), .sce_n1_t0(sce_n1_t0), .a_p1_t0(a_p1_t0));

	always @* begin
		assert (se_p0 == se_p0_1 && ((se_p0_1 ^ se_p0_2) & ~se_p0_t0) == 0);
		assert (se_n1 == se_n1_1 && ((se_n1_1 ^ se_n1_2) & ~se_n1_t0) == 0);
		assert (ae_p0 == ae_p0_1 && ((ae_p0_1 ^ ae_p0_2) & ~ae_p0_t0) == 0);
		assert (ae_n1 == ae_n1_1 && ((ae_n1_1 ^ ae_n1_2) & ~ae_n1_t0) == 0);
		assert (sce_p0 == sce_p0_1 && ((sce_p0_1 ^ sce_p0_2) & ~sce_p0_t0) == 0);
		assert (sce_n1 == sce_n1_1 && ((sce_n1_1 ^ sce_n1_2) & ~sce_n1_t0) == 0);
		assert (a_p1 == a_p1_1 && ((a_p1_1 ^ a_p1_2) & ~a_p1_t0) == 0);
	end
endmodule
