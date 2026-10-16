// Self-composition soundness check, independent of any taint formula: two executions of the
// original design that agree on every untainted input bit (clk is excluded, hence shared) may
// only differ on output bits that the instrumented design reports as tainted.
module sound(input clk, ld, ldn, ld_t0, ldn_t0, ld2, ldn2, input [1:0] a, b, a_t0, b_t0, a2, b2);
	wire ld_e2 = ld_t0 ? ld2 : ld;
	wire ldn_e2 = ldn_t0 ? ldn2 : ldn;
	wire [1:0] a_e2 = (a & ~a_t0) | (a2 & a_t0);
	wire [1:0] b_e2 = (b & ~b_t0) | (b2 & b_t0);

	wire [1:0] al1, aln1, al2, aln2, al, aln, al_t0, aln_t0;
	orig e1(.clk(clk), .ld(ld), .ldn(ldn), .a(a), .b(b), .al(al1), .aln(aln1));
	orig e2(.clk(clk), .ld(ld_e2), .ldn(ldn_e2), .a(a_e2), .b(b_e2), .al(al2), .aln(aln2));
	dut ift(.clk(clk), .ld(ld), .ldn(ldn), .a(a), .b(b), .ld_t0(ld_t0), .ldn_t0(ldn_t0),
		.a_t0(a_t0), .b_t0(b_t0), .al(al), .aln(aln), .al_t0(al_t0), .aln_t0(aln_t0));

	always @* begin
		assert (al == al1 && aln == aln1);
		assert (((al1 ^ al2) & ~al_t0) == 0);
		assert (((aln1 ^ aln2) & ~aln_t0) == 0);
	end
endmodule
