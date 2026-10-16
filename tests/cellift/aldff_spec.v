// Reference taint semantics for the two registers of aldff_dut.il, written independently of
// the CellIFT rule. While a load is active in some execution (ALOAD active, or ALOAD tainted),
// the taint register is loaded asynchronously: with AD_t if ALOAD is untainted (both executions
// load AD), and with all ones if ALOAD is tainted (one execution may load AD while the other
// keeps its own, unobservable, state). Otherwise it captures D_t = Q_t | a_t on the clock edge.
module spec(input clk, ld, ldn, ld_t0, ldn_t0, input [1:0] a, b, a_t0, b_t0,
		output reg [1:0] al, aln, al_t0, aln_t0);
	always @(posedge clk or posedge ld)
		if (ld) al <= b; else al <= al ^ a;
	always @(negedge clk or negedge ldn)
		if (!ldn) aln <= b; else aln <= aln ^ a;

	wire ld_any = ld | ld_t0;
	wire ldn_any = !ldn | ldn_t0;
	always @(posedge clk or posedge ld_any)
		if (ld_any) al_t0 <= ld_t0 ? 2'b11 : b_t0; else al_t0 <= al_t0 | a_t0;
	always @(negedge clk or posedge ldn_any)
		if (ldn_any) aln_t0 <= ldn_t0 ? 2'b11 : b_t0; else aln_t0 <= aln_t0 | a_t0;
endmodule
