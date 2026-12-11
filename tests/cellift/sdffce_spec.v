// Reference taint semantics for the two registers of sdffce_dut.il, written independently of
// the CellIFT rule. A register loads when enabled: its reset value under reset, d otherwise.
// With an untainted enable both executions load or both hold, so the taint register loads the
// taint of the loaded value (none for a reset value) or holds. With a tainted enable one
// execution may load while the other holds: a bit is then tainted if its old content is, if
// the loaded value is, or if the two differ.
module spec(input clk, rst, rstn, en, enn, en_t0, enn_t0, input [1:0] d, d_t0,
		output reg [1:0] q, qn, q_t0, qn_t0);
	wire [1:0] ld = rst ? 2'b10 : d;
	wire [1:0] ld_t0 = rst ? 2'b00 : d_t0;
	wire [1:0] ldn = !rstn ? 2'b01 : d;
	wire [1:0] ldn_t0 = !rstn ? 2'b00 : d_t0;
	always @(posedge clk) begin
		if (en) q <= ld;
		if (en_t0) q_t0 <= q_t0 | ld_t0 | (ld ^ q);
		else if (en) q_t0 <= ld_t0;
	end
	always @(negedge clk) begin
		if (!enn) qn <= ldn;
		if (enn_t0) qn_t0 <= qn_t0 | ldn_t0 | (ldn ^ qn);
		else if (!enn) qn_t0 <= ldn_t0;
	end
endmodule
