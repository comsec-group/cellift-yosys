// Self-composition soundness check, independent of any taint formula: two executions of the
// original design that agree on every untainted input bit may only differ on output bits that
// the instrumented design reports as tainted.
module sound(input [2:0] a, b, a_t0, b_t0, a2, b2, input [4:0] c, c_t0, c2);
	wire [2:0] a_e2 = (a & ~a_t0) | (a2 & a_t0);
	wire [2:0] b_e2 = (b & ~b_t0) | (b2 & b_t0);
	wire [4:0] c_e2 = (c & ~c_t0) | (c2 & c_t0);

	wire [4:0] y_add_1, y_and_1, y_or_1, y_xor_1, y_xnor_1, y_shift_1;
	wire [2:0] y_neg_1;
	wire y_eq_1, y_ne_1;
	wire [4:0] y_add_2, y_and_2, y_or_2, y_xor_2, y_xnor_2, y_shift_2;
	wire [2:0] y_neg_2;
	wire y_eq_2, y_ne_2;
	wire [4:0] y_add, y_and, y_or, y_xor, y_xnor, y_shift;
	wire [2:0] y_neg;
	wire y_eq, y_ne;
	wire [4:0] y_add_t0, y_and_t0, y_or_t0, y_xor_t0, y_xnor_t0, y_shift_t0;
	wire [2:0] y_neg_t0;
	wire y_eq_t0, y_ne_t0;
	orig e1(.a(a), .b(b), .c(c), .y_add(y_add_1), .y_and(y_and_1), .y_or(y_or_1), .y_xor(y_xor_1), .y_xnor(y_xnor_1), .y_eq(y_eq_1), .y_ne(y_ne_1), .y_neg(y_neg_1), .y_shift(y_shift_1));
	orig e2(.a(a_e2), .b(b_e2), .c(c_e2), .y_add(y_add_2), .y_and(y_and_2), .y_or(y_or_2), .y_xor(y_xor_2), .y_xnor(y_xnor_2), .y_eq(y_eq_2), .y_ne(y_ne_2), .y_neg(y_neg_2), .y_shift(y_shift_2));
	dut ift(.a(a), .b(b), .c(c), .a_t0(a_t0), .b_t0(b_t0), .c_t0(c_t0),
		.y_add(y_add), .y_and(y_and), .y_or(y_or), .y_xor(y_xor), .y_xnor(y_xnor), .y_eq(y_eq), .y_ne(y_ne), .y_neg(y_neg), .y_shift(y_shift),
		.y_add_t0(y_add_t0), .y_and_t0(y_and_t0), .y_or_t0(y_or_t0), .y_xor_t0(y_xor_t0), .y_xnor_t0(y_xnor_t0), .y_eq_t0(y_eq_t0), .y_ne_t0(y_ne_t0), .y_neg_t0(y_neg_t0), .y_shift_t0(y_shift_t0));

	always @* begin
		assert (y_add == y_add_1 && ((y_add_1 ^ y_add_2) & ~y_add_t0) == 0);
		assert (y_and == y_and_1 && ((y_and_1 ^ y_and_2) & ~y_and_t0) == 0);
		assert (y_or == y_or_1 && ((y_or_1 ^ y_or_2) & ~y_or_t0) == 0);
		assert (y_xor == y_xor_1 && ((y_xor_1 ^ y_xor_2) & ~y_xor_t0) == 0);
		assert (y_xnor == y_xnor_1 && ((y_xnor_1 ^ y_xnor_2) & ~y_xnor_t0) == 0);
		assert (y_eq == y_eq_1 && ((y_eq_1 ^ y_eq_2) & ~y_eq_t0) == 0);
		assert (y_ne == y_ne_1 && ((y_ne_1 ^ y_ne_2) & ~y_ne_t0) == 0);
		assert (y_neg == y_neg_1 && ((y_neg_1 ^ y_neg_2) & ~y_neg_t0) == 0);
		assert (y_shift == y_shift_1 && ((y_shift_1 ^ y_shift_2) & ~y_shift_t0) == 0);
	end
endmodule
