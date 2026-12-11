# One-bit flip-flops with a reset. The letters of a cell name give its polarities and reset value:
# a reset level that differs from the reset value must not be mistaken for it.
module \dut
  wire input 1 \clk
  wire input 2 \rst
  wire input 3 \rstn
  wire input 4 \en
  wire input 5 \enn
  wire input 6 \d
  wire output 7 \se_p0
  wire output 8 \se_n1
  wire output 9 \ae_p0
  wire output 10 \ae_n1
  wire output 11 \sce_p0
  wire output 12 \sce_n1
  wire output 13 \a_p1
  cell $_SDFFE_PP0P_ \se_p0_ff
    connect \C \clk
    connect \R \rst
    connect \E \en
    connect \D \d
    connect \Q \se_p0
  end
  cell $_SDFFE_NN1N_ \se_n1_ff
    connect \C \clk
    connect \R \rstn
    connect \E \enn
    connect \D \d
    connect \Q \se_n1
  end
  cell $_DFFE_PP0P_ \ae_p0_ff
    connect \C \clk
    connect \R \rst
    connect \E \en
    connect \D \d
    connect \Q \ae_p0
  end
  cell $_DFFE_NN1N_ \ae_n1_ff
    connect \C \clk
    connect \R \rstn
    connect \E \enn
    connect \D \d
    connect \Q \ae_n1
  end
  cell $_SDFFCE_PP0P_ \sce_p0_ff
    connect \C \clk
    connect \R \rst
    connect \E \en
    connect \D \d
    connect \Q \sce_p0
  end
  cell $_SDFFCE_NN1N_ \sce_n1_ff
    connect \C \clk
    connect \R \rstn
    connect \E \enn
    connect \D \d
    connect \Q \sce_n1
  end
  cell $_DFF_PP1_ \a_p1_ff
    connect \C \clk
    connect \R \rst
    connect \D \d
    connect \Q \a_p1
  end
end
