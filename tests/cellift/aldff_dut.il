# Two $aldff cells whose D input depends on Q (al <= al ^ a), the case in which a taint rule
# that feeds D_t into the async-load path forms a combinational loop through Q_t.
# One cell per ALOAD polarity (and clock polarity), with independent load signals.
module \dut
  wire input 1 \clk
  wire input 2 \ld
  wire input 3 \ldn
  wire width 2 input 4 \a
  wire width 2 input 5 \b
  wire width 2 output 6 \al
  wire width 2 output 7 \aln
  wire width 2 \al_next
  wire width 2 \aln_next
  cell $xor \al_xor
    parameter \A_SIGNED 0
    parameter \B_SIGNED 0
    parameter \A_WIDTH 2
    parameter \B_WIDTH 2
    parameter \Y_WIDTH 2
    connect \A \al
    connect \B \a
    connect \Y \al_next
  end
  cell $xor \aln_xor
    parameter \A_SIGNED 0
    parameter \B_SIGNED 0
    parameter \A_WIDTH 2
    parameter \B_WIDTH 2
    parameter \Y_WIDTH 2
    connect \A \aln
    connect \B \a
    connect \Y \aln_next
  end
  cell $aldff \al_ff
    parameter \WIDTH 2
    parameter \CLK_POLARITY 1
    parameter \ALOAD_POLARITY 1
    connect \CLK \clk
    connect \ALOAD \ld
    connect \AD \b
    connect \D \al_next
    connect \Q \al
  end
  cell $aldff \aln_ff
    parameter \WIDTH 2
    parameter \CLK_POLARITY 0
    parameter \ALOAD_POLARITY 0
    connect \CLK \clk
    connect \ALOAD \ldn
    connect \AD \b
    connect \D \aln_next
    connect \Q \aln
  end
end
