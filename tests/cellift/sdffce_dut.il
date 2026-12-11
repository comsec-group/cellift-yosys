# Two $sdffce cells of opposite polarities. The reset of a $sdffce only acts while the cell is
# enabled, unlike the reset of a $sdffe.
module \dut
  wire input 1 \clk
  wire input 2 \rst
  wire input 3 \rstn
  wire input 4 \en
  wire input 5 \enn
  wire width 2 input 6 \d
  wire width 2 output 7 \q
  wire width 2 output 8 \qn
  cell $sdffce \q_ff
    parameter \WIDTH 2
    parameter \CLK_POLARITY 1
    parameter \EN_POLARITY 1
    parameter \SRST_POLARITY 1
    parameter \SRST_VALUE 2'10
    connect \CLK \clk
    connect \EN \en
    connect \SRST \rst
    connect \D \d
    connect \Q \q
  end
  cell $sdffce \qn_ff
    parameter \WIDTH 2
    parameter \CLK_POLARITY 0
    parameter \EN_POLARITY 0
    parameter \SRST_POLARITY 0
    parameter \SRST_VALUE 2'01
    connect \CLK \clk
    connect \EN \enn
    connect \SRST \rstn
    connect \D \d
    connect \Q \qn
  end
end
