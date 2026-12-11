# Latches of both enable polarities, as $dlatch cells and as one-bit gates.
module \dut
  wire input 1 \en
  wire input 2 \enn
  wire width 2 input 3 \d
  wire width 2 output 4 \q
  wire width 2 output 5 \qn
  wire output 6 \g
  wire output 7 \gn
  cell $dlatch \q_latch
    parameter \WIDTH 2
    parameter \EN_POLARITY 1
    connect \EN \en
    connect \D \d
    connect \Q \q
  end
  cell $dlatch \qn_latch
    parameter \WIDTH 2
    parameter \EN_POLARITY 0
    connect \EN \enn
    connect \D \d
    connect \Q \qn
  end
  cell $_DLATCH_P_ \g_latch
    connect \E \en
    connect \D \d [0]
    connect \Q \g
  end
  cell $_DLATCH_N_ \gn_latch
    connect \E \enn
    connect \D \d [1]
    connect \Q \gn
  end
end
